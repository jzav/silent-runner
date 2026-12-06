// SRParentEmitWorker.cpp
#include "SRParentEmitWorker.h"

#include <optional>
#include <stdexcept>
#include <utility>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "ParentStdEmitter.h"
#include "SRParentEmitPolicy.h"
#include "SRJobDiagnostics.h"
#include "SRTimelineEntry.h"

#include "SRLifecycleDiagnostics.h"
#include "SRThreading.h"
#include "SRWorkerSupervisor.h"
#include "SRWorkerCommonPolicy.h"

SRParentEmitWorker::~SRParentEmitWorker() {
    DrainAndStop();
}
void SRParentEmitWorker::ProbeLine_(const std::wstring& msg) const {
    if constexpr (!kParentEmitWorkerProbeEnabled) return;
    if (!diagnostics_) return;
    diagnostics_->ProbeLine(msg);
}
void SRParentEmitWorker::SetWorkerSupervisor(
    SR::SRWorkerSupervisor* supervisor
) noexcept {
    workerSupervisor_ = supervisor;
}



bool SRParentEmitWorker::Init(
    SRLifecycleDiagnostics* diagnostics,
    SRParentEmitPolicy* parentEmitPolicyOrNull,
    const SR::ParentEmitWorkerTargetLayout& targetLayout,
    const SRWorkerCommonPolicy& workerCommonPolicy,
    const SRTxtBlockHeaderPatternConfigsBuilder& patternConfigs
) noexcept {
    diagnostics_ = diagnostics;
    patternConfigs_ = &patternConfigs;
    ProbeLine_(L"SRParentEmitWorker::Init");

    {
        std::scoped_lock lock(domainMutex_, failureLatchMutex_);
        domain_ = WorkerDomain{};
        domain_.config.parsingToken =
            workerCommonPolicy.ParsingToken();
        domain_.config.executionId = workerCommonPolicy.ExecutionId();
        domain_.config.stdoutTxtHeaderGranularity =
            workerCommonPolicy.StdoutTxtHeaderGranularity();
        domain_.config.stderrChildTxtHeaderGranularity =
            workerCommonPolicy.StderrChildTxtHeaderGranularity();

        for (std::size_t workerConfigIndex = 0;
             workerConfigIndex < domain_.targetConfigs.size();
             ++workerConfigIndex) {
            const SR::WorkerTargetLayoutEntry& targetLayoutEntry =
                targetLayout.targets[workerConfigIndex];

            ParentTargetConfig& targetConfig =
                domain_.targetConfigs[
                    workerConfigIndex
                ];

            targetConfig.target =
                targetLayoutEntry.target;
            targetConfig.stream =
                targetLayoutEntry.stream;
            targetConfig.headerEnabled =
                targetLayoutEntry.headerEnabled;
            targetConfig.enabled = true;
        }
    }


    for (auto& formatter : txtFormatters_) {
        formatter.Reset();
    }


    {
        std::lock_guard<std::mutex> lock(parentEmitPolicyMutex_);
        parentEmitPolicy_ = parentEmitPolicyOrNull;
    }

    return true;
}

bool SRParentEmitWorker::Start() {
    std::lock_guard<std::mutex> lock(controlMutex_);

    if (started_) {
        return true;
    }

    stopMode_ = StopMode::KeepRunning;
    processingActive_ = false;

    try {
        workerThread_ = std::thread([this]() {
            SRThreading::RunGuardedThreadEntry(
                [this]() {
                    WorkerLoop_();
                },
                [this](const SRThreading::ThreadExceptionInfo& ex) {
                    ProbeLine_(
                        L"SRParentEmitWorker::WorkerLoop_ exception: " +
                        ex.text
                    );

                    if (workerSupervisor_) {
                        workerSupervisor_->ReportWorkerFailure(
                            SR::JobTargetWorker::SRParentEmitWorker,
                            ex.text
                        );
                    }

                    {
                        std::lock_guard<std::mutex> lock(controlMutex_);
                        processingActive_ = false;
                        stopMode_ = StopMode::DrainAndStop;
                    }

                    cv_.notify_all();
                    drainCv_.notify_all();
                }
            );
        });
    } catch (...) {
        return false;
    }

    started_ = true;
    if (workerSupervisor_) {
        workerSupervisor_->SetWorkerAvailable(
            SR::JobTargetWorker::SRParentEmitWorker,
            true
        );
    }
    return true;
}

void SRParentEmitWorker::DrainAndStop() {
    {
        std::lock_guard<std::mutex> lock(controlMutex_);

        if (!started_) {
            return;
        }

        stopMode_ = StopMode::DrainAndStop;
    }

    cv_.notify_all();

    if (workerThread_.joinable()) {
        workerThread_.join();
    }

    {
        std::lock_guard<std::mutex> lock(controlMutex_);
        started_ = false;
        processingActive_ = false;
    }
}
void SRParentEmitWorker::Drain() {
    {
        std::unique_lock<std::mutex> lock(controlMutex_);
        cv_.notify_all();

        drainCv_.wait(lock, [this]() {
            std::lock_guard<std::mutex> pendingLock(pendingJobsMutex_);
            return
                (pendingJobs_.empty() && !processingActive_) ||
                (workerSupervisor_ &&
                 !workerSupervisor_->IsWorkerAvailable(
                     SR::JobTargetWorker::SRParentEmitWorker
                 ));
        });
    }
}


bool SRParentEmitWorker::EnqueuePendingJobs(const SR::PendingJobs& jobs) {
    if (jobs.empty()) {
        return true;
    }

    SR::WorkerPendingJobsEnqueueSummary summary;
    summary.worker = SR::JobTargetWorker::SRParentEmitWorker;
    summary.jobsReceived = jobs;

    try {
        {
            std::lock_guard<std::mutex> lock(pendingJobsMutex_);
            for (const auto& job : jobs) {
                pendingJobs_.push_back(job);
            }
        }

        for (const auto& job : jobs) {
            summary.jobsAccepted.push_back(job);
        }
    } catch (...) {
        summary.jobsRejected.reserve(jobs.size());
        for (const auto& job : jobs) {
            SR::WorkerJobRejectedSummary rejected;
            rejected.pendingJob = job;
            rejected.reason =
                SR::WorkerJobRejectedReason::PendingJobsInsertFailed;
            summary.jobsRejected.push_back(std::move(rejected));
        }

        {
            std::lock_guard<std::mutex> lock(workerSummariesMutex_);
            workerSummaries_.pendingJobsEnqueueSummaries.push_back(
                std::move(summary)
            );
        }

        return false;
    }

    {
        std::lock_guard<std::mutex> lock(workerSummariesMutex_);
        workerSummaries_.pendingJobsEnqueueSummaries.push_back(
            std::move(summary)
        );
    }

    cv_.notify_all();
    return true;
}

SR::JobResults SRParentEmitWorker::TakeJobResults() {
    std::lock_guard<std::mutex> lock(jobResultsMutex_);

    SR::JobResults results;
    results.insert(
        results.end(),
        std::make_move_iterator(jobResults_.begin()),
        std::make_move_iterator(jobResults_.end())
    );

    jobResults_.clear();
    return results;
}

void SRParentEmitWorker::WorkerLoop_() {
    ProbeLine_(L"SRParentEmitWorker::WorkerLoop_ begin");
    std::size_t dequeuedJobCount = 0;
    for (;;) {
        SR::PendingJob job;

        {
            std::unique_lock<std::mutex> controlLock(controlMutex_);

            cv_.wait(controlLock, [this]() {
                if (stopMode_ == StopMode::DrainAndStop) {
                    return true;
                }

                std::lock_guard<std::mutex> pendingLock(pendingJobsMutex_);
                return !pendingJobs_.empty();
            });

            {
                std::lock_guard<std::mutex> pendingLock(pendingJobsMutex_);

                if (pendingJobs_.empty()) {
                    processingActive_ = false;

                    if (stopMode_ == StopMode::DrainAndStop) {
                        return;
                    }

                    continue;
                }

                job = std::move(pendingJobs_.front());
                pendingJobs_.pop_front();
                processingActive_ = true;
            }
        }
        ++dequeuedJobCount;
        if (kParentEmitWorkerInjectFailure &&
            dequeuedJobCount == kParentEmitWorkerFailOnDequeuedJob) {
            throw std::runtime_error(
                "Injected SRParentEmitWorker failure"
            );
        }
        ProbeLine_(
            std::wstring(L"SRParentEmitWorker::WorkerLoop_ execute payloadType=") +
            SR::JobPayloadTypeNameToString(job.payloadType)
        );

        ExecutePendingJob_(job);

        {
            std::lock_guard<std::mutex> controlLock(controlMutex_);
            std::lock_guard<std::mutex> pendingLock(pendingJobsMutex_);

            processingActive_ = false;
            drainCv_.notify_all();


            if (stopMode_ == StopMode::DrainAndStop &&
                pendingJobs_.empty()) {
                return;
            }
        }
    }
}

void SRParentEmitWorker::ExecutePendingJob_(const SR::PendingJob& job) {
    ProbeLine_(
        std::wstring(L"SRParentEmitWorker::ExecutePendingJob_ payloadType=") +
        SR::JobPayloadTypeNameToString(job.payloadType)
    );
    const std::vector<SR::JobTarget> targets =
        SR::RetrieveTargetsForPayloadType(
            job.payloadType,
            SR::JobTargetWorker::SRParentEmitWorker
        );
    ProbeLine_(
        L"SRParentEmitWorker::ExecutePendingJob_ targetCount=" +
        std::to_wstring(targets.size())
    );

    SR::WorkerPendingJobSummary summary;
    summary.worker = SR::JobTargetWorker::SRParentEmitWorker;
    summary.pendingJob = job;
    summary.targets.reserve(targets.size());

    for (SR::JobTarget target : targets) {
        SR::JobResult result = ExecuteParentTarget_(job, target);
        ProbeLine_(
            SR::FormatJobTargetState(
                L"SRParentEmitWorker::ExecutePendingJob_ result",
                target,
                result.state
            )
        );

        summary.targets.push_back(
            SR::MakeWorkerTargetResultSummary(result)
        );

        AppendJobResult_(std::move(result));
    }

    {
        std::lock_guard<std::mutex> lock(workerSummariesMutex_);
        workerSummaries_.pendingJobSummaries.push_back(std::move(summary));
    }

    ProbeLine_(L"SRParentEmitWorker::ExecutePendingJob_ summary stored");
}

SR::JobResult SRParentEmitWorker::ExecuteParentTarget_(
    const SR::PendingJob& job,
    SR::JobTarget target
) {
    SR::JobResult result = MakeJobResult_(job, target);
    const WriteConfigSnapshot writeConfig = RetrieveWriteConfig_(target);
    const ParentTargetConfig& targetConfig = writeConfig.targetConfig;


    if (!IsValidStdoutParentTarget_(targetConfig) &&

        !IsValidStderrParentTarget_(targetConfig)) {

        result.state = SR::JobState::Ignored;
        result.details.ignoredReasonText =
            L"Target is outside the ParentEmitWorker domain";
        return result;
    }

    if (IsParentTargetSuppressed_(targetConfig, result)) {

        return result;
    }


    SRParentEmitPolicy* parentEmitPolicy = nullptr;
    {
        std::lock_guard<std::mutex> lock(parentEmitPolicyMutex_);
        parentEmitPolicy = parentEmitPolicy_;
    }

    if (!parentEmitPolicy) {
        result.state = SR::JobState::Ignored;
        result.details.ignoredReasonText =
            L"Parent emit policy is not attached";
        return result;
    }

    const auto jobStateDecision =
        parentEmitPolicy->RetrieveParentTargetJobStateDecision(
            target
        );

    if (jobStateDecision.state) {
        result.state = *jobStateDecision.state;
        result.details.ignoredReasonText =
            jobStateDecision.ignoredReasonText;
        return result;
    }

    DWORD gle = 0;
    if (!TryEmitParentTarget_(job, writeConfig, &gle)) {
        const DWORD failureGle = (gle != 0) ? gle : ERROR_WRITE_FAULT;
        const std::wstring failureText = IsValidStdoutParentTarget_(targetConfig)

            ? L"Parent stdout emit failed"
            : L"Parent stderr emit failed";

        SuppressParentTargetAfterWriteFailure_(
            targetConfig,

            failureGle,
            failureText
        );

        result.state = SR::JobState::Failed;
        result.details.failedReasonGle = failureGle;
        result.details.failedReasonText = failureText;
        return result;
    }
    result.state = SR::JobState::Ok;
    return result;
}
SRParentEmitWorker::WriteConfigSnapshot
SRParentEmitWorker::RetrieveWriteConfig_(
    SR::JobTarget target
) const {
    std::lock_guard<std::mutex> lock(domainMutex_);
    WriteConfigSnapshot snapshot;

    for (const auto& candidate : domain_.targetConfigs) {
        if (candidate.target == target) {
            snapshot.targetConfig = candidate;
            break;
        }
    }
    if (snapshot.targetConfig.headerEnabled) {
        snapshot.parsingToken = domain_.config.parsingToken;
    }
    snapshot.executionId = domain_.config.executionId;
    snapshot.stdoutTxtHeaderGranularity =
        domain_.config.stdoutTxtHeaderGranularity;
    snapshot.stderrChildTxtHeaderGranularity =
        domain_.config.stderrChildTxtHeaderGranularity;

    return snapshot;
}
bool SRParentEmitWorker::IsValidStdoutParentTarget_(
    const ParentTargetConfig& targetConfig

) noexcept {
    return
        targetConfig.enabled &&

        targetConfig.stream ==
            ParentStreamType::Stdout;

}
bool SRParentEmitWorker::IsValidStderrParentTarget_(
    const ParentTargetConfig& targetConfig

) noexcept {
    return
        targetConfig.enabled &&

        targetConfig.stream ==
            ParentStreamType::Stderr;

}
bool SRParentEmitWorker::IsParentTargetSuppressed_(
    const ParentTargetConfig& targetConfig,

    SR::JobResult& result
) const {
    std::lock_guard<std::mutex> lock(failureLatchMutex_);
    if (!targetConfig.enabled) {

        return false;
    }
        const SR::ParentEmitWorkerFailureState::StreamFailure& latch =
        FailureLatchForStream_(targetConfig.stream);

    if (!latch.suppressed) {
        return false;
    }
    result.state = SR::JobState::Suppressed;
    result.details.failedReasonGle = latch.gle;
    result.details.failedReasonText = latch.reason;
    return true;
}

SR::JobResult SRParentEmitWorker::MakeJobResult_(
    const SR::PendingJob& job,
    SR::JobTarget target
) const {
    SR::JobResult result;
    result.key = job.key;

    result.origin = job.origin;
    result.target = target;
    result.state = SR::JobState::Pending;
    return result;
}



void SRParentEmitWorker::SuppressParentTargetAfterWriteFailure_(
    const ParentTargetConfig& targetConfig,

    DWORD gle,
    const std::wstring& reason
) {
    std::lock_guard<std::mutex> lock(failureLatchMutex_);

    if (!targetConfig.enabled) {

        return;
    }

    SR::ParentEmitWorkerFailureState::StreamFailure& latch =
        FailureLatchForStream_(targetConfig.stream);


    if (latch.suppressed) {
        return;
    }

    latch.suppressed = true;
    latch.gle = gle;
    latch.reason = reason;
    if (workerSupervisor_) {
        workerSupervisor_->ReportParentEmitWorkerFailure(
            domain_.config.failure
        );
    }
}


SR::ParentEmitWorkerFailureState::StreamFailure&
SRParentEmitWorker::FailureLatchForStream_(
    ParentStreamType streamType
) noexcept {
    if (streamType == ParentStreamType::Stdout) {
        return domain_.config.failure.workerStdoutFailure;
    }

    return domain_.config.failure.workerStderrFailure;
}

const SR::ParentEmitWorkerFailureState::StreamFailure&
SRParentEmitWorker::FailureLatchForStream_(
    ParentStreamType streamType
) const noexcept {
    if (streamType == ParentStreamType::Stdout) {
        return domain_.config.failure.workerStdoutFailure;
    }

    return domain_.config.failure.workerStderrFailure;
}

bool SRParentEmitWorker::TryEmitParentTarget_(
    const SR::PendingJob& job,
    const WriteConfigSnapshot& writeConfig,
    DWORD* outGle
) {
    if (outGle) {
        *outGle = 0;
    }

    const ParentTargetConfig& targetConfig = writeConfig.targetConfig;


    std::vector<char> bytes;
    std::optional<SR::SRTxtBlockFormatter::FormattedEvent> formattedTxt;
    SR::SRTxtBlockFormatter* formatter = nullptr;

    if (targetConfig.headerEnabled) {
        formatter = &txtFormatters_[
            static_cast<std::size_t>(targetConfig.target)
        ];
        formattedTxt = formatter->FormatEvent(
            job,
            writeConfig.parsingToken,
            writeConfig.executionId,
            writeConfig.stdoutTxtHeaderGranularity,
            writeConfig.stderrChildTxtHeaderGranularity,
            *patternConfigs_
        );
        formattedTxt->AppendTo(bytes);
    } else {
        // Raw presentation retains the original child stream bytes.
        switch (job.payloadType) {
            case SR::JobPayloadType::ChildStdout:
                bytes = job.childStdout.bytes;
                break;
            case SR::JobPayloadType::ChildStderr:
                bytes = job.childStderr.bytes;
                break;
            default:
                if (outGle) {
                    *outGle = ERROR_INVALID_DATA;
                }
                return false;
        }
    }

    if (bytes.empty()) {
        return true;
    }

    bool emitted = false;

    if (IsValidStdoutParentTarget_(targetConfig)) {

        emitted = ParentStdEmitter::TryEmitStdoutBytes(
            bytes.data(),
            bytes.size(),
            outGle
        );
    } else if (IsValidStderrParentTarget_(targetConfig)) {


        emitted = ParentStdEmitter::TryEmitStderrBytes(
            bytes.data(),
            bytes.size(),
            outGle
        );
    } else {
        if (outGle) {
            *outGle = ERROR_INVALID_PARAMETER;
        }
        return false;
    }

    if (!emitted) {
        return false;
    }

    if (formatter) {
        formatter->Commit(*formattedTxt);
    }

    return true;
}

SR::WorkerSummaries SRParentEmitWorker::TakeWorkerSummaries() {
    SR::WorkerSummaries summaries;

    {
        std::lock_guard<std::mutex> lock(workerSummariesMutex_);
        std::swap(summaries, workerSummaries_);
    }

    return summaries;
}
void SRParentEmitWorker::AppendJobResult_(SR::JobResult result) {
    std::lock_guard<std::mutex> lock(jobResultsMutex_);
    jobResults_.push_back(std::move(result));
}
