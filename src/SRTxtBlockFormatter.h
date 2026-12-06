#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "SRJobTypes.h"

class SRTxtBlockHeaderPatternConfigsBuilder;

namespace SR {

struct PendingJob;

// Builds Headered TXT presentation for one output target.
// Each instance independently tracks block boundaries and line position.
// Formatting does not change state; Commit() follows a successful write.
class SRTxtBlockFormatter {
public:
    struct FormattedEvent {
        std::string prefix;
        std::string diagnosticPayload;
        const std::vector<char>* childPayload = nullptr; // non-owning
        std::string_view diagnosticNewline;
        JobPayloadType payloadType = JobPayloadType::SrDiag;
        bool nextAtLineStart = true;

        const char* PayloadData() const noexcept;
        std::size_t PayloadSize() const noexcept;
        bool HasOutput() const noexcept;
        void AppendTo(std::vector<char>& bytes) const;
    };

    FormattedEvent FormatEvent(
        const PendingJob& job,
        const std::string& parsingToken,
        const std::wstring& executionId,
        ChildTxtHeaderGranularity stdoutGranularity,
        ChildTxtHeaderGranularity stderrGranularity,
        const SRTxtBlockHeaderPatternConfigsBuilder& patternConfigs
    ) const;

    void Commit(const FormattedEvent& formatted) noexcept;
    void Reset() noexcept;

private:
    std::optional<JobPayloadType> lastWrittenPayloadType_;
    bool atLineStart_ = true;
};

} // namespace SR
