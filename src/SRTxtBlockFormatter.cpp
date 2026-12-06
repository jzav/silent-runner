#include "SRTxtBlockFormatter.h"

#include "SRPendingJobTypes.h"
#include "SRTxtBlockHeaderFormatter.h"
#include "SRTxtBlockHeaderPatternConfigsBuilder.h"
#include "TextHelpers.h"

namespace SR {

const char* SRTxtBlockFormatter::FormattedEvent::PayloadData() const noexcept {
    return childPayload ? childPayload->data() : diagnosticPayload.data();
}

std::size_t SRTxtBlockFormatter::FormattedEvent::PayloadSize() const noexcept {
    return childPayload ? childPayload->size() : diagnosticPayload.size();
}

bool SRTxtBlockFormatter::FormattedEvent::HasOutput() const noexcept {
    return !prefix.empty() ||
           PayloadSize() != 0 ||
           !diagnosticNewline.empty();
}

void SRTxtBlockFormatter::FormattedEvent::AppendTo(
    std::vector<char>& bytes
) const {
    bytes.insert(bytes.end(), prefix.begin(), prefix.end());

    const std::size_t payloadSize = PayloadSize();
    if (payloadSize != 0) {
        const char* payloadData = PayloadData();
        bytes.insert(bytes.end(), payloadData, payloadData + payloadSize);
    }

    if (!diagnosticNewline.empty()) {
        bytes.insert(
            bytes.end(),
            diagnosticNewline.begin(),
            diagnosticNewline.end()
        );
    }
}

SRTxtBlockFormatter::FormattedEvent SRTxtBlockFormatter::FormatEvent(
    const PendingJob& job,
    const std::string& parsingToken,
    const std::wstring& executionId,
    ChildTxtHeaderGranularity stdoutGranularity,
    ChildTxtHeaderGranularity stderrGranularity,
    const SRTxtBlockHeaderPatternConfigsBuilder& patternConfigs
) const {
    FormattedEvent formatted;
    formatted.payloadType = job.payloadType;

    const bool isFirstBlock = !lastWrittenPayloadType_.has_value();
    const bool startsNewBlock =
        isFirstBlock || *lastWrittenPayloadType_ != job.payloadType;
    const std::string_view automaticNewline =
        patternConfigs.AutomaticNewline();

    bool headerRequired = false;
    std::string_view txtSeparatorsAtStart;
    std::string header;

    switch (job.payloadType) {
        case JobPayloadType::SrDiag: {
            headerRequired = true;
            const auto& patternConfig =
                patternConfigs.SrDiagPatternConfig();

            txtSeparatorsAtStart = patternConfig.txtSeparatorsAtStart;
            header = SRTxtBlockHeaderFormatter::FormatSrDiagTxtHeader(
                job.srDiag,
                parsingToken,
                executionId,
                patternConfig
            );

            formatted.diagnosticPayload = TextHelpers::Utf16ToUtf8(
                job.srDiag.message
            );
            formatted.diagnosticNewline = automaticNewline;
            break;
        }

        case JobPayloadType::ChildStdout:
            headerRequired =
                stdoutGranularity == ChildTxtHeaderGranularity::Event ||
                startsNewBlock;
            if (headerRequired) {
                const auto& patternConfig =
                    patternConfigs.ChildStdoutPatternConfig();

                txtSeparatorsAtStart = patternConfig.txtSeparatorsAtStart;
                header = SRTxtBlockHeaderFormatter::FormatChildStdoutTxtHeader(
                    job.childStdout,
                    parsingToken,
                    executionId,
                    patternConfig
                );
            }
            formatted.childPayload = &job.childStdout.bytes;
            break;

        case JobPayloadType::ChildStderr:
            headerRequired =
                stderrGranularity == ChildTxtHeaderGranularity::Event ||
                startsNewBlock;
            if (headerRequired) {
                const auto& patternConfig =
                    patternConfigs.ChildStderrPatternConfig();

                txtSeparatorsAtStart = patternConfig.txtSeparatorsAtStart;
                header = SRTxtBlockHeaderFormatter::FormatChildStderrTxtHeader(
                    job.childStderr,
                    parsingToken,
                    executionId,
                    patternConfig
                );
            }
            formatted.childPayload = &job.childStderr.bytes;
            break;
    }

    if (headerRequired) {
        // Ensure a line boundary before the next header without
        // modifying the original child payload.
        if (!atLineStart_) {
            formatted.prefix.append(automaticNewline);
        }

        // Suppress the configured leading separators on the first block.
        if (!isFirstBlock) {
            formatted.prefix.append(txtSeparatorsAtStart);
        }

        formatted.prefix += header;
    }

    // Derive the next line position from the actual output bytes.
    if (!formatted.diagnosticNewline.empty()) {
        formatted.nextAtLineStart =
            formatted.diagnosticNewline.back() == '\n';
    } else if (formatted.PayloadSize() != 0) {
        formatted.nextAtLineStart =
            formatted.PayloadData()[formatted.PayloadSize() - 1] == '\n';
    } else if (!formatted.prefix.empty()) {
        formatted.nextAtLineStart =
            formatted.prefix.back() == '\n';
    } else {
        formatted.nextAtLineStart = atLineStart_;
    }

    return formatted;
}

void SRTxtBlockFormatter::Commit(const FormattedEvent& formatted) noexcept {
    // Events without output bytes must not change presentation state.
    if (!formatted.HasOutput()) {
        return;
    }

    lastWrittenPayloadType_ = formatted.payloadType;
    atLineStart_ = formatted.nextAtLineStart;
}

void SRTxtBlockFormatter::Reset() noexcept {
    lastWrittenPayloadType_.reset();
    atLineStart_ = true;
}

} // namespace SR
