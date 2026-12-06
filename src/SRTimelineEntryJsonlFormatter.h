#pragma once

#include <string>
#include "SRTypes.h"


namespace SR {

struct SrDiagEntry;
struct ChildStdoutEntry;
struct ChildStderrEntry;


// Formats a single JSONL record for each timeline entry.
// The returned JSON object does not include a terminating LF.
// Target selection and physical writing are handled by the caller.
class SRTimelineEntryJsonlFormatter {
public:

    // Formats one complete JSON object without the terminating LF.
    static std::string FormatJsonLine(
        const SrDiagEntry& entry,
        JsonlPayloadRepresentation payloadRepresentationMode,
        const std::wstring& executionId
    );
    static std::string FormatJsonLine(
        const ChildStdoutEntry& entry,
        JsonlPayloadRepresentation payloadRepresentationMode,
        const std::wstring& executionId
    );
    static std::string FormatJsonLine(
        const ChildStderrEntry& entry,
        JsonlPayloadRepresentation payloadRepresentationMode,
        const std::wstring& executionId
    );
};


} // namespace SR
