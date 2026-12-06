#pragma once

#include <string>

#include "SRTimelineEntrySchemaData.h"


namespace SR {

struct SrDiagEntry;
struct ChildStdoutEntry;
struct ChildStderrEntry;


template <typename Data>
struct TxtHeaderPatternConfig;

// Formats TXT block headers using prepared pattern configurations.
// Includes internal and trailing header separators.
// The block formatter handles leading separators and block boundaries.
class SRTxtBlockHeaderFormatter {
public:
    static std::string FormatSrDiagTxtHeader(
        const SrDiagEntry& entry,
        const std::string& parsingToken,
        const std::wstring& executionId,
        const TxtHeaderPatternConfig<SRTimelineEntrySchemaData::SrDiagData>& patternConfig
    );

    static std::string FormatChildStdoutTxtHeader(
        const ChildStdoutEntry& entry,
        const std::string& parsingToken,
        const std::wstring& executionId,
        const TxtHeaderPatternConfig<SRTimelineEntrySchemaData::ChildStdoutData>& patternConfig
    );

    static std::string FormatChildStderrTxtHeader(
        const ChildStderrEntry& entry,
        const std::string& parsingToken,
        const std::wstring& executionId,
        const TxtHeaderPatternConfig<SRTimelineEntrySchemaData::ChildStderrData>& patternConfig
    );
};


} // namespace SR
