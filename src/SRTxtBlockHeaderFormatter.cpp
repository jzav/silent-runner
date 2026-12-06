#include "SRTxtBlockHeaderFormatter.h"

#include "SRTimelineEntry.h"
#include "SRTimelineEntrySchemaData.h"
#include "SRTxtBlockHeaderPatternConfigsBuilder.h"

namespace SR {


namespace {

template <typename Data>
std::string FormatTxtHeader_(
    const Data& data,
    const TxtHeaderPatternConfig<Data>& patternConfig
) {
    std::string header;
    header.reserve(256 + data.parsingToken.size());

    for (const auto& entry : patternConfig.entries) {
        header.append(entry.txtSeparatorsBefore);
        entry.txtFormatter(
            header,
            entry.fieldName,
            data
        );
    }

    header.append(patternConfig.txtSeparatorsAtEnd);
    return header;
}

} // namespace

std::string SRTxtBlockHeaderFormatter::FormatSrDiagTxtHeader(
    const SrDiagEntry& entry,
    const std::string& parsingToken,
    const std::wstring& executionId,
    const TxtHeaderPatternConfig<SRTimelineEntrySchemaData::SrDiagData>& patternConfig
) {
    if (patternConfig.entries.empty()) {
        return {};
    }

    SRTimelineEntrySchemaData::SrDiagData data(entry);
    data.parsingToken = parsingToken;
    data.executionId = executionId;
    return FormatTxtHeader_(data, patternConfig);
}


std::string SRTxtBlockHeaderFormatter::FormatChildStdoutTxtHeader(
    const ChildStdoutEntry& entry,
    const std::string& parsingToken,
    const std::wstring& executionId,
    const TxtHeaderPatternConfig<SRTimelineEntrySchemaData::ChildStdoutData>& patternConfig
) {
    if (patternConfig.entries.empty()) {
        return {};
    }

    SRTimelineEntrySchemaData::ChildStdoutData data(entry);
    data.parsingToken = parsingToken;
    data.executionId = executionId;
    return FormatTxtHeader_(data, patternConfig);
}


std::string SRTxtBlockHeaderFormatter::FormatChildStderrTxtHeader(
    const ChildStderrEntry& entry,
    const std::string& parsingToken,
    const std::wstring& executionId,
    const TxtHeaderPatternConfig<SRTimelineEntrySchemaData::ChildStderrData>& patternConfig
) {
    if (patternConfig.entries.empty()) {
        return {};
    }

    SRTimelineEntrySchemaData::ChildStderrData data(entry);
    data.parsingToken = parsingToken;
    data.executionId = executionId;
    return FormatTxtHeader_(data, patternConfig);
}



} // namespace SR
