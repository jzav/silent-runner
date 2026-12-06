#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "SRTypes.h"
#include "SRTimelineEntrySchema.h"

namespace SR {

template <typename Data>
struct TxtHeaderPatternConfigEntry {
    const char* fieldName;
    TxtHeaderFieldFormatter<Data> txtFormatter;
    std::string txtSeparatorsBefore;
};

template <typename Data>
struct TxtHeaderPatternConfig {
    std::string txtSeparatorsAtStart;
    std::vector<TxtHeaderPatternConfigEntry<Data>> entries;
    std::string txtSeparatorsAtEnd;
};

} // namespace SR

class SRTxtBlockHeaderPatternConfigsBuilder {
public:
    bool Init(
        const SR::SRTxtBlockHeaderPatternConfigsBuilderConfig& config
    );

    const SR::TxtHeaderPatternConfig<SR::SRTimelineEntrySchemaData::SrDiagData>&
        SrDiagPatternConfig() const noexcept;
    const SR::TxtHeaderPatternConfig<SR::SRTimelineEntrySchemaData::ChildStdoutData>&
        ChildStdoutPatternConfig() const noexcept;
    const SR::TxtHeaderPatternConfig<SR::SRTimelineEntrySchemaData::ChildStderrData>&
        ChildStderrPatternConfig() const noexcept;
    bool IncludesParsingToken() const noexcept;
    std::string_view AutomaticNewline() const noexcept;

    std::wstring err;

private:
    bool Validate(
        std::wstring_view pattern,
        std::vector<std::string_view>& tokens
    );

    SR::TxtHeaderPatternConfig<SR::SRTimelineEntrySchemaData::SrDiagData>
        srDiagPatternConfig_;
    SR::TxtHeaderPatternConfig<SR::SRTimelineEntrySchemaData::ChildStdoutData>
        childStdoutPatternConfig_;
    SR::TxtHeaderPatternConfig<SR::SRTimelineEntrySchemaData::ChildStderrData>
        childStderrPatternConfig_;
    std::string_view automaticNewline_ = "\n";
};
