#include "SRTxtBlockHeaderPatternConfigsBuilder.h"

#include <algorithm>
#include <iterator>

#include "TextHelpers.h"

namespace {

struct ParsedTxtHeaderPatternField {
    std::string_view fieldName;
    std::string txtSeparatorsBefore;
};

struct ParsedTxtHeaderPattern {
    std::string txtSeparatorsAtStart;
    std::vector<ParsedTxtHeaderPatternField> fields;
    std::string txtSeparatorsAtEnd;
    std::string_view automaticNewline = "\n";
};

ParsedTxtHeaderPattern ParseValidatedPattern_(
    const std::vector<std::string_view>& tokens
) {
    ParsedTxtHeaderPattern pattern;
    std::string pendingSeparators;

    for (const auto token : tokens) {
        const auto separator = std::find_if(
            std::begin(SR::kTxtHeaderSeparatorLayout),
            std::end(SR::kTxtHeaderSeparatorLayout),
            [token](const auto& entry) {
                return entry.token == token;
            }
        );

        if (separator == std::end(SR::kTxtHeaderSeparatorLayout)) {
            pattern.fields.push_back({token, {}});
            pattern.fields.back().txtSeparatorsBefore.swap(pendingSeparators);
            continue;
        }

        if (pattern.fields.empty()) {
            pattern.txtSeparatorsAtStart.append(separator->bytes);
        } else {
            pendingSeparators.append(separator->bytes);
        }

        if (separator->token == "crlf") {
            pattern.automaticNewline = separator->bytes;
        }
    }

    // Separators not followed by another metadata field form the suffix.
    pattern.txtSeparatorsAtEnd.swap(pendingSeparators);

    return pattern;
}

template <typename Data, std::size_t Count>
SR::TxtHeaderPatternConfig<Data> BuildDefaultPatternConfig_(
    const SR::TxtHeaderLayout<Data, Count>& layout
) {
    SR::TxtHeaderPatternConfig<Data> config;
    config.txtSeparatorsAtStart = layout.txtSeparatorsAtStart;
    config.entries.reserve(layout.entries.size());

    for (const auto& entry : layout.entries) {
        config.entries.push_back({
            entry.fieldName,
            entry.txtFormatter,
            std::string(entry.txtSeparatorsBefore)
        });
    }

    config.txtSeparatorsAtEnd = layout.txtSeparatorsAtEnd;
    return config;
}

template <typename Data>
struct SupportedTxtHeaderPatternField {
    const SR::TxtHeaderLayoutEntry<Data>* layoutEntry;
    std::string_view txtSeparatorsBefore;
};

template <typename Data, std::size_t Count>
std::vector<SupportedTxtHeaderPatternField<Data>> SelectSupportedPatternFields_(
    const SR::TxtHeaderLayout<Data, Count>& layout,
    const ParsedTxtHeaderPattern& pattern
) {
    std::vector<SupportedTxtHeaderPatternField<Data>> supportedFields;
    supportedFields.reserve(pattern.fields.size());

    for (const auto& field : pattern.fields) {
        const auto entry = std::find_if(
            layout.entries.begin(),
            layout.entries.end(),
            [&field](const auto& layoutEntry) {
                return layoutEntry.fieldName == field.fieldName;
            }
        );

        if (entry == layout.entries.end()) {
            continue;
        }

        supportedFields.push_back({
            &*entry,
            field.txtSeparatorsBefore
        });
    }

    return supportedFields;
}

template <typename Data, std::size_t Count>
SR::TxtHeaderPatternConfig<Data> BuildCustomPatternConfig_(
    const SR::TxtHeaderLayout<Data, Count>& layout,
    const ParsedTxtHeaderPattern& pattern
) {
    SR::TxtHeaderPatternConfig<Data> config;
    const auto supportedFields = SelectSupportedPatternFields_(layout, pattern);

    // Rule 1 - No Supported Metadata Fields
    // Produce an empty header, including its separators.
    if (supportedFields.empty()) {
        return config;
    }

    config.entries.reserve(supportedFields.size());

    // Rule 2 - Beginning
    // Preserve the original leading separators and include the first
    // supported metadata field without its preceding internal separators.
    config.txtSeparatorsAtStart = pattern.txtSeparatorsAtStart;
    const auto& firstField = supportedFields.front();
    config.entries.push_back({
        firstField.layoutEntry->fieldName,
        firstField.layoutEntry->txtFormatter,
        {}
    });

    // Rule 3 - Middle
    // Include each subsequent supported metadata field together with
    // its immediately preceding separators from the original pattern.
    for (std::size_t index = 1; index < supportedFields.size(); ++index) {
        const auto& field = supportedFields[index];
        config.entries.push_back({
            field.layoutEntry->fieldName,
            field.layoutEntry->txtFormatter,
            std::string(field.txtSeparatorsBefore)
        });
    }

    // Rule 4 - End
    // Preserve the original trailing separators.
    config.txtSeparatorsAtEnd = pattern.txtSeparatorsAtEnd;

    return config;
}

} // namespace

bool SRTxtBlockHeaderPatternConfigsBuilder::Init(
    const SR::SRTxtBlockHeaderPatternConfigsBuilderConfig& config
) {
    err.clear();

    if (!config.txtHeaderPatternSpecified) {
        srDiagPatternConfig_ = BuildDefaultPatternConfig_(SR::kSrDiagTxtLayout);
        childStdoutPatternConfig_ = BuildDefaultPatternConfig_(SR::kChildStdoutTxtLayout);
        childStderrPatternConfig_ = BuildDefaultPatternConfig_(SR::kChildStderrTxtLayout);
        automaticNewline_ = "\n";
        return true;
    }

    std::vector<std::string_view> tokens;
    if (!Validate(config.txtHeaderPattern, tokens)) {
        return false;
    }

    const auto pattern = ParseValidatedPattern_(tokens);

    srDiagPatternConfig_ = BuildCustomPatternConfig_(SR::kSrDiagTxtLayout, pattern);
    childStdoutPatternConfig_ = BuildCustomPatternConfig_(SR::kChildStdoutTxtLayout, pattern);
    childStderrPatternConfig_ = BuildCustomPatternConfig_(SR::kChildStderrTxtLayout, pattern);
    automaticNewline_ = pattern.automaticNewline;

    return true;
}

bool SRTxtBlockHeaderPatternConfigsBuilder::Validate(
    std::wstring_view pattern,
    std::vector<std::string_view>& tokens
) {
    bool hasMetadataField = false;
    bool hasLf = false;
    bool hasCrlf = false;

    std::size_t position = 0;

    while (true) {
        const std::size_t nextPosition = pattern.find(L'+', position);
        const std::wstring_view token = pattern.substr(
            position,
            nextPosition == std::wstring_view::npos
                ? std::wstring_view::npos
                : nextPosition - position
        );

        if (token.empty()) {
            err = L"Invalid --txt-header-pattern: empty token";
            return false;
        }

        const auto matchedToken = std::find_if(
            SR::kTxtHeaderPatternTokens.begin(),
            SR::kTxtHeaderPatternTokens.end(),
            [token](std::string_view expected) {
                return TextHelpers::EqualsOrdinalIgnoreCase(token, expected);
            }
        );

        if (matchedToken == SR::kTxtHeaderPatternTokens.end()) {
            err = L"Invalid --txt-header-pattern: unknown token '" +
                std::wstring(token) + L"'";
            return false;
        }

        // Store canonical names backed by the static token collection.
        const std::string_view canonicalToken = *matchedToken;
        tokens.push_back(canonicalToken);

        if (std::find(
                SR::kTxtHeaderPatternFields.begin(),
                SR::kTxtHeaderPatternFields.end(),
                canonicalToken
            ) != SR::kTxtHeaderPatternFields.end()) {
            hasMetadataField = true;
        }

        if (canonicalToken == "lf") {
            hasLf = true;
        }

        if (canonicalToken == "crlf") {
            hasCrlf = true;
        }

        if (hasLf && hasCrlf) {
            err = L"Invalid --txt-header-pattern: lf and crlf cannot be combined";
            return false;
        }

        if (nextPosition == std::wstring_view::npos) {
            break;
        }

        position = nextPosition + 1;
    }

    if (!hasMetadataField) {
        err = L"Invalid --txt-header-pattern: at least one metadata field is required";
        return false;
    }

    return true;
}

const SR::TxtHeaderPatternConfig<SR::SRTimelineEntrySchemaData::SrDiagData>&
SRTxtBlockHeaderPatternConfigsBuilder::SrDiagPatternConfig() const noexcept {
    return srDiagPatternConfig_;
}

const SR::TxtHeaderPatternConfig<SR::SRTimelineEntrySchemaData::ChildStdoutData>&
SRTxtBlockHeaderPatternConfigsBuilder::ChildStdoutPatternConfig() const noexcept {
    return childStdoutPatternConfig_;
}

const SR::TxtHeaderPatternConfig<SR::SRTimelineEntrySchemaData::ChildStderrData>&
SRTxtBlockHeaderPatternConfigsBuilder::ChildStderrPatternConfig() const noexcept {
    return childStderrPatternConfig_;
}

bool SRTxtBlockHeaderPatternConfigsBuilder::IncludesParsingToken() const noexcept {
    // Inspect the effective pattern configs, including the default patterns.
    const auto includesParsingToken = [](const auto& config) {
        return std::any_of(
            config.entries.begin(),
            config.entries.end(),
            [](const auto& entry) {
                return std::string_view(entry.fieldName) == "parsingToken";
            }
        );
    };
    return includesParsingToken(srDiagPatternConfig_) ||
           includesParsingToken(childStdoutPatternConfig_) ||
           includesParsingToken(childStderrPatternConfig_);
}

std::string_view SRTxtBlockHeaderPatternConfigsBuilder::AutomaticNewline() const noexcept {
    return automaticNewline_;
}
