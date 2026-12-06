#pragma once
#include <array>
#include <cstddef>
#include <iterator>
#include <string>
#include <string_view>

#include "SRTypes.h"
#include "SRTimelineEntrySchemaData.h"
#include "TextHelpers.h"

// =====================================================================================
// SRTimelineEntry formatter/parser field tables
// =====================================================================================
//
// Row order is significant and preserves the current JSONL field order.
//
// The parsing token is TXT-header framing metadata. It is intentionally the final
// TXT-only field in header-capable tables.
//
// Formatter/parser expansion is responsible for:
// - skipping rows disabled for the selected format,
// - inserting/consuming JSON separators around schema fields,
// - supplying the schema data object and format-specific state.
//
//
// Table columns:
//   (member,
//    fieldName,
//
//    jsonEnabled,
//    jsonFormatter,
//    jsonParser,
//
//    txtEnabled,
//    txtFormatter,
//    txtParser,
//    txtSeparatorsBefore)
//
// txtSeparatorsBefore is the exact byte sequence emitted/consumed
// before an enabled TXT field. Use "" for no separators.

#define SR_TIMELINE_SR_DIAG_SCHEMA_FIELD_TABLE(X) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::payloadType, \
        "type", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        true, \
        TextHelpers::AppendTxtUpperStringField, \
        TextHelpers::TryParseTxtStringField, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::timestampUtc, \
        "tsUtc", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        true, \
        TextHelpers::AppendTxtWideStringField, \
        TextHelpers::TryParseTxtWideStringField, \
        " " \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::executionId, \
        "executionId", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        true, \
        TextHelpers::AppendTxtWideStringField, \
        TextHelpers::TryParseTxtWideStringField, \
        " " \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::phase, \
        "phase", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        true, \
        TextHelpers::AppendTxtUpperWideStringField, \
        TextHelpers::TryParseTxtWideStringField, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::phaseOrderNo, \
        "phaseOrderNo", \
        \
        true, \
        TextHelpers::AppendJsonUInt64Field, \
        TextHelpers::TryParseJsonUInt64Field, \
        \
        true, \
        TextHelpers::AppendTxtUInt64Field, \
        TextHelpers::TryParseTxtUInt64Field, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::eventOrderNo, \
        "eventOrderNo", \
        \
        true, \
        TextHelpers::AppendJsonUInt64Field, \
        TextHelpers::TryParseJsonUInt64Field, \
        \
        true, \
        TextHelpers::AppendTxtUInt64Field, \
        TextHelpers::TryParseTxtUInt64Field, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::payloadDropped, \
        "payloadDropped", \
        \
        true, \
        TextHelpers::AppendJsonBoolField, \
        TextHelpers::TryParseJsonBoolField, \
        \
        true, \
        TextHelpers::AppendTxtUpperBoolField, \
        TextHelpers::TryParseTxtBoolField, \
        " " \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::payloadByteCount, \
        "payloadByteCount", \
        \
        true, \
        TextHelpers::AppendJsonUInt64Field, \
        TextHelpers::TryParseJsonUInt64Field, \
        \
        true, \
        TextHelpers::AppendTxtUInt64Field, \
        TextHelpers::TryParseTxtUInt64Field, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::payloadRepresentation, \
        "payloadRepresentation", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        false, \
        nullptr, \
        nullptr, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::payloadText, \
        "payloadText", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        false, \
        nullptr, \
        nullptr, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::payloadBase64, \
        "payloadBase64", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        false, \
        nullptr, \
        nullptr, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::severity, \
        "severity", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        true, \
        TextHelpers::AppendTxtUpperWideStringField, \
        TextHelpers::TryParseTxtWideStringField, \
        " " \
    ) \
    X( \
        &SRTimelineEntrySchemaData::SrDiagData::parsingToken, \
        "parsingToken", \
        \
        false, \
        nullptr, \
        nullptr, \
        \
        true, \
        TextHelpers::AppendTxtStringField, \
        TextHelpers::TryParseTxtStringField, \
        " " \
    )

#define SR_TIMELINE_CHILD_STDOUT_SCHEMA_FIELD_TABLE(X) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::payloadType, \
        "type", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        true, \
        TextHelpers::AppendTxtUpperStringField, \
        TextHelpers::TryParseTxtStringField, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::timestampUtc, \
        "tsUtc", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        true, \
        TextHelpers::AppendTxtWideStringField, \
        TextHelpers::TryParseTxtWideStringField, \
        " " \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::executionId, \
        "executionId", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        true, \
        TextHelpers::AppendTxtWideStringField, \
        TextHelpers::TryParseTxtWideStringField, \
        " " \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::phase, \
        "phase", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        true, \
        TextHelpers::AppendTxtUpperWideStringField, \
        TextHelpers::TryParseTxtWideStringField, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::phaseOrderNo, \
        "phaseOrderNo", \
        \
        true, \
        TextHelpers::AppendJsonUInt64Field, \
        TextHelpers::TryParseJsonUInt64Field, \
        \
        true, \
        TextHelpers::AppendTxtUInt64Field, \
        TextHelpers::TryParseTxtUInt64Field, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::eventOrderNo, \
        "eventOrderNo", \
        \
        true, \
        TextHelpers::AppendJsonUInt64Field, \
        TextHelpers::TryParseJsonUInt64Field, \
        \
        true, \
        TextHelpers::AppendTxtUInt64Field, \
        TextHelpers::TryParseTxtUInt64Field, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::payloadDropped, \
        "payloadDropped", \
        \
        true, \
        TextHelpers::AppendJsonBoolField, \
        TextHelpers::TryParseJsonBoolField, \
        \
        true, \
        TextHelpers::AppendTxtUpperBoolField, \
        TextHelpers::TryParseTxtBoolField, \
        " " \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::payloadByteCount, \
        "payloadByteCount", \
        \
        true, \
        TextHelpers::AppendJsonUInt64Field, \
        TextHelpers::TryParseJsonUInt64Field, \
        \
        true, \
        TextHelpers::AppendTxtUInt64Field, \
        TextHelpers::TryParseTxtUInt64Field, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::payloadRepresentation, \
        "payloadRepresentation", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        false, \
        nullptr, \
        nullptr, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::payloadText, \
        "payloadText", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        false, \
        nullptr, \
        nullptr, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::payloadBase64, \
        "payloadBase64", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        false, \
        nullptr, \
        nullptr, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStdoutData::parsingToken, \
        "parsingToken", \
        \
        false, \
        nullptr, \
        nullptr, \
        \
        true, \
        TextHelpers::AppendTxtStringField, \
        TextHelpers::TryParseTxtStringField, \
        " " \
    )

#define SR_TIMELINE_CHILD_STDERR_SCHEMA_FIELD_TABLE(X) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::payloadType, \
        "type", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        true, \
        TextHelpers::AppendTxtUpperStringField, \
        TextHelpers::TryParseTxtStringField, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::timestampUtc, \
        "tsUtc", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        true, \
        TextHelpers::AppendTxtWideStringField, \
        TextHelpers::TryParseTxtWideStringField, \
        " " \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::executionId, \
        "executionId", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        true, \
        TextHelpers::AppendTxtWideStringField, \
        TextHelpers::TryParseTxtWideStringField, \
        " " \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::phase, \
        "phase", \
        \
        true, \
        TextHelpers::AppendJsonWideStringField, \
        TextHelpers::TryParseJsonWideStringField, \
        \
        true, \
        TextHelpers::AppendTxtUpperWideStringField, \
        TextHelpers::TryParseTxtWideStringField, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::phaseOrderNo, \
        "phaseOrderNo", \
        \
        true, \
        TextHelpers::AppendJsonUInt64Field, \
        TextHelpers::TryParseJsonUInt64Field, \
        \
        true, \
        TextHelpers::AppendTxtUInt64Field, \
        TextHelpers::TryParseTxtUInt64Field, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::eventOrderNo, \
        "eventOrderNo", \
        \
        true, \
        TextHelpers::AppendJsonUInt64Field, \
        TextHelpers::TryParseJsonUInt64Field, \
        \
        true, \
        TextHelpers::AppendTxtUInt64Field, \
        TextHelpers::TryParseTxtUInt64Field, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::payloadDropped, \
        "payloadDropped", \
        \
        true, \
        TextHelpers::AppendJsonBoolField, \
        TextHelpers::TryParseJsonBoolField, \
        \
        true, \
        TextHelpers::AppendTxtUpperBoolField, \
        TextHelpers::TryParseTxtBoolField, \
        " " \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::payloadByteCount, \
        "payloadByteCount", \
        \
        true, \
        TextHelpers::AppendJsonUInt64Field, \
        TextHelpers::TryParseJsonUInt64Field, \
        \
        true, \
        TextHelpers::AppendTxtUInt64Field, \
        TextHelpers::TryParseTxtUInt64Field, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::payloadRepresentation, \
        "payloadRepresentation", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        false, \
        nullptr, \
        nullptr, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::payloadText, \
        "payloadText", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        false, \
        nullptr, \
        nullptr, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::payloadBase64, \
        "payloadBase64", \
        \
        true, \
        TextHelpers::AppendJsonStringField, \
        TextHelpers::TryParseJsonStringField, \
        \
        false, \
        nullptr, \
        nullptr, \
        "" \
    ) \
    X( \
        &SRTimelineEntrySchemaData::ChildStderrData::parsingToken, \
        "parsingToken", \
        \
        false, \
        nullptr, \
        nullptr, \
        \
        true, \
        TextHelpers::AppendTxtStringField, \
        TextHelpers::TryParseTxtStringField, \
        " " \
    )

namespace SR {

// =====================================================================================
// Compile-time TXT header layouts
// =====================================================================================

template <typename Data>
using TxtHeaderFieldFormatter = void (*)(
    std::string&,
    const char*,
    const Data&
);

template <typename Data>
struct TxtHeaderLayoutEntry {
    const char* fieldName;
    TxtHeaderFieldFormatter<Data> txtFormatter;
    std::string_view txtSeparatorsBefore;
};

template <typename Data, std::size_t Count>
struct TxtHeaderLayout {
    // Canonical TXT headers start with the type field and end with LF.
    std::string_view txtSeparatorsAtStart = "";
    std::array<TxtHeaderLayoutEntry<Data>, Count> entries{};
    std::string_view txtSeparatorsAtEnd = "\n";
};

namespace TxtHeaderLayoutDetail {

template <auto Formatter, auto Member, typename Data>
void AppendTxtField_(
    std::string& header,
    const char* fieldName,
    const Data& data
) {
    Formatter(header, fieldName, data.*Member);
}

template <bool Enabled, auto Formatter, auto Member,
          typename Data, std::size_t Count>
constexpr void AddTxtHeaderLayoutEntry_(
    TxtHeaderLayout<Data, Count>& layout,
    std::size_t& index,
    const char* fieldName,
    std::string_view txtSeparatorsBefore
) noexcept {
    if constexpr (Enabled) {
        layout.entries[index++] = {
            fieldName,
            &AppendTxtField_<Formatter, Member, Data>,
            txtSeparatorsBefore
        };
    }
}

} // namespace TxtHeaderLayoutDetail

#define SR_X_COUNT_TXT_FIELD(member, fieldName, jsonEnabled, jsonFormatter, jsonParser, txtEnabled, txtFormatter, txtParser, txtSeparatorsBefore) \
    + (txtEnabled ? 1 : 0)

#define SR_X_ADD_TXT_FIELD(member, fieldName, jsonEnabled, jsonFormatter, jsonParser, txtEnabled, txtFormatter, txtParser, txtSeparatorsBefore) \
    TxtHeaderLayoutDetail::AddTxtHeaderLayoutEntry_<txtEnabled, txtFormatter, member>( \
        layout, index, fieldName, txtSeparatorsBefore \
    );

inline constexpr auto kSrDiagTxtLayout = []() constexpr {
    TxtHeaderLayout<SRTimelineEntrySchemaData::SrDiagData,
        0 SR_TIMELINE_SR_DIAG_SCHEMA_FIELD_TABLE(SR_X_COUNT_TXT_FIELD)> layout{};
    std::size_t index = 0;
    SR_TIMELINE_SR_DIAG_SCHEMA_FIELD_TABLE(SR_X_ADD_TXT_FIELD)
    return layout;
}();

inline constexpr auto kChildStdoutTxtLayout = []() constexpr {
    TxtHeaderLayout<SRTimelineEntrySchemaData::ChildStdoutData,
        0 SR_TIMELINE_CHILD_STDOUT_SCHEMA_FIELD_TABLE(SR_X_COUNT_TXT_FIELD)> layout{};
    std::size_t index = 0;
    SR_TIMELINE_CHILD_STDOUT_SCHEMA_FIELD_TABLE(SR_X_ADD_TXT_FIELD)
    return layout;
}();

inline constexpr auto kChildStderrTxtLayout = []() constexpr {
    TxtHeaderLayout<SRTimelineEntrySchemaData::ChildStderrData,
        0 SR_TIMELINE_CHILD_STDERR_SCHEMA_FIELD_TABLE(SR_X_COUNT_TXT_FIELD)> layout{};
    std::size_t index = 0;
    SR_TIMELINE_CHILD_STDERR_SCHEMA_FIELD_TABLE(SR_X_ADD_TXT_FIELD)
    return layout;
}();

#undef SR_X_ADD_TXT_FIELD
#undef SR_X_COUNT_TXT_FIELD

// =====================================================================================
// TXT header pattern validation collections
// =====================================================================================

namespace TxtHeaderLayoutDetail {

template <std::size_t Capacity>
struct TxtHeaderFieldCollection {
    std::array<std::string_view, Capacity> fields{};
    std::size_t count = 0;
};

template <std::size_t Capacity, typename Data, std::size_t Count>
constexpr void AddUniqueTxtHeaderFields_(
    TxtHeaderFieldCollection<Capacity>& collection,
    const TxtHeaderLayout<Data, Count>& layout
) noexcept {
    for (const auto& entry : layout.entries) {
        const std::string_view fieldName = entry.fieldName;
        bool found = false;
        for (std::size_t index = 0; index < collection.count; ++index) {
            if (collection.fields[index] == fieldName) {
                found = true;
                break;
            }
        }
        if (!found) {
            collection.fields[collection.count++] = fieldName;
        }
    }
}

} // namespace TxtHeaderLayoutDetail

inline constexpr auto kTxtHeaderPatternFields = []() constexpr {
    constexpr auto collection = []() constexpr {
        TxtHeaderLayoutDetail::TxtHeaderFieldCollection<
            kSrDiagTxtLayout.entries.size() +
            kChildStdoutTxtLayout.entries.size() +
            kChildStderrTxtLayout.entries.size()> result{};
        TxtHeaderLayoutDetail::AddUniqueTxtHeaderFields_(result, kSrDiagTxtLayout);
        TxtHeaderLayoutDetail::AddUniqueTxtHeaderFields_(result, kChildStdoutTxtLayout);
        TxtHeaderLayoutDetail::AddUniqueTxtHeaderFields_(result, kChildStderrTxtLayout);
        return result;
    }();

    std::array<std::string_view, collection.count> fields{};
    for (std::size_t index = 0; index < fields.size(); ++index) {
        fields[index] = collection.fields[index];
    }
    return fields;
}();

inline constexpr auto kTxtHeaderPatternTokens = []() constexpr {
    std::array<std::string_view,
        kTxtHeaderPatternFields.size() + std::size(kTxtHeaderSeparatorLayout)> tokens{};
    std::size_t index = 0;
    for (const auto fieldName : kTxtHeaderPatternFields) {
        tokens[index++] = fieldName;
    }
    for (const auto& separator : kTxtHeaderSeparatorLayout) {
        tokens[index++] = separator.token;
    }
    return tokens;
}();

} // namespace SR
