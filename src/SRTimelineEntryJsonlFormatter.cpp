#include "SRTimelineEntryJsonlFormatter.h"

#include <cstddef>
#include <cstdint>
#include <string>

#include "SRTimelineEntry.h"
#include "SRTimelineEntrySchema.h"
#include "SRTimelineEntrySchemaData.h"


#include "TextHelpers.h"

namespace SR {


namespace {

// Templated helpers allow disabled schema rows to use nullptr formatters.
// if constexpr prevents instantiation of the disabled formatter call.
template <
    bool enabled,
    typename Formatter,
    typename Data,
    typename Member
>
void AppendJsonField_(
    std::string& line,
    bool& firstField,
    const char* fieldName,
    Formatter formatter,
    const Data& data,
    Member member
) {
    if constexpr (enabled) {
        if (!firstField) {
            line += ",";
        }
        formatter(line, fieldName, data.*member);
        firstField = false;
    }
}

std::string FormatSrDiagJsonLine_(
    const SRTimelineEntrySchemaData::SrDiagData& data
) {

    std::string line;
    line.reserve(320 + data.payloadText.size() + data.payloadBase64.size());
    line += "{";

    bool firstField = true;

#define SR_APPEND_JSON_FIELD_( \
    member, \
    fieldName, \
    jsonEnabled, \
    jsonFormatter, \
    jsonParser, \
    txtEnabled, \
    txtFormatter, \
    txtParser, \
    txtSeparatorsBefore \
) \
    AppendJsonField_<jsonEnabled>( \
        line, \
        firstField, \
        fieldName, \
        jsonFormatter, \
        data, \
        member \
    );


    SR_TIMELINE_SR_DIAG_SCHEMA_FIELD_TABLE(

        SR_APPEND_JSON_FIELD_
    )

#undef SR_APPEND_JSON_FIELD_

    line += "}";
    return line;
}

std::string FormatChildStdoutJsonLine_(
    const SRTimelineEntrySchemaData::ChildStdoutData& data
) {

    std::string line;
    line.reserve(320 + data.payloadText.size() + data.payloadBase64.size());
    line += "{";

    bool firstField = true;

#define SR_APPEND_JSON_FIELD_( \
    member, \
    fieldName, \
    jsonEnabled, \
    jsonFormatter, \
    jsonParser, \
    txtEnabled, \
    txtFormatter, \
    txtParser, \
    txtSeparatorsBefore \
) \
    AppendJsonField_<jsonEnabled>( \
        line, \
        firstField, \
        fieldName, \
        jsonFormatter, \
        data, \
        member \
    );


    SR_TIMELINE_CHILD_STDOUT_SCHEMA_FIELD_TABLE(

        SR_APPEND_JSON_FIELD_
    )

#undef SR_APPEND_JSON_FIELD_

    line += "}";
    return line;
}

std::string FormatChildStderrJsonLine_(
    const SRTimelineEntrySchemaData::ChildStderrData& data
) {

    std::string line;
    line.reserve(320 + data.payloadText.size() + data.payloadBase64.size());
    line += "{";

    bool firstField = true;

#define SR_APPEND_JSON_FIELD_( \
    member, \
    fieldName, \
    jsonEnabled, \
    jsonFormatter, \
    jsonParser, \
    txtEnabled, \
    txtFormatter, \
    txtParser, \
    txtSeparatorsBefore \
) \
    AppendJsonField_<jsonEnabled>( \
        line, \
        firstField, \
        fieldName, \
        jsonFormatter, \
        data, \
        member \
    );


    SR_TIMELINE_CHILD_STDERR_SCHEMA_FIELD_TABLE(

        SR_APPEND_JSON_FIELD_
    )

#undef SR_APPEND_JSON_FIELD_

    line += "}";
    return line;
}

} // namespace

std::string SRTimelineEntryJsonlFormatter::FormatJsonLine(
    const SrDiagEntry& entry,
    JsonlPayloadRepresentation payloadRepresentationMode,
    const std::wstring& executionId
) {
    SRTimelineEntrySchemaData::SrDiagData data(
        entry,
        payloadRepresentationMode
    );
    data.executionId = executionId;
    return FormatSrDiagJsonLine_(data);
}


std::string SRTimelineEntryJsonlFormatter::FormatJsonLine(
    const ChildStdoutEntry& entry,
    JsonlPayloadRepresentation payloadRepresentationMode,
    const std::wstring& executionId
) {
    SRTimelineEntrySchemaData::ChildStdoutData data(
        entry,
        payloadRepresentationMode
    );
    data.executionId = executionId;
    return FormatChildStdoutJsonLine_(data);
}


std::string SRTimelineEntryJsonlFormatter::FormatJsonLine(
    const ChildStderrEntry& entry,
    JsonlPayloadRepresentation payloadRepresentationMode,
    const std::wstring& executionId
) {
    SRTimelineEntrySchemaData::ChildStderrData data(
        entry,
        payloadRepresentationMode
    );
    data.executionId = executionId;
    return FormatChildStderrJsonLine_(data);
}



} // namespace SR
