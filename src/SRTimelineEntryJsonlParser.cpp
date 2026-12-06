#include "SRTimelineEntryJsonlParser.h"

#include <cstddef>
#include <string>
#include <utility>

#include "SRJobTypes.h"
#include "SRTimelineEntrySchema.h"

#include "TextHelpers.h"

namespace SR {
namespace {

bool TryRetrieveJsonPayloadType_(
    const std::string& line,
    JobPayloadType& payloadType
) {
    if (line.size() < 2 ||
        line.front() != '{' ||
        line.back() != '}') {
        return false;
    }

    std::size_t position = 1;
    std::string payloadTypeName;

    if (!TextHelpers::TryParseJsonStringField(
            line,
            position,
            "type",
            payloadTypeName
        )) {
        return false;
    }

    return TryRetrieveJobPayloadTypeByName(
        payloadTypeName,
        payloadType
    );
}

// Templated helper allows JSON-disabled schema rows to use nullptr parsers.
// if constexpr prevents instantiation of the disabled parser call.
template <
    bool enabled,
    typename Parser,
    typename Data,
    typename Member
>
bool TryParseJsonField_(
    const std::string& line,
    std::size_t& position,
    bool& hasPreviousField,
    const char* fieldName,
    Parser parser,
    Data& data,
    Member member
) {
    if constexpr (enabled) {
        if (hasPreviousField) {
            if (position >= line.size() ||
                line[position] != ',') {
                return false;
            }

            ++position;
        }

        if (!parser(
                line,
                position,
                fieldName,
                data.*member
            )) {
            return false;
        }

        hasPreviousField = true;
    }

    return true;
}

bool IsCompleteJsonObject_(
    const std::string& line,
    std::size_t position
) noexcept {
    return
        position < line.size() &&
        line[position] == '}' &&
        position + 1 == line.size();
}

bool TryParseSrDiagJsonSchema_(
    const std::string& line,
    std::size_t position,
    SRTimelineEntrySchemaData::SrDiagData& data
) {
    bool hasPreviousField = false;

#define SR_PARSE_JSON_FIELD_( \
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
    if (!TryParseJsonField_<jsonEnabled>( \
            line, \
            position, \
            hasPreviousField, \
            fieldName, \
            jsonParser, \
            data, \
            member \
        )) { \
        return false; \
    }

    SR_TIMELINE_SR_DIAG_SCHEMA_FIELD_TABLE(
        SR_PARSE_JSON_FIELD_
    )

#undef SR_PARSE_JSON_FIELD_

    return IsCompleteJsonObject_(line, position);
}

bool TryParseChildStdoutJsonSchema_(
    const std::string& line,
    std::size_t position,
    SRTimelineEntrySchemaData::ChildStdoutData& data
) {
    bool hasPreviousField = false;

#define SR_PARSE_JSON_FIELD_( \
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
    if (!TryParseJsonField_<jsonEnabled>( \
            line, \
            position, \
            hasPreviousField, \
            fieldName, \
            jsonParser, \
            data, \
            member \
        )) { \
        return false; \
    }

    SR_TIMELINE_CHILD_STDOUT_SCHEMA_FIELD_TABLE(
        SR_PARSE_JSON_FIELD_
    )

#undef SR_PARSE_JSON_FIELD_

    return IsCompleteJsonObject_(line, position);
}

bool TryParseChildStderrJsonSchema_(
    const std::string& line,
    std::size_t position,
    SRTimelineEntrySchemaData::ChildStderrData& data
) {
    bool hasPreviousField = false;

#define SR_PARSE_JSON_FIELD_( \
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
    if (!TryParseJsonField_<jsonEnabled>( \
            line, \
            position, \
            hasPreviousField, \
            fieldName, \
            jsonParser, \
            data, \
            member \
        )) { \
        return false; \
    }

    SR_TIMELINE_CHILD_STDERR_SCHEMA_FIELD_TABLE(
        SR_PARSE_JSON_FIELD_
    )

#undef SR_PARSE_JSON_FIELD_

    return IsCompleteJsonObject_(line, position);
}

bool TryParseJsonSchemaByPayloadType_(
    const std::string& line,
    JobPayloadType payloadType,
    SRTimelineEntrySchemaData::SchemaDataVariant& data
) {
    switch (payloadType) {
        case JobPayloadType::SrDiag: {
            SRTimelineEntrySchemaData::SrDiagData parsedData;

            if (!TryParseSrDiagJsonSchema_(
                    line,
                    1,
                    parsedData
                )) {
                return false;
            }

            data = std::move(parsedData);
            return true;
        }

        case JobPayloadType::ChildStdout: {
            SRTimelineEntrySchemaData::ChildStdoutData parsedData;

            if (!TryParseChildStdoutJsonSchema_(
                    line,
                    1,
                    parsedData
                )) {
                return false;
            }

            data = std::move(parsedData);
            return true;
        }

        case JobPayloadType::ChildStderr: {
            SRTimelineEntrySchemaData::ChildStderrData parsedData;

            if (!TryParseChildStderrJsonSchema_(
                    line,
                    1,
                    parsedData
                )) {
                return false;
            }

            data = std::move(parsedData);
            return true;
        }
    }

    return false;
}

} // namespace

bool SRTimelineEntryJsonlParser::TryParseLine(
    const std::string& line,
    SRTimelineEntrySchemaData::SchemaDataVariant& data
) {
    if (line.size() < 2 ||
        line.front() != '{' ||
        line.back() != '}') {
        return false;
    }

    JobPayloadType payloadType;

    if (!TryRetrieveJsonPayloadType_(
            line,
            payloadType
        )) {
        return false;
    }

    return TryParseJsonSchemaByPayloadType_(
        line,
        payloadType,
        data
    );
}

} // namespace SR
