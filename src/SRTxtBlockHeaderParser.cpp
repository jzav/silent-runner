#include "SRTxtBlockHeaderParser.h"

#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

#include "SRJobTypes.h"
#include "SRTimelineEntrySchema.h"

#include "TextHelpers.h"

namespace SR {
namespace {



bool TryRetrieveTxtJobPayloadTypeByName_(
    const std::string& name,
    JobPayloadType& payloadType
) {
#define SR_RETRIEVE_TXT_JOB_PAYLOAD_TYPE_(typeName, text) \
    if (TextHelpers::EqualsOrdinalIgnoreCase(name, text)) { \
        payloadType = JobPayloadType::typeName; \
        return true; \
    }

    SR_JOB_PAYLOAD_TYPE_TABLE(
        SR_RETRIEVE_TXT_JOB_PAYLOAD_TYPE_
    )

#undef SR_RETRIEVE_TXT_JOB_PAYLOAD_TYPE_

    return false;
}


bool TryReadTxtField_(
    std::string_view header,
    std::size_t& position,
    std::string_view& field
) noexcept {
    if (position >= header.size() ||
        header[position] != '[') {
        return false;
    }

    const std::size_t fieldEnd = header.find(']', position + 1);
    if (fieldEnd == std::string_view::npos) {
        return false;
    }

    field = header.substr(
        position,
        fieldEnd - position + 1
    );
    position = fieldEnd + 1;
    return true;
}

bool TryConsumeTxtSeparators_(
    std::string_view header,
    std::size_t& position,
    std::string_view separators
) noexcept {
    if (position > header.size() ||
        header.size() - position < separators.size()) {
        return false;
    }

    if (header.compare(position, separators.size(), separators) != 0) {
        return false;
    }

    position += separators.size();
    return true;
}

bool TryRetrieveTxtPayloadType_(
    const std::string& header,
    JobPayloadType& payloadType
) {
    std::size_t position = 0;
    std::string_view payloadTypeField;
    std::string payloadTypeName;

    if (!TryReadTxtField_(
            header,
            position,
            payloadTypeField
        ) ||
        !TextHelpers::TryParseTxtStringField(
            payloadTypeField,
            "type",
            payloadTypeName
        )) {
        return false;
    }

    return TryRetrieveTxtJobPayloadTypeByName_(
        payloadTypeName,
        payloadType
    );
}



// Templated helper allows TXT-disabled schema rows to use nullptr parsers.
// if constexpr prevents instantiation of the disabled parser call.
template <
    bool enabled,
    typename Parser,
    typename Data,
    typename Member
>
bool TryParseTxtField_(
    const std::string& header,
    std::size_t& position,
    const char* fieldName,
    Parser parser,
    Data& data,
    Member member,
    std::string_view txtSeparatorsBefore
) {
    if constexpr (enabled) {
        std::string_view field;

        if (!TryConsumeTxtSeparators_(
                header,
                position,
                txtSeparatorsBefore
            ) ||
            !TryReadTxtField_(
                header,
                position,
                field
            ) ||
            !parser(
                field,
                fieldName,
                data.*member
            )) {
            return false;
        }
    }

    return true;
}


bool TryParseSrDiagTxtSchema_(
    const std::string& header,
    std::size_t position,
    SRTimelineEntrySchemaData::SrDiagData& data
) {
#define SR_PARSE_TXT_FIELD_( \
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
    if (!TryParseTxtField_<txtEnabled>( \
            header, \
            position, \
            fieldName, \
            txtParser, \
            data, \
            member, \
            txtSeparatorsBefore \
        )) { \
        return false; \
    }

    SR_TIMELINE_SR_DIAG_SCHEMA_FIELD_TABLE(
        SR_PARSE_TXT_FIELD_
    )

#undef SR_PARSE_TXT_FIELD_

    return position == header.size();
}


bool TryParseChildStdoutTxtSchema_(
    const std::string& header,
    std::size_t position,
    SRTimelineEntrySchemaData::ChildStdoutData& data
) {
#define SR_PARSE_TXT_FIELD_( \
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
    if (!TryParseTxtField_<txtEnabled>( \
            header, \
            position, \
            fieldName, \
            txtParser, \
            data, \
            member, \
            txtSeparatorsBefore \
        )) { \
        return false; \
    }

    SR_TIMELINE_CHILD_STDOUT_SCHEMA_FIELD_TABLE(
        SR_PARSE_TXT_FIELD_
    )

#undef SR_PARSE_TXT_FIELD_

    return position == header.size();
}

bool TryParseChildStderrTxtSchema_(
    const std::string& header,
    std::size_t position,
    SRTimelineEntrySchemaData::ChildStderrData& data
) {
#define SR_PARSE_TXT_FIELD_( \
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
    if (!TryParseTxtField_<txtEnabled>( \
            header, \
            position, \
            fieldName, \
            txtParser, \
            data, \
            member, \
            txtSeparatorsBefore \
        )) { \
        return false; \
    }

    SR_TIMELINE_CHILD_STDERR_SCHEMA_FIELD_TABLE(
        SR_PARSE_TXT_FIELD_
    )

#undef SR_PARSE_TXT_FIELD_

    return position == header.size();
}



bool TryParseTxtSchemaByPayloadType_(
    const std::string& header,
    JobPayloadType payloadType,
    SRTimelineEntrySchemaData::SchemaDataVariant& data
) {
    switch (payloadType) {
        case JobPayloadType::SrDiag: {
            SRTimelineEntrySchemaData::SrDiagData parsedData;

            if (!TryParseSrDiagTxtSchema_(
                    header,
                    0,
                    parsedData
                )) {
                return false;
            }

            data = std::move(parsedData);
            return true;
        }

        case JobPayloadType::ChildStderr: {
            SRTimelineEntrySchemaData::ChildStderrData parsedData;

            if (!TryParseChildStderrTxtSchema_(
                    header,
                    0,
                    parsedData
                )) {
                return false;
            }

            data = std::move(parsedData);
            return true;
        }

        case JobPayloadType::ChildStdout: {
            SRTimelineEntrySchemaData::ChildStdoutData parsedData;
            if (!TryParseChildStdoutTxtSchema_(
                    header,
                    0,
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


bool SRTxtBlockHeaderParser::TryParseHeader(
    const std::string& header,
    SRTimelineEntrySchemaData::SchemaDataVariant& data
) {
    if (header.size() < 2 ||
        header.front() != '[' ||
        header.back() != ']') {
        return false;
    }

    JobPayloadType payloadType;

    if (!TryRetrieveTxtPayloadType_(
            header,
            payloadType
        )) {
        return false;
    }

    return TryParseTxtSchemaByPayloadType_(
        header,
        payloadType,
        data
    );
}



} // namespace SR
