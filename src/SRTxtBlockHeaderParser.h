#pragma once

#include <string>

#include "SRTimelineEntrySchemaData.h"

namespace SR {


// Parses one complete canonical stderr-sr-and-child TXT block header.
//
// Responsibilities:
// - Parse canonical [field=value] records and consume schema-defined TXT spacing.

// - Retrieve the payload type from the first field (`type`).
// - Parse the enabled TXT fields through SRTimelineEntrySchema.
// - Populate the corresponding schema data variant.
//
// Non-responsibilities:
// - Locate block boundaries in a TXT stream.

// - Read or interpret the payload following the header.
// - Populate JSON-only payload representation fields.
// - Split payload bytes or construct replay jobs.
class SRTxtBlockHeaderParser {
public:

    // The input must contain one complete header without the terminating LF.
    static bool TryParseHeader(
        const std::string& header,
        SRTimelineEntrySchemaData::SchemaDataVariant& data
    );
};


} // namespace SR
