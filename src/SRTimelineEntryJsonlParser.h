#pragma once

#include <string>

#include "SRTimelineEntrySchemaData.h"

namespace SR {

// Parses one complete canonical JSONL timeline record according to
// SRTimelineEntrySchema.
//
// Responsibilities:
// - Determine the schema variant from the `type` field.
// - Parse all JSON-enabled schema fields in canonical schema order.
// - Require the complete JSON object to match the selected schema.
//
// Non-responsibilities:
// - Read files or streams.
// - Decode replay payload representations.
// - Build or enqueue replay jobs.
class SRTimelineEntryJsonlParser {
public:
    static bool TryParseLine(
        const std::string& line,
        SRTimelineEntrySchemaData::SchemaDataVariant& data
    );
};

} // namespace SR
