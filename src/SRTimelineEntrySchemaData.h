#pragma once

#include <cstdint>
#include <string>
#include <variant>
#include "SRTypes.h"


namespace SR {

struct SrDiagEntry;
struct ChildStdoutEntry;
struct ChildStderrEntry;


// Defines the canonical schema data prepared from timeline entries
// and consumed by timeline formatters and parsers.
class SRTimelineEntrySchemaData {
public:
    struct SrDiagData {
        const SrDiagEntry* source = nullptr;
        std::string payloadType;
        std::wstring executionId;
        std::wstring phase;
        uint64_t phaseOrderNo = 0;
        uint64_t eventOrderNo = 0;
        std::wstring timestampUtc;
        bool payloadDropped = false;
        uint64_t payloadByteCount = 0;
        std::string payloadRepresentation;
        std::wstring payloadText;
        std::string payloadBase64;
        std::wstring severity;
        std::string parsingToken;

        SrDiagData() = default;

        // Initialize common metadata without preparing JSONL payload fields.
        explicit SrDiagData(const SrDiagEntry& entry);

        // Initialize common metadata and prepare JSONL payload fields.
        SrDiagData(
            const SrDiagEntry& entry,
            JsonlPayloadRepresentation payloadRepresentationMode
        );

    };

    struct ChildStdoutData {
        const ChildStdoutEntry* source = nullptr;
        std::string payloadType;
        std::wstring executionId;
        std::wstring phase;
        uint64_t phaseOrderNo = 0;
        uint64_t eventOrderNo = 0;
        std::wstring timestampUtc;
        bool payloadDropped = false;
        uint64_t payloadByteCount = 0;
        std::string payloadRepresentation;
        std::string payloadText;
        std::string payloadBase64;
        std::string parsingToken;


        ChildStdoutData() = default;

        // Initialize common metadata without preparing JSONL payload fields.
        explicit ChildStdoutData(const ChildStdoutEntry& entry);

        // Initialize common metadata and prepare JSONL payload fields.
        ChildStdoutData(
            const ChildStdoutEntry& entry,
            JsonlPayloadRepresentation payloadRepresentationMode
        );

    };

    struct ChildStderrData {
        const ChildStderrEntry* source = nullptr;
        std::string payloadType;
        std::wstring executionId;
        std::wstring phase;
        uint64_t phaseOrderNo = 0;
        uint64_t eventOrderNo = 0;
        std::wstring timestampUtc;
        bool payloadDropped = false;
        uint64_t payloadByteCount = 0;
        std::string payloadRepresentation;
        std::string payloadText;
        std::string payloadBase64;
        std::string parsingToken;

        ChildStderrData() = default;
        // Initialize common metadata without preparing JSONL payload fields.
        explicit ChildStderrData(const ChildStderrEntry& entry);

        // Initialize common metadata and prepare JSONL payload fields.
        ChildStderrData(
            const ChildStderrEntry& entry,
            JsonlPayloadRepresentation payloadRepresentationMode
        );


    };
    using SchemaDataVariant = std::variant<
        SrDiagData,
        ChildStdoutData,
        ChildStderrData
    >;
};


} // namespace SR
