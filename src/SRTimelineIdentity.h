// SRTimelineIdentity.h
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "SRTypes.h"

class PhaseTimeline;

namespace SR {

// Identifies a native event within the execution timeline.
// phaseOrderNo is the numeric execution phase identifier.
// eventOrderNo is the zero-based event order number within that phase.
// Together, they establish ordering across execution phases.
struct TimelineEntryKey {
    LifecyclePhase phase = LifecyclePhase::Prepare;
    uint32_t phaseOrderNo = 0;
    uint64_t eventOrderNo = 0;
};

struct TimelineEntryLocation {
    ::PhaseTimeline* phaseTimeline = nullptr;
    std::size_t index = 0;
};

enum class TimelineEntryKeyLocationPairResolveStatus {
    Resolved,
    NotFound
};

struct TimelineEntryKeyLocationPair {
    TimelineEntryKey key;
    TimelineEntryLocation location;
    TimelineEntryKeyLocationPairResolveStatus resolveStatus =
        TimelineEntryKeyLocationPairResolveStatus::NotFound;
};

using TimelineEntryKeyLocationPairs =
    std::vector<TimelineEntryKeyLocationPair>;

using JobQueueItem = TimelineEntryKeyLocationPair;
using JobQueueItems = std::vector<JobQueueItem>;

} // namespace SR
