#pragma once
#include <cstdint>
#include <limits>

namespace paris_afk_policy
{
    // Keep the engine's stored deadline in its original seven-minute domain.
    // Only its inactivity check sees the extra two intervals while AFK is active.
    inline bool deadlines(int now, int seconds, int& ordinary, int& extended)
    {
        if (seconds <= 0) return false;
        const auto base = static_cast<std::int64_t>(now) + static_cast<std::int64_t>(seconds) * 1000;
        const auto triple = base + static_cast<std::int64_t>(seconds) * 2000;
        if (base < 0 || triple > std::numeric_limits<int>::max()) return false;
        ordinary = static_cast<int>(base); extended = static_cast<int>(triple);
        return true;
    }
    inline bool extend(int deadline, int seconds, int& result)
    {
        const auto value = static_cast<std::int64_t>(deadline) + static_cast<std::int64_t>(seconds) * 2000;
        if (seconds <= 0 || value < 0 || value > std::numeric_limits<int>::max()) return false;
        result = static_cast<int>(value); return true;
    }
    inline int restore_deadline(int before, int temporary, int after)
    {
        // A new native deadline means actual input reset the inactivity timer.
        return after == temporary ? before : after;
    }
}
