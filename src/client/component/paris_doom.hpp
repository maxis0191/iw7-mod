#pragma once
#include <algorithm>
#include <string_view>

namespace iw7::doom
{
    inline bool projectile_hit(bool active, bool spaceland, unsigned slot,
        std::string_view weapon, std::string_view means)
    {
        return active && spaceland && slot < 4 && weapon == "iw7_zapper_grey" &&
            (means == "MOD_PROJECTILE" || means == "MOD_PROJECTILE_SPLASH");
    }
    inline int quarter_new_timer(int before, int after)
    {
        // An existing movement timer can belong to another hit/effect. Preserve
        // it, and preserve every velocity write performed by the retail call.
        return before == 0 && after > 0 ? std::max(1, after / 4) : after;
    }
    inline int projectile_speed(int baseline) { return baseline * 3 / 2; }
}
