#include <std_include.hpp>
#include <cstdlib>
#include "loader/component_loader.hpp"
#include "game/game.hpp"
#include "network.hpp"
#include "scheduler.hpp"
#include "console/console.hpp"
#include <utils/http.hpp>
#include <rapidjson/document.h>

namespace paris_country
{
    namespace
    {
        // Config "set" may create a string dvar. Read only the union member
        // matching its type, so string "0" cannot be mistaken for its pointer.
        bool read_module_enabled(const game::dvar_t* setting)
        {
            if (!setting) return true;
            switch (setting->type)
            {
            case game::DVAR_TYPE_BOOL: return setting->current.enabled;
            case game::DVAR_TYPE_INT: return setting->current.integer != 0;
            case game::DVAR_TYPE_STRING:
            {
                const auto* text = setting->current.string;
                if (!text) return false;
                char* end = nullptr;
                const auto value = std::strtol(text, &end, 10);
                return end != text && *end == '\0' && value != 0;
            }
            default: return false;
            }
        }

        bool module_enabled()
        {
            const auto* setting = game::Dvar_FindVar("paris_mod_country");
            const bool enabled = read_module_enabled(setting);
            static int previous = -1;
            if (previous != static_cast<int>(enabled))
            {
                previous = static_cast<int>(enabled);
                console::info("[paris-country] Module enabled=%d; dvar_type=%u.\n",
                    previous, setting ? static_cast<unsigned>(setting->type) : 255u);
            }
            return enabled;
        }

        // Server-only join country lookup. HTTP never runs on the game thread;
        // cache results by endpoint IP, not by spoofable userinfo country fields.
        std::mutex country_mutex;
        std::unordered_map<std::string, std::string> country_cache;

        bool public_ipv4(const unsigned char* ip)
        {
            return ip[0] != 0 && ip[0] != 10 && ip[0] != 127 && ip[0] < 224 &&
                !(ip[0] == 169 && ip[1] == 254) && !(ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) &&
                !(ip[0] == 192 && ip[1] == 168) && !(ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127) &&
                !(ip[0] == 192 && ip[1] == 0 && (ip[2] == 0 || ip[2] == 2)) &&
                !(ip[0] == 198 && (ip[1] == 18 || ip[1] == 19 || (ip[1] == 51 && ip[2] == 100))) &&
                !(ip[0] == 203 && ip[1] == 0 && ip[2] == 113);
        }

        std::string parse_country(const std::string& body)
        {
            rapidjson::Document json;
            if (body.size() > 4096 || json.Parse<rapidjson::kParseValidateEncodingFlag>(body.data(), body.size()).HasParseError() || !json.IsObject() ||
                !json.HasMember("success") || !json["success"].IsBool() || !json["success"].GetBool() ||
                !json.HasMember("country") || !json["country"].IsString()) return "Unknown country";
            const auto& country = json["country"];
            if (!country.GetStringLength() || country.GetStringLength() > 80) return "Unknown country";
            std::string value(country.GetString(), country.GetStringLength());
            // Country names are display text, never console/chat syntax.
            for (const auto c : value)
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || static_cast<unsigned char>(c) >= 128 ||
                    c == ' ' || c == '-' || c == '(' || c == ')' || c == '.' || c == ',' || c == '\'' || c == '&'))
                    return "Unknown country";
            return value;
        }

        // Engine CP client slots (MP/CP initializer stores 18), not the party size.
        constexpr unsigned short max_slots = 18;

        std::string player_country(const game::scr_entref_t ent)
        {
            if (!game::environment::is_dedi() || ent.classnum || ent.entnum >= max_slots || !game::SV_Loaded()) return "Unknown country";
            const auto* clients = *game::svs_clients;
            if (!clients || ent.entnum >= *game::svs_numclients || clients[ent.entnum].header.state < game::CS_CONNECTED) return "Unknown country";
            const auto address = clients[ent.entnum].remoteAddress;
            if (address.type != game::NA_IP || !public_ipv4(address.ip)) return "Unknown country";
            const auto key = std::to_string(address.ip[0]) + "." + std::to_string(address.ip[1]) + "." +
                std::to_string(address.ip[2]) + "." + std::to_string(address.ip[3]);
            {
                std::lock_guard lock(country_mutex);
                const auto found = country_cache.find(key);
                if (found != country_cache.end()) return found->second;
                // Bound memory and pending work; no automatic requests per frame.
                if (country_cache.size() >= 256) return "Unknown country";
                country_cache.emplace(key, "");
            }
            scheduler::once([key]
            {
                std::string country = "Unknown country";
                try
                {
                    const auto response = utils::http::get_data("https://ipwho.is/" + key + "?fields=success,country", {}, {},
                        [](size_t total, size_t current) { return total > 4096 || current > 4096 ? -1 : 0; }, 3);
                    if (response && response->code == CURLE_OK && response->response_code == 200)
                        country = parse_country(response->buffer);
                }
                catch (...) { /* Failure keeps truthful fallback; no player/IP logging. */ }
                std::lock_guard lock(country_mutex);
                country_cache[key] = country;
            }, scheduler::async);
            return ""; // Pending; GSC retries for a bounded period, without blocking.
        }

        void country_selftest()
        {
            const unsigned char public_ip[]{8, 8, 8, 8}, private_ip[]{192, 168, 1, 1}, loopback[]{127, 0, 0, 1};
            if (!public_ipv4(public_ip) || public_ipv4(private_ip) || public_ipv4(loopback) ||
                parse_country(R"({"success":true,"country":"France"})") != "France" ||
                parse_country(R"({"success":false,"country":"France"})") != "Unknown country" ||
                parse_country(R"({"success":true,"country":"France\nquit"})") != "Unknown country" ||
                parse_country("[]") != "Unknown country" || parse_country("{") != "Unknown country")
                throw std::runtime_error("Paris country parser self-test failed");
            console::info("[paris-country] Parser/address self-tests passed.\n");
        }

    }
    class component final : public component_interface
    {
    public:
        void post_unpack() override
        {
            if (!game::environment::is_dedi()) return;
            country_selftest();
            scheduler::once([]
            {
                game::Dvar_RegisterBool("paris_country_available", true, 0, "Country module installed");
                for (unsigned short slot = 0; slot < max_slots; ++slot)
                    game::Dvar_RegisterString(("paris_country_" + std::to_string(slot)).c_str(), "", 0, "Slot country");
                scheduler::loop([]
                {
                    if (!module_enabled()) return;
                    for (unsigned short slot = 0; slot < max_slots; ++slot)
                    {
                        const auto value = player_country(game::scr_entref_t{slot, 0});
                        const auto name = "paris_country_" + std::to_string(slot);
                        const auto* current = game::Dvar_FindVar(name.c_str());
                        if (current && value != current->current.string)
                            game::Dvar_SetFromStringByName(name.c_str(), value.c_str(), game::DVAR_SOURCE_INTERNAL);
                    }
                }, scheduler::server, 100ms);
                console::info("[paris-country] Server-only GeoIP ready.\n");
            }, scheduler::main);
        }
    };
}
REGISTER_COMPONENT(paris_country::component)
