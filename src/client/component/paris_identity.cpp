#include <std_include.hpp>
#include <cstdlib>
#include <numeric>
#include "loader/component_loader.hpp"
#include "game/game.hpp"
#include "network.hpp"
#include "scheduler.hpp"
#include "console/console.hpp"
#include "gsc/script_extension.hpp"

namespace paris_identity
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
            const auto* setting = game::Dvar_FindVar("paris_mod_identity");
            const bool enabled = read_module_enabled(setting);
            static int previous = -1;
            if (previous != static_cast<int>(enabled))
            {
                previous = static_cast<int>(enabled);
                console::info("[paris-identity] Module enabled=%d; dvar_type=%u.\n",
                    previous, setting ? static_cast<unsigned>(setting->type) : 255u);
            }
            return enabled;
        }

        // Session names only: userinfo and the client's saved name stay untouched.
        struct session_alias
        {
            std::string identity, base, display;
            game::netadr_s address{};
            std::uint64_t joined{};
        };
        // Engine CP client slots (MP/CP initializer stores 18), not the party size.
        constexpr unsigned max_slots = 18;
        std::array<session_alias, max_slots> aliases{};
        std::uint64_t alias_sequence{};

        std::string name_key(const std::string& name)
        {
            std::string result;
            for (std::size_t i = 0; i < name.size(); ++i)
            {
                if (name[i] == '^' && i + 1 < name.size() && name[i + 1] >= '0' && name[i + 1] <= '9') { ++i; continue; }
                const auto c = static_cast<unsigned char>(name[i]);
                result += static_cast<char>(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c);
            }
            return result;
        }

        std::string alias_candidate(const std::string& base, unsigned number)
        {
            const auto prefix = number == 1 ? std::string{} : std::to_string(number) + " ";
            auto length = std::min(base.size(), 31 - prefix.size());
            // Do not split a UTF-8 continuation sequence or a color escape.
            while (length < base.size() && length && (static_cast<unsigned char>(base[length]) & 0xc0) == 0x80) --length;
            if (length && base[length - 1] == '^') --length;
            return prefix + base.substr(0, length);
        }

        void assign_aliases(std::array<session_alias, max_slots>& roster)
        {
            std::array<unsigned, max_slots> order{};
            std::iota(order.begin(), order.end(), 0u);
            std::sort(order.begin(), order.end(), [&roster](unsigned a, unsigned b) { return roster[a].joined < roster[b].joined; });
            for (const auto slot : order)
            {
                auto& entry = roster[slot];
                if (entry.base.empty() || !entry.display.empty()) continue;
                for (unsigned number = 1; ; ++number)
                {
                    const auto candidate = alias_candidate(entry.base, number);
                    const auto key = name_key(candidate);
                    bool occupied{};
                    for (unsigned other = 0; other < roster.size(); ++other)
                    {
                        if (other == slot || roster[other].base.empty()) continue;
                        if ((!roster[other].display.empty() && name_key(roster[other].display) == key) ||
                            (number > 1 && name_key(roster[other].base) == key)) { occupied = true; break; }
                    }
                    if (!occupied) { entry.display = candidate; break; }
                }
            }
        }

        void alias_selftest()
        {
            std::array<session_alias, max_slots> roster{};
            for (unsigned i = 0; i < 4; ++i) { roster[i].base = "Unknown Soldier"; roster[i].joined = i + 1; }
            assign_aliases(roster);
            for (unsigned i = 0; i < 4; ++i)
                if (roster[i].display != alias_candidate("Unknown Soldier", i + 1)) throw std::runtime_error("Paris duplicate alias self-test failed");
            roster[0] = {}; assign_aliases(roster);
            if (roster[1].display != "2 Unknown Soldier") throw std::runtime_error("Paris stable alias self-test failed");
            roster = {};
            roster[0].base = "^2Unknown Soldier"; roster[0].joined = 1;
            roster[1].base = "unknown soldier"; roster[1].joined = 2;
            roster[2].base = "2 unknown soldier"; roster[2].joined = 3;
            assign_aliases(roster);
            if (roster[1].display != "3 unknown soldier") throw std::runtime_error("Paris alias collision self-test failed");
            roster = {};
            for (unsigned i = 0; i < 8; ++i) { roster[i].base = "Unknown Soldier"; roster[i].joined = 8 - i; }
            assign_aliases(roster);
            for (unsigned i = 0; i < 8; ++i)
                if (roster[i].display != alias_candidate("Unknown Soldier", 8 - i)) throw std::runtime_error("Paris eight-slot alias self-test failed");
            console::info("[paris-names] Duplicate/case/color/collision/stability self-tests passed.\n");
        }

        void alias_tick()
        {
            if (game::Com_GameMode_GetActiveGameMode() != game::GAME_MODE_CP || !game::SV_Loaded()) return;
            auto* clients = *game::svs_clients;
            const auto count = std::min(*game::svs_numclients, max_slots);
            for (unsigned slot = 0; slot < aliases.size(); ++slot)
            {
                auto& entry = aliases[slot];
                if (!clients || slot >= count || clients[slot].header.state < game::CS_CONNECTED || !clients[slot].gentity || !clients[slot].gentity->client)
                { entry = {}; continue; }
                auto& client = clients[slot];
                const std::string identity(client.playerGuid, strnlen(client.playerGuid, sizeof(client.playerGuid)));
                if (entry.identity != identity || !network::are_addresses_equal(entry.address, client.remoteAddress)) entry = {};
                char userinfo[1024]{}, cleaned[32]{};
                game::SV_GetUserinfo(slot, userinfo, sizeof(userinfo));
                game::Com_CleanName(game::Info_ValueForKey(userinfo, "name"), cleaned, sizeof(cleaned));
                const std::string base = cleaned[0] ? cleaned : "Unknown Soldier";
                if (!entry.joined) { entry.joined = ++alias_sequence; entry.identity = identity; entry.address = client.remoteAddress; }
                if (base != entry.base) { entry.base = base; entry.display.clear(); }
            }
            const bool active = module_enabled();
            static bool previous = true;
            if (active != previous) for (auto& entry : aliases) entry.display.clear();
            previous = active;
            if (active) assign_aliases(aliases);
            else for (auto& entry : aliases) entry.display = entry.base;
            for (unsigned slot = 0; clients && slot < count; ++slot)
            {
                const auto& entry = aliases[slot];
                if (entry.display.empty() || !clients[slot].gentity || !clients[slot].gentity->client) continue;
                auto& session = clients[slot].gentity->client->sess;
                strcpy_s(session.name, entry.display.c_str());
                strcpy_s(session.cs.name, entry.display.c_str());
                strcpy_s(clients[slot].name, entry.display.c_str());
            }
        }

    }
    class component final : public component_interface
    {
    public:
        void post_unpack() override
        {
            // The owner's base folder can contain server scripts when launched
            // as a client. Keep their method linkable, but never read SV state
            // outside the dedicated server.
            // Read the same server latency as the retail scoreboard; no cached
            // script field, endpoint probe or dependency on the alias toggle.
            gsc::method::add("paris_get_ping", [](game::scr_entref_t ent, const gsc::function_args&) -> scripting::script_value
            {
                if (!game::environment::is_dedi() || ent.classnum != 0 || ent.entnum >= max_slots || !game::SV_Loaded() ||
                    game::Com_GameMode_GetActiveGameMode() != game::GAME_MODE_CP) return -1;
                const auto* clients = *game::svs_clients;
                if (!clients || ent.entnum >= *game::svs_numclients ||
                    clients[ent.entnum].header.state != game::CS_ACTIVE ||
                    clients[ent.entnum].gentity != &game::g_entities[ent.entnum] ||
                    !clients[ent.entnum].gentity->client) return -1;
                return game::SV_ClientMP_GetClientPing(ent.entnum);
            });
            if (!game::environment::is_dedi()) return;
            alias_selftest();
            scheduler::once([] { game::Dvar_RegisterBool("paris_identity_available", true, 0, "Session alias module installed"); }, scheduler::main);
            scheduler::loop(alias_tick, scheduler::server, 50ms);
            console::info("[paris-names] Server-only session aliases ready.\n");
        }
    };
}
REGISTER_COMPONENT(paris_identity::component)
