#include <std_include.hpp>
#include "loader/component_loader.hpp"
#include "game/game.hpp"
#include "scheduler.hpp"
#include "scripting.hpp"
#include "console/console.hpp"
#include <utils/hook.hpp>
#include "paris_afk.hpp"
#include "afk_inactivity.hpp"

namespace paris_afk
{
    namespace
    {
        // Engine CP client slots (MP/CP initializer stores 18), not the party size.
        constexpr unsigned max_slots = 18;
        struct lease { game::client_t* connection{}; game::gclient_s* player{}; int script_deadline{}; };
        std::array<lease, max_slots> leases{};
        std::recursive_mutex mutex;
        utils::hook::detour inactivity_hook;
        std::array<game::dvar_t*, max_slots> requests{};
        int now() { return *reinterpret_cast<const int*>(0x143C986D8); }
        int seconds()
        {
            const auto* dvar = *reinterpret_cast<game::dvar_t**>(0x145C9E558);
            return dvar && dvar->type == game::DVAR_TYPE_INT ? dvar->current.integer : -1;
        }
        int& deadline(game::gclient_s* player) { return *reinterpret_cast<int*>(reinterpret_cast<char*>(player) + 0x713c); }
        int& warning(game::gclient_s* player) { return *reinterpret_cast<int*>(reinterpret_cast<char*>(player) + 0x7140); }
        game::client_t* connection(unsigned slot)
        {
            if (!game::environment::is_dedi() || game::Com_GameMode_GetActiveGameMode() != game::GAME_MODE_CP ||
                !game::SV_Loaded() || slot >= leases.size() || slot >= *game::svs_numclients || !*game::svs_clients) return nullptr;
            auto* c = &(*game::svs_clients)[slot];
            return c->header.state == game::CS_ACTIVE && c->gentity == &game::g_entities[slot] && c->gentity->client ? c : nullptr;
        }
        bool bound(unsigned slot)
        {
            const auto* c = connection(slot);
            return c && leases[slot].connection == c && leases[slot].player == c->gentity->client;
        }
        void synchronize(unsigned slot)
        {
            auto* c = connection(slot);
            auto& entry = leases[slot];
            const bool requested = requests[slot] && requests[slot]->current.integer == 1;
            if (requested && c && !bound(slot))
            {
                int ordinary{}, extended{};
                const auto timeout = seconds();
                if (timeout != 0 && !paris_afk_policy::deadlines(now(), timeout, ordinary, extended)) return;
                entry = {c, c->gentity->client, extended};
                if (timeout > 0) deadline(entry.player) = ordinary;
                warning(entry.player) = 0;
                console::info("[Paris AFK] slot=%u; active=1; inactivity_seconds=%d; game_time=%d\n", slot, timeout * 3, now());
            }
            else if (!requested && entry.connection)
            {
                if (bound(slot))
                {
                    int ordinary{}, extended{};
                    if (paris_afk_policy::deadlines(now(), seconds(), ordinary, extended)) deadline(entry.player) = ordinary;
                    warning(entry.player) = 0;
                    console::info("[Paris AFK] slot=%u; active=0; game_time=%d\n", slot, now());
                }
                entry = {};
            }
        }
        int inactivity(game::gclient_s* player)
        {
            std::lock_guard lock(mutex);
            for (unsigned i = 0; i < leases.size(); ++i) synchronize(i);
            unsigned slot = 0;
            while (slot < leases.size() && (leases[slot].player != player || !bound(slot))) ++slot;
            int temporary{};
            if (slot == leases.size() || !paris_afk_policy::extend(deadline(player), seconds(), temporary))
                return inactivity_hook.invoke<int>(player);
            const int original = deadline(player);
            deadline(player) = temporary;
            const auto result = inactivity_hook.invoke<int>(player);
            // The existing drop hook clears the lease before native cleanup.
            if (bound(slot)) deadline(player) = paris_afk_policy::restore_deadline(original, temporary, deadline(player));
            return result;
        }
    }

    bool suppress_script_inactivity(int slot, const char* reason)
    {
        std::lock_guard lock(mutex);
        if (slot < 0 || static_cast<unsigned>(slot) >= leases.size() || !reason ||
            std::strcmp(reason, "EXE_PLAYERKICKED_INACTIVE")) return false;
        synchronize(static_cast<unsigned>(slot));
        if (!bound(static_cast<unsigned>(slot))) return false;
        // Preserve g_inactivity=0 for protected fixtures; normal production is 420.
        return seconds() == 0 || now() < leases[slot].script_deadline;
    }

    void disconnected(const void* client)
    {
        std::lock_guard lock(mutex);
        const auto* clients = *game::svs_clients;
        for (unsigned slot = 0; slot < leases.size(); ++slot)
            if (leases[slot].connection == client || (clients && slot < *game::svs_numclients && &clients[slot] == client))
            {
                leases[slot] = {};
                if (requests[slot]) game::Dvar_SetInt(requests[slot], 0);
            }
    }

    class component final : public component_interface
    {
    public:
        void post_unpack() override
        {
            if (!game::environment::is_dedi()) return;
            // Verified retail function and gclient offsets, before installing our hook.
            const unsigned char entry[] = {0x40, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0x05};
            const unsigned char load[] = {0x8b, 0x87, 0x3c, 0x71, 0x00, 0x00};
            if (std::memcmp(reinterpret_cast<void*>(0x140AFA9B0), entry, sizeof(entry)) ||
                std::memcmp(reinterpret_cast<void*>(0x140AFAA36), load, sizeof(load)))
                throw std::runtime_error("AFK inactivity engine layout changed; refusing activation");
            inactivity_hook.create(0x140AFA9B0, inactivity);
            // Register dvars on main, never during post_unpack.
            scheduler::once([] {
                std::lock_guard lock(mutex);
                for (unsigned slot = 0; slot < requests.size(); ++slot)
                {
                    const auto name = "paris_afk_" + std::to_string(slot);
                    requests[slot] = game::Dvar_RegisterInt(name.c_str(), 0, 0, 1, game::DVAR_FLAG_NONE, "Server AFK state");
                }
                game::Dvar_RegisterInt("paris_afk_adapter", 1, 1, 1, game::DVAR_FLAG_READ, "AFK inactivity adapter version");
            }, scheduler::main);
            scripting::on_shutdown([](bool, bool post) {
                if (!post) { std::lock_guard lock(mutex); leases = {};
                    for (auto* request : requests) if (request) game::Dvar_SetInt(request, 0); }
            });
        }
    };
}
REGISTER_COMPONENT(paris_afk::component)
