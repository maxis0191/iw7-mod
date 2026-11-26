#include <std_include.hpp>
#include "loader/component_loader.hpp"
#include "game/game.hpp"
#include "scheduler.hpp"
#include "dvars.hpp"
#include "console/console.hpp"
#include "gsc/script_extension.hpp"
#include "paris_doom.hpp"
#include "paris_test_safety.hpp"
#include <utils/hook.hpp>
#include <utils/flags.hpp>

namespace paris_doom
{
    namespace
    {
        utils::hook::detour finish_damage_hook;
        game::WeaponDef* saved_weapon{};
        int saved_speed{}, saved_up{}, saved_forward{};
        bool active{};
        unsigned hit_witnesses{};
        bool spaceland()
        {
            const auto* map = game::Dvar_FindVar("mapname");
            return game::environment::is_dedi() && game::Com_GameMode_GetActiveGameMode() == game::GAME_MODE_CP &&
                map && map->type == game::DVAR_TYPE_STRING && map->current.string && !std::strcmp(map->current.string, "cp_zmb");
        }
        bool phase(bool start)
        {
            if (!game::environment::is_dedi()) return false;
            if (!start)
            {
                active = false;
                if (saved_weapon)
                {
                    // Map rotation can unload the asset before the next init.
                    // Only restore the still-loaded Spaceland definition; never
                    // dereference a retained pointer from an unloaded zone.
                    const auto header = spaceland() ? game::DB_FindXAssetHeader(game::ASSET_TYPE_WEAPON, "iw7_zapper_grey", 0) : game::XAssetHeader{};
                    if (header.weapon && header.weapon->weapDef == saved_weapon)
                    {
                        saved_weapon->iProjectileSpeed = saved_speed;
                        saved_weapon->iProjectileSpeedUp = saved_up;
                        saved_weapon->iProjectileSpeedForward = saved_forward;
                    }
                    saved_weapon = nullptr;
                }
                return true;
            }
            if (!spaceland()) { phase(false); return false; }
            const auto header = game::DB_FindXAssetHeader(game::ASSET_TYPE_WEAPON, "iw7_zapper_grey", 0);
            if (!header.weapon || !header.weapon->weapDef) return false;
            auto* weapon = header.weapon->weapDef;
            if (active && weapon == saved_weapon) return true;
            if (weapon->iProjectileSpeed <= 0) return false;
            saved_weapon = weapon;
            saved_speed = weapon->iProjectileSpeed;
            saved_up = weapon->iProjectileSpeedUp;
            saved_forward = weapon->iProjectileSpeedForward;
            weapon->iProjectileSpeed = iw7::doom::projectile_speed(saved_speed);
            weapon->iProjectileSpeedUp = iw7::doom::projectile_speed(saved_up);
            weapon->iProjectileSpeedForward = iw7::doom::projectile_speed(saved_forward);
            active = true;
            hit_witnesses = 0;
            console::info("[Paris Doom native] START speed=%d->%d; up=%d->%d; forward=%d->%d; firing cadence unchanged.\n",
                saved_speed, weapon->iProjectileSpeed, saved_up, weapon->iProjectileSpeedUp, saved_forward, weapon->iProjectileSpeedForward);
            return true;
        }
        std::string string_arg(unsigned index)
        {
            if (game::scr_VmPub->outparamcount <= index || game::scr_VmPub->top[-static_cast<int>(index)].type != game::VAR_STRING) return {};
            return scripting::script_value(game::scr_VmPub->top[-static_cast<int>(index)]).as<std::string>();
        }
        void finish_damage(game::scr_entref_t ent)
        {
            const bool fixture = utils::flags::has_flag("paris-server-test") && hit_witnesses < 100 &&
                !ent.classnum && ent.entnum < 4 && paris_test_fixture::is_protected_player(ent.entnum);
            const auto weapon = active || fixture ? string_arg(5) : std::string{};
            const auto means = active || fixture ? string_arg(4) : std::string{};
            auto* client = !ent.classnum && ent.entnum < 4 ? game::g_entities[ent.entnum].client : nullptr;
            const bool selected = client && iw7::doom::projectile_hit(active, spaceland(), ent.entnum, weapon, means);
            const bool witness = fixture && client && iw7::doom::projectile_hit(true, spaceland(), ent.entnum, weapon, means);
            // Pinned retail finishplayerdamage applies knockback before godmode.
            // pm_time at ps+8 is distinct from stunplayer's weapon timer +0x4790.
            auto* ps = client ? reinterpret_cast<char*>(&client->ps) : nullptr;
            auto* timer = selected || witness ? reinterpret_cast<int*>(ps + 8) : nullptr;
            const int before = timer ? *timer : 0;
            const auto read = [ps](unsigned offset) { return *reinterpret_cast<int*>(ps + offset); };
            const int weapon_stun = witness ? read(0x4790) : 0;
            const int shock_index = witness ? read(0x1FCC) : 0;
            const int shock_start = witness ? read(0x1FD0) : 0;
            const int shock_duration = witness ? read(0x1FD4) : 0;
            float velocity[3]{};
            if (witness) std::memcpy(velocity, ps + 0x34, sizeof(velocity));
            finish_damage_hook.invoke<void>(ent);
            if (!timer) return;
            const int stock = *timer;
            if (selected) *timer = iw7::doom::quarter_new_timer(before, stock);
            if (witness)
            {
                ++hit_witnesses;
                const auto* final_velocity = reinterpret_cast<float*>(ps + 0x34);
                console::info("[Paris Doom native] HIT active=%d; slot=%u; weapon=%s; means=%s; timer_before=%d; stock_ms=%d; final_ms=%d; godmode=1; weapon_stun=%d->%d; shock=%d,%d,%d->%d,%d,%d; velocity=%.2f,%.2f,%.2f->%.2f,%.2f,%.2f.\n",
                    active, ent.entnum, weapon.c_str(), means.c_str(), before, stock, *timer,
                    weapon_stun, read(0x4790), shock_index, shock_start, shock_duration, read(0x1FCC), read(0x1FD0), read(0x1FD4),
                    velocity[0], velocity[1], velocity[2], final_velocity[0], final_velocity[1], final_velocity[2]);
            }
        }
    }
    class component final : public component_interface
    {
    public:
        void post_unpack() override
        {
            if (!game::environment::is_dedi()) return;
            finish_damage_hook.create(0x140B0F3D0, finish_damage);
            scheduler::once([]
            {
                game::Dvar_RegisterBool("paris_doom_available", true, 0, "Doom native weapon settings installed");
                game::Dvar_RegisterInt("paris_doom_request", 0, 0, 1, 0, "Dedicated Doom phase request");
                auto* status = game::Dvar_RegisterBool("paris_doom_active", false, 0, "Dedicated Doom phase applied");
                // Standard GSC setdvar keeps installed scripts loadable by an
                // unchanged stock client. Aurora invokes this after the actual
                // value write, so GSC can read the applied status synchronously.
                dvars::callback::on_new_value("paris_doom_request", [status](game::DvarValue* value)
                {
                    const auto applied = phase(value->integer != 0);
                    game::Dvar_SetBool(status, applied && active);
                });
                console::info("[Paris Doom native] Ready; dedicated-only projectile velocity and movement timer adapter.\n");
            }, scheduler::main);
        }
    };
}
REGISTER_COMPONENT(paris_doom::component)
