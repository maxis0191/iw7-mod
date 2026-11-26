#pragma once
namespace paris_afk
{
    bool suppress_script_inactivity(int slot, const char* reason);
    void disconnected(const void* client);
}
