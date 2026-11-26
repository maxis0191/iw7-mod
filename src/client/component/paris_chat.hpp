#pragma once
#include <string_view>

namespace paris_chat
{
    // Input is Aurora's normalized message, also delivered to the GSC say event.
    // Match exactly the bank router's space-delimited, case-insensitive token.
    inline bool is_hidden_command(const std::string_view message)
    {
        constexpr std::string_view command = "jew";
        constexpr auto token_size = command.size() + 1;
        if (message.size() < token_size || (message[0] != '.' && message[0] != '!')) return false;
        for (std::size_t i = 0; i < command.size(); ++i)
        {
            auto c = message[i + 1];
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
            if (c != command[i]) return false;
        }
        return message.size() == token_size || message[token_size] == ' ';
    }
}
