#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "fixed_str.hpp"
#include "types.hpp"

namespace smsfwd {

// Snapshot entry keyed by 4-tuple (id, number, date, content_len) for cross-restart dedup.
struct StateEntry {
    FixedStr<16> id;
    FixedStr<48> number;
    FixedStr<32> date;
    uint32_t content_len = 0;
    ChannelState tg_state = ChannelState::Disabled;
    ChannelState qq_state = ChannelState::Disabled;
    bool marked_read = false;

    bool matches_key(std::string_view m_id, std::string_view m_number,
                     std::string_view m_date, uint32_t m_content_len) const {
        return id.view() == m_id &&
               number.view() == m_number &&
               date.view() == m_date &&
               content_len == m_content_len;
    }
};

struct StateSnapshot {
    std::array<StateEntry, kMaxPendingSms> entries{};
    size_t count = 0;

    void clear() { count = 0; }
};

bool serialize_state(const StateSnapshot& snap, char* out, size_t out_sz, size_t* out_len = nullptr);
bool parse_state(std::string_view data, StateSnapshot& out);
bool load_state_file(const char* path, StateSnapshot& out);
bool save_state_file(const char* path, const StateSnapshot& snap);

}  // namespace smsfwd
