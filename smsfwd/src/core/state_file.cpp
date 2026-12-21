#include "state_file.hpp"

#include <cstdio>
#include <cstring>

#include "codec.hpp"

namespace smsfwd {

namespace {

bool parse_u32_field(std::string_view sv, uint32_t& out) {
    if (sv.empty() || sv.size() > 10) return false;
    uint64_t v = 0;
    for (char c : sv) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<uint64_t>(c - '0');
        if (v > 0xFFFFFFFFULL) return false;
    }
    out = static_cast<uint32_t>(v);
    return true;
}

bool parse_channel_state(std::string_view sv, ChannelState& out) {
    if (sv.size() != 1) return false;
    switch (sv[0]) {
        case '0': out = ChannelState::Disabled; return true;
        case '1': out = ChannelState::Pending; return true;
        case '2': out = ChannelState::Done; return true;
        case '3': out = ChannelState::Failed; return true;
        default: return false;
    }
}

bool next_pipe_field(std::string_view& line, std::string_view& field) {
    size_t p = line.find('|');
    if (p == std::string_view::npos) {
        field = line;
        line = std::string_view{};
        return false;
    }
    field = line.substr(0, p);
    line.remove_prefix(p + 1);
    return true;
}

}  // namespace

bool serialize_state(const StateSnapshot& snap, char* out, size_t out_sz, size_t* out_len) {
    if (!out || out_sz == 0) return false;
    size_t limit = (out_sz - 1 < kStateMaxBytes) ? (out_sz - 1) : kStateMaxBytes;
    size_t pos = 0;

    for (size_t i = 0; i < snap.count && i < snap.entries.size(); ++i) {
        const StateEntry& e = snap.entries[i];
        char enc_id[64];
        char enc_num[160];
        char enc_date[128];
        if (!url_encode(e.id.view(), enc_id, sizeof(enc_id)) ||
            !url_encode(e.number.view(), enc_num, sizeof(enc_num)) ||
            !url_encode(e.date.view(), enc_date, sizeof(enc_date))) {
            continue;
        }
        char line[400];
        int n = std::snprintf(line, sizeof(line), "v1|%s|%s|%s|%u|%u|%u|%u\n",
                              enc_id, enc_num, enc_date,
                              static_cast<unsigned>(e.content_len),
                              static_cast<unsigned>(e.tg_state),
                              static_cast<unsigned>(e.qq_state),
                              e.marked_read ? 1U : 0U);
        if (n <= 0 || static_cast<size_t>(n) >= sizeof(line)) continue;
        if (pos + static_cast<size_t>(n) > limit) {
            break;  // Enforce strict <= 4 KB cap
        }
        std::memcpy(out + pos, line, static_cast<size_t>(n));
        pos += static_cast<size_t>(n);
    }

    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return true;
}

bool parse_state(std::string_view data, StateSnapshot& out) {
    out.clear();
    size_t pos = 0;
    while (pos < data.size() && out.count < out.entries.size()) {
        size_t nl = data.find('\n', pos);
        std::string_view line =
            (nl == std::string_view::npos) ? data.substr(pos) : data.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? data.size() : nl + 1;

        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) {
            line.remove_suffix(1);
        }
        if (line.empty()) continue;

        std::string_view f_ver, f_id, f_num, f_date, f_len, f_tg, f_qq, f_mr;
        if (!next_pipe_field(line, f_ver) || f_ver != "v1") continue;
        if (!next_pipe_field(line, f_id)) continue;
        if (!next_pipe_field(line, f_num)) continue;
        if (!next_pipe_field(line, f_date)) continue;
        if (!next_pipe_field(line, f_len)) continue;
        if (!next_pipe_field(line, f_tg)) continue;
        if (!next_pipe_field(line, f_qq)) continue;
        f_mr = line;

        StateEntry e;
        char dec[128];
        size_t dlen = 0;
        if (!url_decode(f_id, dec, sizeof(dec), &dlen) || !e.id.assign(dec, dlen) || e.id.empty()) {
            continue;
        }
        if (!url_decode(f_num, dec, sizeof(dec), &dlen) || !e.number.assign(dec, dlen)) {
            continue;
        }
        if (!url_decode(f_date, dec, sizeof(dec), &dlen) || !e.date.assign(dec, dlen)) {
            continue;
        }
        if (!parse_u32_field(f_len, e.content_len)) continue;
        if (!parse_channel_state(f_tg, e.tg_state)) continue;
        if (!parse_channel_state(f_qq, e.qq_state)) continue;
        if (f_mr != "0" && f_mr != "1") continue;
        e.marked_read = (f_mr == "1");

        out.entries[out.count++] = e;
    }
    return true;
}

bool load_state_file(const char* path, StateSnapshot& out) {
    out.clear();
    if (!path || !path[0]) return false;
    std::FILE* f = std::fopen(path, "rb");
    if (!f) return false;
    char buf[kStateMaxBytes + 1];
    size_t n = std::fread(buf, 1, kStateMaxBytes, f);
    std::fclose(f);
    buf[n] = '\0';
    return parse_state(std::string_view(buf, n), out);
}

bool save_state_file(const char* path, const StateSnapshot& snap) {
    if (!path || !path[0]) return false;
    char buf[kStateMaxBytes + 1];
    size_t len = 0;
    if (!serialize_state(snap, buf, sizeof(buf), &len)) {
        return false;
    }
    FixedStr<160> tmp_path;
    if (!tmp_path.set_fmt("%s.tmp", path)) {
        return false;
    }
    std::FILE* f = std::fopen(tmp_path.c_str(), "wb");
    if (!f) return false;
    bool ok = (len == 0 || std::fwrite(buf, 1, len, f) == len);
    if (std::fclose(f) != 0) ok = false;
    if (!ok) {
        std::remove(tmp_path.c_str());
        return false;
    }
#ifdef _WIN32
    std::remove(path);
#endif
    if (std::rename(tmp_path.c_str(), path) != 0) {
        std::remove(tmp_path.c_str());
        return false;
    }
    return true;
}

}  // namespace smsfwd
