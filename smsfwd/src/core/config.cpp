#include "config.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace smsfwd {

namespace {

std::string_view trim_sv(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() &&
           (sv[start] == ' ' || sv[start] == '\t' || sv[start] == '\r' || sv[start] == '\n')) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start &&
           (sv[end - 1] == ' ' || sv[end - 1] == '\t' || sv[end - 1] == '\r' || sv[end - 1] == '\n')) {
        --end;
    }
    return sv.substr(start, end - start);
}

bool parse_uint32(std::string_view sv, uint32_t& out) {
    if (sv.empty() || sv.size() > 10) return false;
    uint64_t val = 0;
    for (char c : sv) {
        if (c < '0' || c > '9') return false;
        val = val * 10 + static_cast<uint64_t>(c - '0');
        if (val > 0xFFFFFFFFULL) return false;
    }
    out = static_cast<uint32_t>(val);
    return true;
}

bool parse_bool(std::string_view sv, bool& out) {
    if (sv == "1" || sv == "true" || sv == "TRUE" || sv == "yes") {
        out = true;
        return true;
    }
    if (sv == "0" || sv == "false" || sv == "FALSE" || sv == "no") {
        out = false;
        return true;
    }
    return false;
}

bool contains_forbidden_wifi_char(std::string_view sv) {
    for (char c : sv) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (c == '"' || c == '\r' || c == '\n' || c == '\0' || uc < 0x20 || uc == 0x7F) {
            return true;
        }
    }
    return false;
}

bool contains_ctrl_or_space(std::string_view sv) {
    for (char c : sv) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc <= 0x20 || uc == 0x7F) return true;
    }
    return false;
}

}  // namespace

bool is_valid_ipv4(std::string_view ip) {
    if (ip.empty() || ip.size() > 15) return false;
    int parts = 0;
    size_t i = 0;
    while (i < ip.size()) {
        if (parts >= 4) return false;
        if (ip[i] < '0' || ip[i] > '9') return false;
        uint32_t octet = 0;
        int digits = 0;
        if (ip[i] == '0' && i + 1 < ip.size() && ip[i + 1] != '.') {
            return false;  // disallow ambiguous leading zeros
        }
        while (i < ip.size() && ip[i] >= '0' && ip[i] <= '9') {
            octet = octet * 10 + static_cast<uint32_t>(ip[i] - '0');
            ++digits;
            ++i;
            if (digits > 3 || octet > 255) return false;
        }
        ++parts;
        if (i < ip.size()) {
            if (ip[i] != '.') return false;
            ++i;
            if (i == ip.size()) return false;  // trailing dot
        }
    }
    return parts == 4;
}

bool load_config_from_string(std::string_view content, Config& out, FixedStr<160>& err) {
    out = Config{};
    err.clear();

    // Strip UTF-8 BOM if present
    if (content.size() >= 3 &&
        static_cast<unsigned char>(content[0]) == 0xEF &&
        static_cast<unsigned char>(content[1]) == 0xBB &&
        static_cast<unsigned char>(content[2]) == 0xBF) {
        content.remove_prefix(3);
    }

    size_t pos = 0;
    uint32_t line_no = 0;
    while (pos < content.size()) {
        ++line_no;
        size_t nl = content.find('\n', pos);
        std::string_view raw_line =
            (nl == std::string_view::npos) ? content.substr(pos) : content.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? content.size() : nl + 1;

        std::string_view line = trim_sv(raw_line);
        if (line.empty() || line[0] == '#') {
            continue;
        }

        size_t eq = line.find('=');
        if (eq == std::string_view::npos) {
            err.set_fmt("line %u: missing '='", line_no);
            return false;
        }

        std::string_view key = trim_sv(line.substr(0, eq));
        std::string_view val = trim_sv(line.substr(eq + 1));  // No inline comment stripping!
        if (key.empty()) {
            err.set_fmt("line %u: empty key", line_no);
            return false;
        }

        auto set_str = [&](auto& target) -> bool {
            if (!target.assign(val)) {
                err.set_fmt("line %u: value too long for %.*s", line_no,
                            static_cast<int>(key.size()), key.data());
                return false;
            }
            return true;
        };
        auto set_u32 = [&](uint32_t& target) -> bool {
            if (!parse_uint32(val, target)) {
                err.set_fmt("line %u: invalid uint32 for %.*s", line_no,
                            static_cast<int>(key.size()), key.data());
                return false;
            }
            return true;
        };
        auto set_port = [&](uint16_t& target) -> bool {
            uint32_t tmp = 0;
            if (!parse_uint32(val, tmp) || tmp == 0 || tmp > 65535) {
                err.set_fmt("line %u: invalid port for %.*s", line_no,
                            static_cast<int>(key.size()), key.data());
                return false;
            }
            target = static_cast<uint16_t>(tmp);
            return true;
        };
        auto set_b = [&](bool& target) -> bool {
            if (!parse_bool(val, target)) {
                err.set_fmt("line %u: invalid bool for %.*s", line_no,
                            static_cast<int>(key.size()), key.data());
                return false;
            }
            return true;
        };

        bool ok = true;
        if (key == "device_name") ok = set_str(out.device_name);
        else if (key == "webui_password") ok = set_str(out.webui_password);
        else if (key == "wifi_ssid") ok = set_str(out.wifi_ssid);
        else if (key == "wifi_psk") ok = set_str(out.wifi_psk);
        else if (key == "static_ip") ok = set_str(out.static_ip);
        else if (key == "static_netmask") ok = set_str(out.static_netmask);
        else if (key == "static_gateway") ok = set_str(out.static_gateway);
        else if (key == "dns_primary") ok = set_str(out.dns_primary);
        else if (key == "dns_secondary") ok = set_str(out.dns_secondary);
        else if (key == "tg_enabled") ok = set_b(out.tg_enabled);
        else if (key == "tg_host") ok = set_str(out.tg_host);
        else if (key == "tg_port") ok = set_port(out.tg_port);
        else if (key == "tg_bot_token") ok = set_str(out.tg_bot_token);
        else if (key == "tg_chat_id") ok = set_str(out.tg_chat_id);
        else if (key == "qq_enabled") ok = set_b(out.qq_enabled);
        else if (key == "qq_host") ok = set_str(out.qq_host);
        else if (key == "qq_port") ok = set_port(out.qq_port);
        else if (key == "qq_path") ok = set_str(out.qq_path);
        else if (key == "qq_access_token") ok = set_str(out.qq_access_token);
        else if (key == "qq_message_type") ok = set_str(out.qq_message_type);
        else if (key == "qq_id") ok = set_str(out.qq_id);
        else if (key == "sms_debounce_sec") ok = set_u32(out.sms_debounce_sec);
        else if (key == "sms_debounce_max_sec") ok = set_u32(out.sms_debounce_max_sec);
        else if (key == "sms_fallback_poll_sec") ok = set_u32(out.sms_fallback_poll_sec);
        else if (key == "sms_fetch_count") ok = set_u32(out.sms_fetch_count);
        else if (key == "sms_max_content_bytes") ok = set_u32(out.sms_max_content_bytes);
        else if (key == "auto_delete_margin") ok = set_u32(out.auto_delete_margin);
        else if (key == "retry_slow_after_sec") ok = set_u32(out.retry_slow_after_sec);
        else if (key == "retry_slow_interval_sec") ok = set_u32(out.retry_slow_interval_sec);
        else if (key == "send_min_interval_ms") ok = set_u32(out.send_min_interval_ms);
        else if (key == "http_timeout_sec") ok = set_u32(out.http_timeout_sec);
        else if (key == "watchdog_sec") ok = set_u32(out.watchdog_sec);
        else if (key == "tls_verify") ok = set_b(out.tls_verify);
        else if (key == "notify_on_boot") ok = set_b(out.notify_on_boot);
        else if (key == "notify_on_recovery") ok = set_b(out.notify_on_recovery);
        else {
            err.set_fmt("line %u: unknown key '%.*s'", line_no,
                        static_cast<int>(key.size()), key.data());
            return false;
        }
        if (!ok) return false;
    }

    return validate_config(out, err);
}

bool load_config_file(const char* path, Config& out, FixedStr<160>& err) {
    if (!path || !path[0]) {
        err.assign("empty config path");
        return false;
    }
    std::FILE* f = std::fopen(path, "rb");
    if (!f) {
        err.set_fmt("cannot open config file: %s", path);
        return false;
    }
    static constexpr size_t kMaxConfBytes = 16384;
    char buf[kMaxConfBytes + 1];
    size_t n = std::fread(buf, 1, kMaxConfBytes, f);
    int extra = std::fgetc(f);
    std::fclose(f);
    if (extra != EOF) {
        err.assign("config file exceeds 16 KB limit");
        return false;
    }
    buf[n] = '\0';
    return load_config_from_string(std::string_view(buf, n), out, err);
}

bool validate_config(const Config& cfg, FixedStr<160>& err) {
    err.clear();

    if (cfg.device_name.empty() || contains_ctrl_or_space(cfg.device_name.view())) {
        err.assign("device_name must be non-empty without spaces or control chars");
        return false;
    }
    if (cfg.webui_password.empty() || cfg.webui_password.size() > 31) {
        err.assign("webui_password must be 1..31 bytes (firmware limit)");
        return false;
    }
    if (cfg.wifi_ssid.empty() || cfg.wifi_ssid.size() > 32 ||
        contains_forbidden_wifi_char(cfg.wifi_ssid.view())) {
        err.assign("wifi_ssid invalid (empty, >32B, or contains quote/control char)");
        return false;
    }
    if (cfg.wifi_psk.size() > 63 || contains_forbidden_wifi_char(cfg.wifi_psk.view())) {
        err.assign("wifi_psk invalid (>63B or contains quote/control char)");
        return false;
    }
    if (!cfg.wifi_psk.empty() && cfg.wifi_psk.size() < 8) {
        err.assign("wifi_psk must be 8..63 bytes (or empty for open network)");
        return false;
    }
    if (!is_valid_ipv4(cfg.static_ip.view())) {
        err.assign("invalid static_ip");
        return false;
    }
    if (!is_valid_ipv4(cfg.static_netmask.view())) {
        err.assign("invalid static_netmask");
        return false;
    }
    if (!is_valid_ipv4(cfg.static_gateway.view())) {
        err.assign("invalid static_gateway");
        return false;
    }
    if (!is_valid_ipv4(cfg.dns_primary.view())) {
        err.assign("invalid dns_primary");
        return false;
    }
    if (!cfg.dns_secondary.empty() && !is_valid_ipv4(cfg.dns_secondary.view())) {
        err.assign("invalid dns_secondary");
        return false;
    }

    if (cfg.tg_enabled) {
        if (cfg.tg_host.empty() || cfg.tg_port == 0 ||
            cfg.tg_bot_token.empty() || cfg.tg_chat_id.empty()) {
            err.assign("tg_enabled=1 requires tg_host, tg_port, tg_bot_token, tg_chat_id");
            return false;
        }
    }
    if (cfg.qq_enabled) {
        if (cfg.qq_host.empty() || cfg.qq_port == 0 ||
            cfg.qq_path.empty() || cfg.qq_path.c_str()[0] != '/' ||
            cfg.qq_id.empty()) {
            err.assign("qq_enabled=1 requires qq_host, qq_port, qq_path(/...), qq_id");
            return false;
        }
        if (cfg.qq_message_type != "group" && cfg.qq_message_type != "private") {
            err.assign("qq_message_type must be 'group' or 'private'");
            return false;
        }
    }

    if (cfg.sms_debounce_sec > 300) {
        err.assign("sms_debounce_sec must be <= 300");
        return false;
    }
    if (cfg.sms_debounce_max_sec < cfg.sms_debounce_sec || cfg.sms_debounce_max_sec > 600) {
        err.assign("sms_debounce_max_sec must be in [sms_debounce_sec, 600]");
        return false;
    }
    if (cfg.sms_fallback_poll_sec < 1 || cfg.sms_fallback_poll_sec > 3600) {
        err.assign("sms_fallback_poll_sec must be 1..3600");
        return false;
    }
    if (cfg.sms_fetch_count < 1 || cfg.sms_fetch_count > 30) {
        err.assign("sms_fetch_count must be 1..30");
        return false;
    }
    if (cfg.sms_max_content_bytes < 64 || cfg.sms_max_content_bytes > 2048) {
        err.assign("sms_max_content_bytes must be 64..2048");
        return false;
    }
    if (cfg.auto_delete_margin < 1 || cfg.auto_delete_margin > 90) {
        err.assign("auto_delete_margin must be 1..90");
        return false;
    }
    if (cfg.retry_slow_after_sec < 60 || cfg.retry_slow_interval_sec < 30) {
        err.assign("retry_slow_after_sec >= 60 and retry_slow_interval_sec >= 30 required");
        return false;
    }
    if (cfg.http_timeout_sec < 1 || cfg.http_timeout_sec > 60) {
        err.assign("http_timeout_sec must be 1..60");
        return false;
    }
    if (cfg.watchdog_sec < 30 || cfg.watchdog_sec > 600 ||
        cfg.watchdog_sec <= cfg.http_timeout_sec) {
        err.assign("watchdog_sec must be 30..600 and strictly > http_timeout_sec");
        return false;
    }

    return true;
}

}  // namespace smsfwd
