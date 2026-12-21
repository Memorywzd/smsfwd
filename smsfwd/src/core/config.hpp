#pragma once

#include <cstdint>
#include <string_view>

#include "fixed_str.hpp"

namespace smsfwd {

struct Config {
    // Device identity & local WebUI auth
    FixedStr<32> device_name;
    FixedStr<64> webui_password;

    // Wi-Fi STA & static IPv4 (no udhcpc)
    FixedStr<64> wifi_ssid;
    FixedStr<80> wifi_psk;
    FixedStr<20> static_ip;
    FixedStr<20> static_netmask;
    FixedStr<20> static_gateway;
    FixedStr<20> dns_primary;
    FixedStr<20> dns_secondary;

    // Telegram Bot channel
    bool tg_enabled = false;
    FixedStr<96> tg_host{"api.telegram.org"};
    uint16_t tg_port = 443;
    FixedStr<128> tg_bot_token;
    FixedStr<48> tg_chat_id;

    // QQ OneBot channel
    bool qq_enabled = false;
    FixedStr<96> qq_host;
    uint16_t qq_port = 443;
    FixedStr<96> qq_path{"/send_msg"};
    FixedStr<128> qq_access_token;
    FixedStr<16> qq_message_type{"group"};
    FixedStr<48> qq_id;

    // Pipeline & resilience parameters (defaults match design doc §5)
    uint32_t sms_debounce_sec = 5;
    uint32_t sms_debounce_max_sec = 20;
    uint32_t sms_fallback_poll_sec = 15;
    uint32_t sms_fetch_count = 10;
    uint32_t sms_max_content_bytes = 2048;
    uint32_t auto_delete_margin = 10;
    uint32_t retry_slow_after_sec = 1800;
    uint32_t retry_slow_interval_sec = 600;
    uint32_t send_min_interval_ms = 1500;
    uint32_t http_timeout_sec = 15;
    uint32_t watchdog_sec = 120;
    bool tls_verify = true;
    bool notify_on_boot = true;
    bool notify_on_recovery = true;
};

bool is_valid_ipv4(std::string_view ip);
bool load_config_from_string(std::string_view content, Config& out, FixedStr<160>& err);
bool load_config_file(const char* path, Config& out, FixedStr<160>& err);
bool validate_config(const Config& cfg, FixedStr<160>& err);

}  // namespace smsfwd
