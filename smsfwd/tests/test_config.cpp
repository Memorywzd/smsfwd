#include <cstdio>
#include <cstring>
#include <string>

#include "core/config.hpp"

namespace {

int g_fails = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_fails;                                                                \
        }                                                                             \
    } while (0)

std::string valid_base_conf() {
    return
        "# Full-line comment\n"
        "  # Indented comment\n"
        "device_name = unicom\n"
        "webui_password = pass#with spaces\n"
        "wifi_ssid = IoT #2.4G\n"
        "wifi_psk = psk#12345678\n"
        "static_ip = 192.168.1.61\n"
        "static_netmask = 255.255.255.0\n"
        "static_gateway = 192.168.1.2\n"
        "dns_primary = 223.5.5.5\n"
        "dns_secondary = 223.6.6.6\n"
        "tg_enabled = 1\n"
        "tg_host = api.telegram.org\n"
        "tg_port = 443\n"
        "tg_bot_token = 123456:ABC-DEF\n"
        "tg_chat_id = -1001234567890\n"
        "qq_enabled = 1\n"
        "qq_host = bot.example.com\n"
        "qq_port = 6173\n"
        "qq_path = /send_msg\n"
        "qq_access_token = tok#123\n"
        "qq_message_type = group\n"
        "qq_id = 123456789\n";
}

void test_valid_defaults_and_hash_in_values() {
    smsfwd::Config cfg;
    smsfwd::FixedStr<160> err;
    CHECK(smsfwd::load_config_from_string(valid_base_conf(), cfg, err));
    CHECK(cfg.device_name == "unicom");
    // No inline comment stripping: '#' and internal spaces preserved!
    CHECK(cfg.webui_password == "pass#with spaces");
    CHECK(cfg.wifi_ssid == "IoT #2.4G");
    CHECK(cfg.wifi_psk == "psk#12345678");
    CHECK(cfg.qq_access_token == "tok#123");

    // Verify design §5 defaults
    CHECK(cfg.sms_debounce_sec == 5);
    CHECK(cfg.sms_debounce_max_sec == 20);
    CHECK(cfg.sms_fallback_poll_sec == 15);
    CHECK(cfg.sms_fetch_count == 10);
    CHECK(cfg.sms_max_content_bytes == 2048);
    CHECK(cfg.auto_delete_margin == 10);
    CHECK(cfg.retry_slow_after_sec == 1800);
    CHECK(cfg.retry_slow_interval_sec == 600);
    CHECK(cfg.send_min_interval_ms == 1500);
    CHECK(cfg.http_timeout_sec == 15);
    CHECK(cfg.watchdog_sec == 120);
    CHECK(cfg.tls_verify == true);
    CHECK(cfg.notify_on_boot == true);
    CHECK(cfg.notify_on_recovery == true);
}

void test_invalid_configs() {
    smsfwd::Config cfg;
    smsfwd::FixedStr<160> err;

    // 1. webui_password > 31 bytes (firmware lockout/error limit)
    {
        std::string s = valid_base_conf() + "webui_password=12345678901234567890123456789012\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    // 2. empty webui_password
    {
        std::string s = valid_base_conf() + "webui_password=\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    // 3. double quote in wifi_ssid or wifi_psk (wpa_supplicant.conf injection guard)
    {
        std::string s = valid_base_conf() + "wifi_ssid=Bad\"SSID\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    {
        std::string s = valid_base_conf() + "wifi_psk=bad\"password\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    // 4. invalid IPv4
    {
        std::string s = valid_base_conf() + "static_ip=192.168.1.256\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    {
        std::string s = valid_base_conf() + "static_gateway=192.168.01.2\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    // 5. watchdog_sec <= http_timeout_sec
    {
        std::string s = valid_base_conf() + "http_timeout_sec=35\nwatchdog_sec=35\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    // 6. sms_debounce_max_sec < sms_debounce_sec
    {
        std::string s = valid_base_conf() + "sms_debounce_sec=15\nsms_debounce_max_sec=10\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    // 7. unknown key & malformed line
    {
        std::string s = valid_base_conf() + "nonexistent_key=1\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    {
        std::string s = valid_base_conf() + "line_without_equals\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    // 8. invalid qq_message_type
    {
        std::string s = valid_base_conf() + "qq_message_type=channel\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
    // 9. space in device_name
    {
        std::string s = valid_base_conf() + "device_name=my dongle\n";
        CHECK(!smsfwd::load_config_from_string(s, cfg, err));
    }
}

}  // namespace

int main() {
    test_valid_defaults_and_hash_in_values();
    test_invalid_configs();

    if (g_fails == 0) {
        std::printf("test_config: ALL PASSED\n");
        return 0;
    }
    std::fprintf(stderr, "test_config: %d FAILURE(S)\n", g_fails);
    return 1;
}
