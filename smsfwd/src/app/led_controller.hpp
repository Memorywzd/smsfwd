#pragma once

#include <cstddef>
#include <cstdint>

namespace smsfwd {

// Green Wi-Fi LED (GPIO 125, /sys/class/leds/wifi_led) indicator modes.
// Factory cellular LEDs (modem_b_led / modem_r_led) are NEVER touched by smsfwd.
enum class LedMode : uint8_t {
    Off = 0,        // Healthy: STA online, modem auth OK, all enabled channels healthy
    SlowBlink = 1,  // Network issue: STA offline/reconnecting or upstream DNS unreachable (500ms/1500ms)
    SolidOn = 2,    // Partial degradation: single-channel fault, 429 pause, SMS retry, or modem lockout wait
    FastBlink = 3,  // Critical fault: AUTH_FAILED, all channels faulted, or wlan0-vxd missing (100ms/100ms)
};

// Pure daemon health snapshot used to compute the desired LedMode.
struct LedHealthInput {
    bool wifi_online = false;
    bool wifi_hw_missing = false;
    bool wifi_upstream_degraded = false;
    bool auth_failed = false;
    bool auth_locked_waiting = false;
    bool all_channels_faulted = false;
    bool any_channel_degraded = false;
};

// Priority order: FastBlink > SlowBlink > SolidOn > Off.
LedMode compute_led_mode(const LedHealthInput& in);

const char* led_mode_name(LedMode mode);

// Drives /sys/class/leds/wifi_led via direct RAM sysfs POSIX I/O (zero flash writes, zero forks).
// Includes lightweight read-only drift verification to absorb zte_mifi's 0~3s trailing
// mmi_wifi_data_timer_cb write right after wlan0 is brought down.
class LedController {
public:
    explicit LedController(const char* led_dir = "/sys/class/leds/wifi_led");

    // Apply mode immediately on state transition, or run read-only drift check every 5s.
    void sync(LedMode mode, uint64_t now_ms, bool force_verify = false);

    LedMode current_mode() const { return applied_mode_; }
    bool has_applied() const { return applied_; }
    uint32_t write_count() const { return write_count_; }

private:
    bool matches_hardware(LedMode mode) const;
    bool apply_hardware(LedMode mode) const;
    bool write_attr(const char* attr, const char* value) const;
    bool read_attr(const char* attr, char* out, size_t out_sz) const;

    const char* led_dir_;
    LedMode applied_mode_ = LedMode::Off;
    bool applied_ = false;
    uint64_t last_verify_ms_ = 0;
    uint32_t write_count_ = 0;
};

}  // namespace smsfwd
