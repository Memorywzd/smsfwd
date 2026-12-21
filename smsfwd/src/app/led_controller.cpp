#include "led_controller.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

#include "core/logger.hpp"
#include "core/scoped_fd.hpp"

namespace smsfwd {

namespace {

constexpr uint64_t kDriftCheckIntervalMs = 5000ULL;

constexpr int kSlowOnMs = 500;
constexpr int kSlowOffMs = 1500;
constexpr int kFastOnMs = 100;
constexpr int kFastOffMs = 100;

bool trigger_is_active(const char* trig_buf, const char* name) {
    if (!trig_buf || !name) return false;
    // Linux sysfs format: "none mmc0 mmc1 [timer] rfkill0"
    char bracketed[24];
    int n = std::snprintf(bracketed, sizeof(bracketed), "[%s]", name);
    if (n > 0 && static_cast<size_t>(n) < sizeof(bracketed) &&
        std::strstr(trig_buf, bracketed) != nullptr) {
        return true;
    }
    // Plain-file fallback for host unit tests
    return std::strcmp(trig_buf, name) == 0;
}

}  // namespace

LedMode compute_led_mode(const LedHealthInput& in) {
    if (in.auth_failed || in.all_channels_faulted || in.wifi_hw_missing) {
        return LedMode::FastBlink;
    }
    if (!in.wifi_online || in.wifi_upstream_degraded) {
        return LedMode::SlowBlink;
    }
    if (in.any_channel_degraded || in.auth_locked_waiting) {
        return LedMode::SolidOn;
    }
    return LedMode::Off;
}

const char* led_mode_name(LedMode mode) {
    switch (mode) {
        case LedMode::Off:
            return "OFF(healthy)";
        case LedMode::SlowBlink:
            return "SLOW_BLINK(wifi_reconnect)";
        case LedMode::SolidOn:
            return "SOLID_ON(degraded)";
        case LedMode::FastBlink:
            return "FAST_BLINK(critical)";
    }
    return "UNKNOWN";
}

LedController::LedController(const char* led_dir)
    : led_dir_(led_dir ? led_dir : "/sys/class/leds/wifi_led") {}

bool LedController::write_attr(const char* attr, const char* value) const {
    if (!led_dir_ || !attr || !value) return false;
    char path[128];
    int n = std::snprintf(path, sizeof(path), "%s/%s", led_dir_, attr);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(path)) return false;

#ifdef _WIN32
    ScopedFd fd(::_open(path, _O_WRONLY | _O_TRUNC | _O_BINARY));
#else
    ScopedFd fd(::open(path, O_WRONLY | O_TRUNC));
#endif
    if (!fd.valid()) return false;

    size_t vlen = std::strlen(value);
#ifdef _WIN32
    int w = ::_write(fd.get(), value, static_cast<unsigned int>(vlen));
    return w == static_cast<int>(vlen);
#else
    ssize_t w = ::write(fd.get(), value, vlen);
    return w == static_cast<ssize_t>(vlen);
#endif
}

bool LedController::read_attr(const char* attr, char* out, size_t out_sz) const {
    if (!led_dir_ || !attr || !out || out_sz < 2) return false;
    out[0] = '\0';

    char path[128];
    int n = std::snprintf(path, sizeof(path), "%s/%s", led_dir_, attr);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(path)) return false;

#ifdef _WIN32
    ScopedFd fd(::_open(path, _O_RDONLY | _O_BINARY));
#else
    ScopedFd fd(::open(path, O_RDONLY));
#endif
    if (!fd.valid()) return false;

#ifdef _WIN32
    int r = ::_read(fd.get(), out, static_cast<unsigned int>(out_sz - 1));
#else
    ssize_t r = ::read(fd.get(), out, out_sz - 1);
#endif
    if (r < 0) return false;
    size_t len = static_cast<size_t>(r);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r' || out[len - 1] == ' ')) {
        --len;
    }
    out[len] = '\0';
    return true;
}

bool LedController::matches_hardware(LedMode mode) const {
    char trig[64];
    if (!read_attr("trigger", trig, sizeof(trig))) {
        return true;  // Sysfs unavailable (e.g., unsupported hardware): avoid write loops
    }

    switch (mode) {
        case LedMode::Off: {
            if (!trigger_is_active(trig, "none")) return false;
            char bright[16];
            return read_attr("brightness", bright, sizeof(bright)) && std::atoi(bright) == 0;
        }
        case LedMode::SolidOn: {
            if (!trigger_is_active(trig, "none")) return false;
            char bright[16];
            return read_attr("brightness", bright, sizeof(bright)) && std::atoi(bright) > 0;
        }
        case LedMode::SlowBlink:
        case LedMode::FastBlink: {
            if (!trigger_is_active(trig, "timer")) return false;
            char on_buf[16];
            char off_buf[16];
            if (!read_attr("delay_on", on_buf, sizeof(on_buf))) return false;
            if (!read_attr("delay_off", off_buf, sizeof(off_buf))) return false;
            int want_on = (mode == LedMode::SlowBlink) ? kSlowOnMs : kFastOnMs;
            int want_off = (mode == LedMode::SlowBlink) ? kSlowOffMs : kFastOffMs;
            return std::atoi(on_buf) == want_on && std::atoi(off_buf) == want_off;
        }
    }
    return true;
}

bool LedController::apply_hardware(LedMode mode) const {
    switch (mode) {
        case LedMode::Off: {
            bool ok = write_attr("trigger", "none");
            return write_attr("brightness", "0") && ok;
        }
        case LedMode::SolidOn: {
            bool ok = write_attr("trigger", "none");
            return write_attr("brightness", "1") && ok;
        }
        case LedMode::SlowBlink:
        case LedMode::FastBlink: {
            // Exact Linux 3.4 leds-gpio + ledtrig-timer sequence matching zte_mifi mmi_LanLedBlinkOpt
            const char* on_str = (mode == LedMode::SlowBlink) ? "500" : "100";
            const char* off_str = (mode == LedMode::SlowBlink) ? "1500" : "100";
            write_attr("trigger", "none");
            write_attr("brightness", "1");
            bool ok = write_attr("trigger", "timer");
            ok = write_attr("delay_on", on_str) && ok;
            ok = write_attr("delay_off", off_str) && ok;
            return ok;
        }
    }
    return false;
}

void LedController::sync(LedMode mode, uint64_t now_ms, bool force_verify) {
    if (!applied_ || mode != applied_mode_) {
        if (apply_hardware(mode)) {
            ++write_count_;
            log_info("led", "wifi_led -> %s", led_mode_name(mode));
        } else {
            log_debug("led", "wifi_led write skipped/failed for %s (%s)",
                      led_mode_name(mode), led_dir_);
        }
        applied_ = true;
        applied_mode_ = mode;
        last_verify_ms_ = now_ms;
        return;
    }

    if (force_verify || (now_ms >= last_verify_ms_ && (now_ms - last_verify_ms_) >= kDriftCheckIntervalMs)) {
        last_verify_ms_ = now_ms;
        if (!matches_hardware(applied_mode_)) {
            log_warn("led", "wifi_led drifted externally; restoring %s",
                     led_mode_name(applied_mode_));
            if (apply_hardware(applied_mode_)) {
                ++write_count_;
            }
        }
    }
}

}  // namespace smsfwd
