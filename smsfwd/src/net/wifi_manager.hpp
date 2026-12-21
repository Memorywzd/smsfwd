#pragma once

#include <cstdint>
#include <sys/types.h>

#include "core/config.hpp"

namespace smsfwd {

using WatchdogFn = void (*)();

struct WifiTickResult {
    bool became_online = false;
    bool became_offline = false;
    uint64_t offline_duration_sec = 0;
    bool forbidden_zone_recovered = false;
};

// Manages SSV6020C Wi-Fi STA (wlan0-vxd) strictly respecting hardware & watchdog constraints:
// - NEVER kills hostapd (triggers zte_mifi reboot watchdog)
// - NEVER starts STA while hostapd state is unknown or != DISABLED
// - Uses direct AF_UNIX SOCK_DGRAM control sockets for 15s patrol and DISABLE
// - Spawns wpa_supplicant WITHOUT -B via fork()+setsid() and tracks PID in /tmp/wpa_smsfwd.pid
// - Configures pure static IPv4 & default route (NO udhcpc, NEVER calls /sbin/udhcpc.sh)
class WifiManager {
public:
    explicit WifiManager(const Config& cfg);

    // Startup Steps 3 & 4 (Design §4.0): clean orphan wpa_supplicant, confirm hostapd DISABLED,
    // start wpa_supplicant, configure static IP & route.
    bool init_and_connect(WatchdogFn kick_wd);

    // Periodic patrol (15s hostapd/wpa/route check, 60s DNS probe, offline backoff reconnect).
    WifiTickResult tick(uint64_t now_ms, WatchdogFn kick_wd);

    // Signal an immediate connectivity check on next tick after push failures.
    void notify_push_failure(uint64_t now_ms);

    // Stop managed wpa_supplicant cleanly during daemon shutdown.
    void shutdown();

    bool is_online() const { return online_; }
    bool hw_missing() const { return hw_missing_; }
    bool upstream_degraded() const { return upstream_degraded_; }

private:
    bool cleanup_orphan_wpa(WatchdogFn kick_wd);
    void stop_wpa_supplicant(WatchdogFn kick_wd);
    bool ensure_hostapd_disabled(uint32_t max_wait_sec, WatchdogFn kick_wd);
    void sync_webui_ap_closed(WatchdogFn kick_wd);
    bool write_wpa_conf() const;
    bool start_wpa_and_static_net(WatchdogFn kick_wd);
    bool apply_static_ip_and_route(WatchdogFn kick_wd);
    bool repair_default_route(WatchdogFn kick_wd);
    bool recover_forbidden_zone(WatchdogFn kick_wd);
    bool check_wpa_alive_and_completed();

    static int ctrl_socket_request(const char* srv_path, const char* cmd,
                                   char* reply, size_t reply_sz);
    static bool query_ctrl_field(const char* srv_path, const char* key,
                                 char* val_out, size_t val_sz);
    static bool is_iface_up(const char* iface);
    static bool pid_matches_cmdline(pid_t pid, const char* needle);
    static bool run_cmd_timeout(const char* prog, char* const argv[],
                                uint32_t timeout_ms, WatchdogFn kick_wd,
                                int* exit_code = nullptr);
    static const char* find_tool(const char* sbin_path, const char* bin_path);
    static void sleep_with_watchdog(uint32_t seconds, WatchdogFn kick_wd);

    const Config& cfg_;
    pid_t wpa_pid_ = -1;
    bool online_ = false;
    bool was_ever_online_ = false;
    uint64_t offline_since_ms_ = 0;
    uint64_t next_reconnect_ms_ = 0;
    uint8_t reconnect_attempt_ = 0;
    uint64_t last_patrol_ms_ = 0;
    uint64_t last_probe_ms_ = 0;
    bool force_probe_ = false;
    bool hw_missing_ = false;
    bool upstream_degraded_ = false;
};

}  // namespace smsfwd
