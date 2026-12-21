#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "app/led_controller.hpp"
#include "app/sms_pipeline.hpp"
#include "core/config.hpp"
#include "core/logger.hpp"
#include "core/types.hpp"
#include "modem/goahead_modem.hpp"
#include "net/http_client.hpp"
#include "net/sntp.hpp"
#include "net/wifi_manager.hpp"
#include "notify/qq_notifier.hpp"
#include "notify/telegram_notifier.hpp"

#if defined(__linux__) && defined(__arm__) && !defined(__EXCEPTIONS)
// Minimal C++ ABI runtime hooks for static musl ARM builds without libunwind/libc++abi bloat.
extern "C" void __cxa_pure_virtual() { ::_exit(1); }
void operator delete(void*) noexcept {}
void operator delete(void*, std::size_t) noexcept {}
namespace std {
inline namespace __1 {
void __libcpp_verbose_abort(const char*, ...) noexcept { ::_exit(1); }
}  // namespace __1
}  // namespace std
#endif

namespace {

constexpr const char* kDefaultConfigPath = "/mnt/userdata/smsfwd/smsfwd.conf";
constexpr const char* kExtraAnchorsDir = "/mnt/userdata/smsfwd/anchors";
constexpr const char* kLogPath = "/tmp/smsfwd.log";
constexpr const char* kPidPath = "/tmp/smsfwd.pid";
constexpr const char* kStatePath = "/tmp/smsfwd_state";
constexpr const char* kSmsDbPath = "/etc_rw/sms.db";

volatile sig_atomic_t g_stop = 0;
uint32_t g_watchdog_sec = 120;
smsfwd::SntpClient* g_sntp_ptr = nullptr;

void handle_signal(int /*sig*/) {
    g_stop = 1;
}

void kick_watchdog() {
    if (g_watchdog_sec > 0) {
        ::alarm(g_watchdog_sec);
    }
}

uint64_t logger_utc_time() {
    return g_sntp_ptr ? g_sntp_ptr->now_utc_sec() : 0ULL;
}

bool pid_is_smsfwd(pid_t pid) {
    if (pid <= 1) return false;
    if (::kill(pid, 0) != 0) return false;
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/cmdline", static_cast<int>(pid));
    std::FILE* f = std::fopen(path, "rb");
    if (!f) return false;
    char buf[256];
    size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
    std::fclose(f);
    if (n == 0) return false;
    for (size_t i = 0; i < n; ++i) {
        if (buf[i] == '\0') buf[i] = ' ';
    }
    buf[n] = '\0';
    return std::strstr(buf, "smsfwd") != nullptr;
}

bool acquire_single_instance_pid() {
    if (std::FILE* f = std::fopen(kPidPath, "r")) {
        char pbuf[32] = {};
        int old_pid = std::fgets(pbuf, sizeof(pbuf), f) ? std::atoi(pbuf) : 0;
        if (old_pid > 1 &&
            old_pid != static_cast<int>(::getpid()) &&
            pid_is_smsfwd(static_cast<pid_t>(old_pid))) {
            std::fclose(f);
            smsfwd::log_warn("main", "another smsfwd instance is already running (pid=%d); exiting",
                             old_pid);
            return false;
        }
        std::fclose(f);
    }

    std::FILE* wf = std::fopen(kPidPath, "wb");
    if (!wf) {
        smsfwd::log_error("main", "failed to write %s", kPidPath);
        return false;
    }
    std::fprintf(wf, "%d\n", static_cast<int>(::getpid()));
    std::fclose(wf);
    return true;
}

smsfwd::DbStat stat_sms_db(void* /*ctx*/) {
    smsfwd::DbStat out{};
    struct stat st;
    if (::stat(kSmsDbPath, &st) == 0) {
        out.valid = true;
        out.mtime = static_cast<int64_t>(st.st_mtime);
        out.size = static_cast<int64_t>(st.st_size);
    }
    return out;
}

void format_sntp_time(smsfwd::FixedStr<32>& out, void* ctx) {
    auto* sntp = static_cast<smsfwd::SntpClient*>(ctx);
    if (sntp) {
        sntp->format_cst_time(out);
    } else {
        out.assign("unsynced");
    }
}

void on_push_fail_cb(uint64_t now_ms, void* ctx) {
    auto* wifi = static_cast<smsfwd::WifiManager*>(ctx);
    if (wifi) wifi->notify_push_failure(now_ms);
}

void on_after_delete_cb(void* /*ctx*/) {
    struct timespec ts{0, 250000000L};  // 250ms wait for SQLite commit on JFFS2
    ::nanosleep(&ts, nullptr);
}

struct HookCtx {
    smsfwd::SntpClient* sntp;
    smsfwd::WifiManager* wifi;
};

void format_sntp_time_wrapped(smsfwd::FixedStr<32>& out, void* ctx) {
    auto* hc = static_cast<HookCtx*>(ctx);
    format_sntp_time(out, hc ? hc->sntp : nullptr);
}

void on_push_fail_wrapped(uint64_t now_ms, void* ctx) {
    auto* hc = static_cast<HookCtx*>(ctx);
    on_push_fail_cb(now_ms, hc ? hc->wifi : nullptr);
}

void sleep_interruptible_1s() {
    for (int i = 0; i < 5 && !g_stop; ++i) {
        struct timespec ts{0, 200000000L};  // 200ms slices
        ::nanosleep(&ts, nullptr);
    }
}

void sync_status_led(smsfwd::LedController& led,
                     const smsfwd::WifiManager& wifi,
                     const smsfwd::SmsPipeline& pipeline,
                     uint64_t now_ms,
                     bool force_verify = false) {
    smsfwd::LedHealthInput in{};
    in.wifi_online = wifi.is_online();
    in.wifi_hw_missing = wifi.hw_missing();
    in.wifi_upstream_degraded = wifi.upstream_degraded();
    in.auth_failed = (pipeline.auth_state() == smsfwd::AuthState::AuthFailed);
    in.auth_locked_waiting = (pipeline.auth_state() == smsfwd::AuthState::LockedWaiting);
    in.all_channels_faulted = pipeline.all_enabled_channels_faulted();
    in.any_channel_degraded = pipeline.has_channel_degradation(now_ms);
    led.sync(smsfwd::compute_led_mode(in), now_ms, force_verify);
}

void print_usage(const char* argv0) {
    std::fprintf(stderr,
                 "Usage: %s [-c <config_path>] [--foreground] [--debug] [--check-config]\n",
                 argv0);
}

}  // namespace

int main(int argc, char** argv) {
    const char* config_path = kDefaultConfigPath;
    bool foreground = false;
    bool debug_log = false;
    bool check_only = false;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            config_path = argv[++i];
        } else if (std::strcmp(argv[i], "--foreground") == 0) {
            foreground = true;
        } else if (std::strcmp(argv[i], "--debug") == 0) {
            debug_log = true;
        } else if (std::strcmp(argv[i], "--check-config") == 0) {
            check_only = true;
        } else if (std::strcmp(argv[i], "-h") == 0 || std::strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            print_usage(argv[0]);
            return 2;
        }
    }

    // ---- Step 1: Config validation, signals, bounded logger, watchdog, single-instance PID ----
    smsfwd::Logger::instance().init(
        check_only ? nullptr : kLogPath,
        foreground || check_only,
        smsfwd::kLogMaxBytes,
        debug_log ? smsfwd::LogLevel::Debug : smsfwd::LogLevel::Info);

    static smsfwd::Config cfg;
    smsfwd::FixedStr<160> cfg_err;
    if (!smsfwd::load_config_file(config_path, cfg, cfg_err)) {
        smsfwd::log_error("main", "config load/validation failed (%s): %s",
                          config_path, cfg_err.c_str());
        return 1;
    }
    if (check_only) {
        std::fprintf(stderr, "config OK: device=%s ip=%s tg=%d qq=%d\n",
                     cfg.device_name.c_str(), cfg.static_ip.c_str(),
                     cfg.tg_enabled ? 1 : 0, cfg.qq_enabled ? 1 : 0);
        return 0;
    }

    ::signal(SIGPIPE, SIG_IGN);
    ::signal(SIGHUP, SIG_IGN);
    struct sigaction sa{};
    sa.sa_handler = handle_signal;
    ::sigemptyset(&sa.sa_mask);
    ::sigaction(SIGTERM, &sa, nullptr);
    ::sigaction(SIGINT, &sa, nullptr);

    g_watchdog_sec = cfg.watchdog_sec;
    kick_watchdog();

    if (!acquire_single_instance_pid()) {
        return 0;
    }

    smsfwd::log_info("main", "starting smsfwd pid=%d device=%s ip=%s tg=%d qq=%d",
                     static_cast<int>(::getpid()), cfg.device_name.c_str(),
                     cfg.static_ip.c_str(), cfg.tg_enabled ? 1 : 0, cfg.qq_enabled ? 1 : 0);

    // Allocate heavy fixed-buffer objects statically (outside thread stack)
    static smsfwd::HttpClient http;
    http.load_extra_anchors(kExtraAnchorsDir);

    static smsfwd::SntpClient sntp;
    g_sntp_ptr = &sntp;
    smsfwd::Logger::instance().set_utc_time_fn(logger_utc_time);

    smsfwd::WifiManager wifi(cfg);
    smsfwd::LedController led;
    smsfwd::GoAheadModem modem(cfg, http);
    smsfwd::TelegramNotifier tg(cfg, http, sntp);
    smsfwd::QqNotifier qq(cfg, http, sntp);

    HookCtx hook_ctx{&sntp, &wifi};
    smsfwd::PipelineHooks hooks{};
    hooks.stat_db = stat_sms_db;
    hooks.format_time = format_sntp_time_wrapped;
    hooks.on_push_failure = on_push_fail_wrapped;
    hooks.on_after_delete = on_after_delete_cb;
    hooks.ctx = &hook_ctx;

    static smsfwd::SmsPipeline pipeline(cfg, modem, &tg, &qq, kStatePath, hooks);

    // ---- Step 2: Local GoAhead login & cellular zero-cost check BEFORE any Wi-Fi/WAN action ----
    kick_watchdog();
    pipeline.init_modem(smsfwd::monotonic_ms());
    sync_status_led(led, wifi, pipeline, smsfwd::monotonic_ms());
    kick_watchdog();

    // ---- Step 3 & Step 4: Orphan wpa cleanup, hostapd DISABLED confirm, STA + static IP/route ----
    bool wifi_ready = wifi.init_and_connect(kick_watchdog);
    sync_status_led(led, wifi, pipeline, smsfwd::monotonic_ms(), /*force_verify=*/true);
    kick_watchdog();

    // ---- Step 5: SNTP sync, state snapshot recovery, boot/auth-fault notification ----
    if (wifi_ready) {
        sntp.sync(cfg.dns_primary.c_str(), cfg.dns_secondary.c_str(),
                  "wlan0-vxd", cfg.http_timeout_sec);
        kick_watchdog();
    }

    pipeline.load_state_snapshot();

    bool boot_notified = false;
    if (wifi.is_online()) {
        pipeline.send_boot_notification(smsfwd::monotonic_ms());
        boot_notified = true;
    }
    sync_status_led(led, wifi, pipeline, smsfwd::monotonic_ms());

    // ---- Single-threaded 1s event main loop ----
    while (!g_stop) {
        kick_watchdog();
        uint64_t now = smsfwd::monotonic_ms();

        smsfwd::WifiTickResult wr = wifi.tick(now, kick_watchdog);
        if (wr.became_online) {
            sntp.sync(cfg.dns_primary.c_str(), cfg.dns_secondary.c_str(),
                      "wlan0-vxd", cfg.http_timeout_sec);
            kick_watchdog();
            if (!boot_notified) {
                pipeline.send_boot_notification(smsfwd::monotonic_ms());
                boot_notified = true;
            } else {
                pipeline.on_network_recovered(smsfwd::monotonic_ms(), wr.offline_duration_sec);
            }
        } else if (wifi.is_online() && sntp.needs_resync(now)) {
            sntp.sync(cfg.dns_primary.c_str(), cfg.dns_secondary.c_str(),
                      "wlan0-vxd", cfg.http_timeout_sec);
            kick_watchdog();
        }

        uint64_t post_tick = smsfwd::monotonic_ms();
        pipeline.tick(post_tick, wifi.is_online());
        sync_status_led(led, wifi, pipeline, post_tick, wr.forbidden_zone_recovered);
        sleep_interruptible_1s();
    }

    // ---- Graceful shutdown ----
    ::alarm(0);
    smsfwd::log_info("main", "received shutdown signal, stopping cleanly");
    wifi.shutdown();
    ::unlink(kPidPath);
    return 0;
}
