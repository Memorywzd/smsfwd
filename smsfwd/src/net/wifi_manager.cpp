#include "wifi_manager.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "core/logger.hpp"
#include "core/scoped_fd.hpp"
#include "core/types.hpp"
#include "dns.hpp"

namespace smsfwd {

namespace {

constexpr const char* kHostapdCtrlSock = "/etc_rw/wifi/hostapd/wlan0";
constexpr const char* kWpaCtrlDir = "/tmp/wpa_ctrl";
constexpr const char* kWpaCtrlSock = "/tmp/wpa_ctrl/wlan0-vxd";
constexpr const char* kWpaConfPath = "/tmp/wpa_smsfwd.conf";
constexpr const char* kWpaPidPath = "/tmp/wpa_smsfwd.pid";
constexpr const char* kWpaSupplicantBin = "/bin/wpa_supplicant";
constexpr const char* kStaIface = "wlan0-vxd";

constexpr uint32_t kHostapdBootWaitSec = 120;
constexpr uint32_t kHostapdDisableWaitSec = 3;
constexpr uint32_t kWpaConnectTimeoutSec = 20;
constexpr uint64_t kPatrolIntervalMs = 15000ULL;
constexpr uint64_t kProbeIntervalMs = 60000ULL;
constexpr uint64_t kDegradedProbeIntervalMs = 30000ULL;

constexpr uint32_t kReconnectBackoffSec[3] = {5, 15, 30};

void sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = static_cast<time_t>(ms / 1000U);
    ts.tv_nsec = static_cast<long>((ms % 1000U) * 1000000UL);
    ::nanosleep(&ts, nullptr);
}

bool probe_gateway_l3(const char* gw_ip, const char* bind_iface, uint32_t timeout_ms) {
    if (!gw_ip || !gw_ip[0]) return false;
    ScopedFd fd(::socket(AF_INET, SOCK_STREAM, 0));
    if (!fd.valid()) return false;
    if (!bind_socket_to_iface(fd.get(), bind_iface)) return false;

    int flags = ::fcntl(fd.get(), F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    if (::inet_pton(AF_INET, gw_ip, &addr.sin_addr) != 1) return false;

    int rc = ::connect(fd.get(), reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr));
    if (rc == 0) return true;
    if (errno == ECONNREFUSED) return true;  // Router replied with TCP RST -> L2/L3 alive
    if (errno != EINPROGRESS) return false;

    struct pollfd pfd;
    pfd.fd = fd.get();
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int pr = ::poll(&pfd, 1, static_cast<int>(timeout_ms));
    if (pr <= 0) return false;

    int so_err = 0;
    socklen_t sl = sizeof(so_err);
    if (::getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &so_err, &sl) < 0) return false;
    return so_err == 0 || so_err == ECONNREFUSED;
}

bool extract_kv_line(const char* reply, const char* key, char* out, size_t out_sz) {
    size_t klen = std::strlen(key);
    const char* p = reply;
    while (p && *p) {
        const char* nl = std::strchr(p, '\n');
        size_t llen = nl ? static_cast<size_t>(nl - p) : std::strlen(p);
        if (llen > klen + 1 && std::strncmp(p, key, klen) == 0 && p[klen] == '=') {
            size_t vlen = llen - klen - 1;
            while (vlen > 0 && (p[klen + 1 + vlen - 1] == '\r' || p[klen + 1 + vlen - 1] == ' ')) {
                --vlen;
            }
            if (vlen >= out_sz) vlen = out_sz - 1;
            std::memcpy(out, p + klen + 1, vlen);
            out[vlen] = '\0';
            return true;
        }
        p = nl ? (nl + 1) : nullptr;
    }
    return false;
}

}  // namespace

WifiManager::WifiManager(const Config& cfg) : cfg_(cfg) {}

void WifiManager::sleep_with_watchdog(uint32_t seconds, WatchdogFn kick_wd) {
    for (uint32_t i = 0; i < seconds; ++i) {
        if (kick_wd) kick_wd();
        sleep_ms(1000);
    }
    if (kick_wd) kick_wd();
}

const char* WifiManager::find_tool(const char* sbin_path, const char* bin_path) {
    if (::access(sbin_path, X_OK) == 0) return sbin_path;
    return bin_path;
}

bool WifiManager::is_iface_up(const char* iface) {
    if (!iface || !iface[0]) return false;
    char path[64];
    std::snprintf(path, sizeof(path), "/sys/class/net/%s/flags", iface);
    std::FILE* f = std::fopen(path, "r");
    if (!f) return false;
    char buf[32] = {};
    bool up = false;
    if (std::fgets(buf, sizeof(buf), f)) {
        unsigned long flags = std::strtoul(buf, nullptr, 0);
        up = ((flags & 0x1UL) != 0UL);  // IFF_UP
    }
    std::fclose(f);
    return up;
}

bool WifiManager::pid_matches_cmdline(pid_t pid, const char* needle) {
    if (pid <= 1 || !needle) return false;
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
    return std::strstr(buf, needle) != nullptr;
}

int WifiManager::ctrl_socket_request(const char* srv_path, const char* cmd,
                                     char* reply, size_t reply_sz) {
    if (!srv_path || !cmd || !reply || reply_sz < 2) return -1;
    reply[0] = '\0';

    ScopedFd fd(::socket(AF_UNIX, SOCK_DGRAM, 0));
    if (!fd.valid()) return -1;

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    ::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un local;
    std::memset(&local, 0, sizeof(local));
    local.sun_family = AF_UNIX;
    std::snprintf(local.sun_path, sizeof(local.sun_path),
                  "/tmp/smsfwd_ctrl_%d", static_cast<int>(::getpid()));
    ::unlink(local.sun_path);

    if (::bind(fd.get(), reinterpret_cast<const struct sockaddr*>(&local), sizeof(local)) < 0) {
        return -2;
    }

    struct sockaddr_un dest;
    std::memset(&dest, 0, sizeof(dest));
    dest.sun_family = AF_UNIX;
    std::snprintf(dest.sun_path, sizeof(dest.sun_path), "%s", srv_path);

    int ret = -3;
    if (::connect(fd.get(), reinterpret_cast<const struct sockaddr*>(&dest), sizeof(dest)) == 0) {
        if (::send(fd.get(), cmd, std::strlen(cmd), 0) >= 0) {
            ssize_t n = ::recv(fd.get(), reply, reply_sz - 1, 0);
            if (n >= 0) {
                reply[n] = '\0';
                ret = static_cast<int>(n);
            } else {
                ret = -5;
            }
        } else {
            ret = -4;
        }
    }

    ::unlink(local.sun_path);
    return ret;
}

bool WifiManager::query_ctrl_field(const char* srv_path, const char* key,
                                   char* val_out, size_t val_sz) {
    char reply[2048];
    int n = ctrl_socket_request(srv_path, "STATUS", reply, sizeof(reply));
    if (n <= 0) return false;
    return extract_kv_line(reply, key, val_out, val_sz);
}

bool WifiManager::run_cmd_timeout(const char* prog, char* const argv[],
                                  uint32_t timeout_ms, WatchdogFn kick_wd,
                                  int* exit_code) {
    pid_t pid = ::fork();
    if (pid < 0) return false;
    if (pid == 0) {
        int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            ::dup2(devnull, STDOUT_FILENO);
            ::dup2(devnull, STDERR_FILENO);
            if (devnull > 2) ::close(devnull);
        }
        ::execv(prog, argv);
        ::_exit(127);
    }

    uint64_t deadline = monotonic_ms() + timeout_ms;
    uint64_t last_kick = monotonic_ms();
    int status = 0;
    while (true) {
        pid_t r = ::waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            if (exit_code) {
                *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
            }
            return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        uint64_t now = monotonic_ms();
        if (kick_wd && now - last_kick >= 1000ULL) {
            kick_wd();
            last_kick = now;
        }
        if (now >= deadline) {
            log_warn("wifi", "command %s timed out after %ums, sending SIGKILL", prog, timeout_ms);
            ::kill(pid, SIGKILL);
            ::waitpid(pid, &status, 0);
            if (exit_code) *exit_code = -1;
            return false;
        }
        sleep_ms(50);
    }
}

bool WifiManager::cleanup_orphan_wpa(WatchdogFn kick_wd) {
    // Clean any orphaned wpa_supplicant recorded in /tmp/wpa_smsfwd.pid BEFORE touching hostapd
    std::FILE* f = std::fopen(kWpaPidPath, "r");
    if (f) {
        char pbuf[32] = {};
        int old_pid = std::fgets(pbuf, sizeof(pbuf), f) ? std::atoi(pbuf) : 0;
        if (old_pid > 1 && old_pid != static_cast<int>(::getpid())) {
            pid_t target = static_cast<pid_t>(old_pid);
            if (pid_matches_cmdline(target, "wpa_supplicant")) {
                log_warn("wifi", "cleaning orphaned wpa_supplicant pid=%d", old_pid);
                ::kill(target, SIGTERM);
                for (int i = 0; i < 20; ++i) {
                    if (::kill(target, 0) != 0 && errno == ESRCH) break;
                    sleep_ms(50);
                }
                if (::kill(target, 0) == 0) {
                    ::kill(target, SIGKILL);
                    sleep_ms(100);
                }
            }
        }
        std::fclose(f);
    }

    const char* ifcfg = find_tool("/sbin/ifconfig", "/bin/ifconfig");
    char* down_argv[] = {
        const_cast<char*>(ifcfg),
        const_cast<char*>(kStaIface),
        const_cast<char*>("0.0.0.0"),
        const_cast<char*>("down"),
        nullptr,
    };
    run_cmd_timeout(ifcfg, down_argv, 5000, kick_wd);

    ::unlink(kWpaCtrlSock);
    ::rmdir(kWpaCtrlDir);
    ::unlink(kWpaPidPath);
    return true;
}

void WifiManager::stop_wpa_supplicant(WatchdogFn kick_wd) {
    if (wpa_pid_ > 0) {
        if (pid_matches_cmdline(wpa_pid_, "wpa_supplicant")) {
            ::kill(wpa_pid_, SIGTERM);
            int st = 0;
            bool reaped = false;
            for (int i = 0; i < 20; ++i) {
                pid_t r = ::waitpid(wpa_pid_, &st, WNOHANG);
                if (r == wpa_pid_ || (r < 0 && errno == ECHILD)) {
                    reaped = true;
                    break;
                }
                sleep_ms(50);
            }
            if (!reaped) {
                ::kill(wpa_pid_, SIGKILL);
                ::waitpid(wpa_pid_, &st, 0);
            }
        } else {
            int st = 0;
            ::waitpid(wpa_pid_, &st, WNOHANG);
        }
        wpa_pid_ = -1;
    }

    cleanup_orphan_wpa(kick_wd);
}

void WifiManager::sync_webui_ap_closed(WatchdogFn kick_wd) {
    // Sync RAM NV wifi_cur_state=0 so WebUI shows AP closed and goahead blocks accidental
    // WebUI AP-off IPC (which would power off GPIO 85). NEVER calls `nv save` (zero flash writes).
    const char* nv_bin = find_tool("/bin/nv", "/sbin/nv");
    if (::access(nv_bin, X_OK) != 0) return;
    char* argv[] = {
        const_cast<char*>(nv_bin),
        const_cast<char*>("set"),
        const_cast<char*>("wifi_cur_state=0"),
        nullptr,
    };
    if (run_cmd_timeout(nv_bin, argv, 3000, kick_wd)) {
        log_info("wifi", "synced RAM NV wifi_cur_state=0");
    } else {
        log_warn("wifi", "failed to sync RAM NV wifi_cur_state=0");
    }
}

bool WifiManager::ensure_hostapd_disabled(uint32_t max_wait_sec, WatchdogFn kick_wd) {
    char state[64] = {};
    bool ready = false;
    for (uint32_t i = 0; i <= max_wait_sec; ++i) {
        if (kick_wd) kick_wd();
        if (query_ctrl_field(kHostapdCtrlSock, "state", state, sizeof(state))) {
            ready = true;
            break;
        }
        if (i < max_wait_sec) {
            sleep_ms(1000);
        }
    }
    if (!ready) {
        hw_missing_ = (::access("/sys/class/net/wlan0-vxd", F_OK) != 0);
        log_error("wifi", "hostapd control socket %s not ready after %us (wlan0-vxd_missing=%d); refusing to start STA",
                  kHostapdCtrlSock, max_wait_sec, hw_missing_ ? 1 : 0);
        return false;
    }

    bool need_driver_wait = false;

    if (std::strcmp(state, "DISABLED") != 0) {
        log_warn("wifi", "hostapd state is %s, sending DISABLE via control socket", state);
        char reply[128] = {};
        ctrl_socket_request(kHostapdCtrlSock, "DISABLE", reply, sizeof(reply));

        bool confirmed = false;
        for (int i = 0; i < 10; ++i) {
            if (kick_wd) kick_wd();
            if (query_ctrl_field(kHostapdCtrlSock, "state", state, sizeof(state)) &&
                std::strcmp(state, "DISABLED") == 0) {
                confirmed = true;
                break;
            }
            sleep_ms(500);
        }
        if (!confirmed) {
            log_error("wifi", "hostapd failed to enter DISABLED (current=%s)", state);
            return false;
        }
        need_driver_wait = true;
    }

    // SSV6020C safety: a failed/aborted hostapd enable can revert state=DISABLED while leaving
    // wlan0 IFF_UP with an active AP VIF, which causes 100% STA unicast loss unless downed.
    if (is_iface_up("wlan0")) {
        log_warn("wifi", "wlan0 interface still IFF_UP despite hostapd DISABLED; forcing wlan0 down");
        const char* ifcfg = find_tool("/sbin/ifconfig", "/bin/ifconfig");
        char* down_argv[] = {
            const_cast<char*>(ifcfg),
            const_cast<char*>("wlan0"),
            const_cast<char*>("down"),
            nullptr,
        };
        run_cmd_timeout(ifcfg, down_argv, 5000, kick_wd);
        need_driver_wait = true;
    }

    if (need_driver_wait) {
        // Wait 3s for ssv6x5x driver to finish ssv6200_sw_scan_complete and ssv6200_stop (Design W5)
        log_info("wifi", "hostapd/wlan0 confirmed disabled; waiting %us for SSV6020C driver cleanup",
                 kHostapdDisableWaitSec);
        sleep_with_watchdog(kHostapdDisableWaitSec, kick_wd);
    } else {
        log_info("wifi", "hostapd already DISABLED and wlan0 down");
    }

    sync_webui_ap_closed(kick_wd);
    return true;
}

bool WifiManager::write_wpa_conf() const {
    ::unlink(kWpaConfPath);
    int fd = ::open(kWpaConfPath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        log_error("wifi", "cannot create %s: errno=%d", kWpaConfPath, errno);
        return false;
    }
    ScopedFd sfd(fd);
    char buf[512];
    int n = 0;
    if (cfg_.wifi_psk.empty()) {
        n = std::snprintf(buf, sizeof(buf),
                          "ctrl_interface=%s\n"
                          "update_config=0\n"
                          "ap_scan=1\n"
                          "network={\n"
                          "\tssid=\"%s\"\n"
                          "\tkey_mgmt=NONE\n"
                          "}\n",
                          kWpaCtrlDir, cfg_.wifi_ssid.c_str());
    } else {
        n = std::snprintf(buf, sizeof(buf),
                          "ctrl_interface=%s\n"
                          "update_config=0\n"
                          "ap_scan=1\n"
                          "network={\n"
                          "\tssid=\"%s\"\n"
                          "\tpsk=\"%s\"\n"
                          "}\n",
                          kWpaCtrlDir, cfg_.wifi_ssid.c_str(), cfg_.wifi_psk.c_str());
    }
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(buf)) return false;
    ssize_t w = ::write(sfd.get(), buf, static_cast<size_t>(n));
    return w == n;
}

bool WifiManager::repair_default_route(WatchdogFn kick_wd) {
    const char* route_bin = find_tool("/sbin/route", "/bin/route");
    // Remove any existing default routes (bounded to 4 iterations)
    for (int i = 0; i < 4; ++i) {
        int rc = 0;
        char* del_argv[] = {
            const_cast<char*>(route_bin),
            const_cast<char*>("del"),
            const_cast<char*>("default"),
            nullptr,
        };
        if (!run_cmd_timeout(route_bin, del_argv, 3000, kick_wd, &rc)) {
            break;
        }
    }

    char* add_argv[] = {
        const_cast<char*>(route_bin),
        const_cast<char*>("add"),
        const_cast<char*>("default"),
        const_cast<char*>("gw"),
        const_cast<char*>(cfg_.static_gateway.c_str()),
        const_cast<char*>("dev"),
        const_cast<char*>(kStaIface),
        nullptr,
    };
    if (!run_cmd_timeout(route_bin, add_argv, 5000, kick_wd)) {
        log_error("wifi", "route add default gw %s dev %s failed",
                  cfg_.static_gateway.c_str(), kStaIface);
        return false;
    }

    if (!check_default_route_sole_iface(kStaIface)) {
        log_error("wifi", "default route assertion failed after setting %s", kStaIface);
        return false;
    }
    return true;
}

bool WifiManager::apply_static_ip_and_route(WatchdogFn kick_wd) {
    const char* ifcfg = find_tool("/sbin/ifconfig", "/bin/ifconfig");
    char* up_argv[] = {
        const_cast<char*>(ifcfg),
        const_cast<char*>(kStaIface),
        const_cast<char*>(cfg_.static_ip.c_str()),
        const_cast<char*>("netmask"),
        const_cast<char*>(cfg_.static_netmask.c_str()),
        const_cast<char*>("up"),
        nullptr,
    };
    if (!run_cmd_timeout(ifcfg, up_argv, 5000, kick_wd)) {
        log_error("wifi", "ifconfig %s %s netmask %s up failed",
                  kStaIface, cfg_.static_ip.c_str(), cfg_.static_netmask.c_str());
        return false;
    }
    return repair_default_route(kick_wd);
}

bool WifiManager::start_wpa_and_static_net(WatchdogFn kick_wd) {
    if (::access("/sys/class/net/wlan0-vxd", F_OK) != 0) {
        hw_missing_ = true;
        log_error("wifi", "wlan0-vxd interface missing (SSV6020C powered off? verify NV sms_wifi_switch=1)");
        return false;
    }
    hw_missing_ = false;

    ::mkdir(kWpaCtrlDir, 0700);
    ::unlink(kWpaCtrlSock);

    if (!write_wpa_conf()) return false;

    // Spawn wpa_supplicant WITHOUT -B (firmware -B daemonization exits abnormally, Design W1/W5)
    pid_t pid = ::fork();
    if (pid < 0) {
        log_error("wifi", "fork for wpa_supplicant failed: errno=%d", errno);
        return false;
    }
    if (pid == 0) {
        ::setsid();
        int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            ::dup2(devnull, STDOUT_FILENO);
            ::dup2(devnull, STDERR_FILENO);
            if (devnull > 2) ::close(devnull);
        }
        ::execl(kWpaSupplicantBin, "wpa_supplicant",
                "-i", kStaIface,
                "-Dnl80211",
                "-c", kWpaConfPath,
                static_cast<char*>(nullptr));
        ::_exit(127);
    }

    wpa_pid_ = pid;
    if (std::FILE* pf = std::fopen(kWpaPidPath, "wb")) {
        std::fprintf(pf, "%d\n", static_cast<int>(pid));
        std::fclose(pf);
    }
    log_info("wifi", "started wpa_supplicant pid=%d ssid=%s",
             static_cast<int>(pid), cfg_.wifi_ssid.c_str());

    // Poll /tmp/wpa_ctrl/wlan0-vxd until wpa_state=COMPLETED (20s timeout)
    uint64_t deadline = monotonic_ms() + static_cast<uint64_t>(kWpaConnectTimeoutSec) * 1000ULL;
    bool completed = false;
    while (monotonic_ms() < deadline) {
        if (kick_wd) kick_wd();
        int st = 0;
        pid_t r = ::waitpid(wpa_pid_, &st, WNOHANG);
        if (r == wpa_pid_) {
            log_warn("wifi", "wpa_supplicant exited early (status=%d)", st);
            wpa_pid_ = -1;
            break;
        }
        char wpa_state[64] = {};
        if (query_ctrl_field(kWpaCtrlSock, "wpa_state", wpa_state, sizeof(wpa_state)) &&
            std::strcmp(wpa_state, "COMPLETED") == 0) {
            completed = true;
            break;
        }
        sleep_ms(500);
    }

    if (!completed) {
        log_warn("wifi", "wpa_supplicant did not reach COMPLETED within %us", kWpaConnectTimeoutSec);
        stop_wpa_supplicant(kick_wd);
        return false;
    }

    if (!apply_static_ip_and_route(kick_wd)) {
        stop_wpa_supplicant(kick_wd);
        return false;
    }

    log_info("wifi", "STA online: %s ip=%s gw=%s",
             kStaIface, cfg_.static_ip.c_str(), cfg_.static_gateway.c_str());
    return true;
}

bool WifiManager::check_wpa_alive_and_completed() {
    if (wpa_pid_ <= 0) return false;
    int st = 0;
    pid_t r = ::waitpid(wpa_pid_, &st, WNOHANG);
    if (r == wpa_pid_ || (r < 0 && errno == ECHILD)) {
        wpa_pid_ = -1;
        return false;
    }
    char wpa_state[64] = {};
    if (!query_ctrl_field(kWpaCtrlSock, "wpa_state", wpa_state, sizeof(wpa_state))) {
        return false;
    }
    return std::strcmp(wpa_state, "COMPLETED") == 0;
}

bool WifiManager::recover_forbidden_zone(WatchdogFn kick_wd) {
    // Strict SSV6020C recovery sequence (Design §4.1.4):
    // 1) Teardown STA first (never disable AP while STA is associated -> clears VIF1 key)
    // 2) DISABLE hostapd + confirm DISABLED + 3s driver cleanup wait
    // 3) Rebuild STA & static IP/route
    log_warn("wifi", "FORBIDDEN ZONE detected (hostapd != DISABLED); executing safe STA->AP->STA recovery");
    stop_wpa_supplicant(kick_wd);
    if (!ensure_hostapd_disabled(10, kick_wd)) {
        return false;
    }
    return start_wpa_and_static_net(kick_wd);
}

bool WifiManager::init_and_connect(WatchdogFn kick_wd) {
    uint64_t now = monotonic_ms();
    last_patrol_ms_ = now;
    last_probe_ms_ = now;

    // Step 3: Clean orphan wpa_supplicant BEFORE inspecting/disabling hostapd
    stop_wpa_supplicant(kick_wd);

    // Confirm hostapd socket ready & state == DISABLED (up to 120s on boot)
    if (!ensure_hostapd_disabled(kHostapdBootWaitSec, kick_wd)) {
        online_ = false;
        offline_since_ms_ = monotonic_ms();
        reconnect_attempt_ = 0;
        next_reconnect_ms_ = offline_since_ms_ + kReconnectBackoffSec[0] * 1000ULL;
        return false;
    }

    // Step 4: Launch wpa_supplicant & apply static IP/route
    if (start_wpa_and_static_net(kick_wd)) {
        online_ = true;
        upstream_degraded_ = false;
        was_ever_online_ = true;
        reconnect_attempt_ = 0;
        last_patrol_ms_ = monotonic_ms();
        last_probe_ms_ = last_patrol_ms_;
        return true;
    }

    online_ = false;
    offline_since_ms_ = monotonic_ms();
    reconnect_attempt_ = 0;
    next_reconnect_ms_ = offline_since_ms_ + kReconnectBackoffSec[0] * 1000ULL;
    return false;
}

void WifiManager::notify_push_failure(uint64_t /*now_ms*/) {
    force_probe_ = true;
}

WifiTickResult WifiManager::tick(uint64_t now_ms, WatchdogFn kick_wd) {
    WifiTickResult res{};

    auto enter_offline = [&](const char* reason) {
        if (online_) {
            log_warn("wifi", "transitioning to OFFLINE: %s", reason);
            online_ = false;
            offline_since_ms_ = now_ms;
            reconnect_attempt_ = 0;
            next_reconnect_ms_ = now_ms + kReconnectBackoffSec[0] * 1000ULL;
            res.became_offline = true;
        }
    };

    if (online_) {
        // 15s patrol: hostapd state, wpa_supplicant liveness/COMPLETED, default route
        if (now_ms - last_patrol_ms_ >= kPatrolIntervalMs) {
            last_patrol_ms_ = now_ms;

            char hapd_state[64] = {};
            if (!query_ctrl_field(kHostapdCtrlSock, "state", hapd_state, sizeof(hapd_state))) {
                log_warn("wifi", "hostapd control socket unreachable during patrol");
                stop_wpa_supplicant(kick_wd);
                enter_offline("hostapd socket lost");
                return res;
            }
            if (std::strcmp(hapd_state, "DISABLED") != 0 || is_iface_up("wlan0")) {
                log_warn("wifi", "forbidden zone drift: hostapd=%s wlan0_up=%d",
                         hapd_state, is_iface_up("wlan0") ? 1 : 0);
                if (recover_forbidden_zone(kick_wd)) {
                    res.forbidden_zone_recovered = true;
                    last_patrol_ms_ = monotonic_ms();
                    last_probe_ms_ = last_patrol_ms_;
                } else {
                    enter_offline("forbidden zone recovery failed");
                }
                return res;
            }

            if (!check_wpa_alive_and_completed()) {
                stop_wpa_supplicant(kick_wd);
                enter_offline("wpa_supplicant not COMPLETED");
                return res;
            }

            if (!check_default_route_sole_iface(kStaIface)) {
                log_warn("wifi", "default route drifted from %s, repairing", kStaIface);
                if (!repair_default_route(kick_wd)) {
                    enter_offline("default route repair failed");
                    return res;
                }
            }
        }

        // 60s (30s while upstream degraded, or push-failure-triggered) lightweight DNS probe
        uint64_t probe_int = upstream_degraded_ ? kDegradedProbeIntervalMs : kProbeIntervalMs;
        if (force_probe_ || (now_ms - last_probe_ms_ >= probe_int)) {
            force_probe_ = false;
            last_probe_ms_ = now_ms;
            bool ok = DnsResolver::probe_dns(cfg_.dns_primary.c_str(), kStaIface, 3000);
            if (!ok && !cfg_.dns_secondary.empty()) {
                ok = DnsResolver::probe_dns(cfg_.dns_secondary.c_str(), kStaIface, 3000);
            }
            if (ok) {
                if (upstream_degraded_) {
                    log_info("wifi", "upstream DNS reachability restored");
                    upstream_degraded_ = false;
                }
            } else {
                // Distinguish broken STA/L2 from upstream WAN outage via gateway L3 probe
                bool gw_ok = probe_gateway_l3(cfg_.static_gateway.c_str(), kStaIface, 2000);
                if (!gw_ok || !check_wpa_alive_and_completed() ||
                    !check_default_route_sole_iface(kStaIface)) {
                    upstream_degraded_ = false;
                    stop_wpa_supplicant(kick_wd);
                    enter_offline(gw_ok ? "DNS probe failed with broken STA/route"
                                        : "DNS and gateway L3 probe both failed");
                    return res;
                }
                upstream_degraded_ = true;
                log_warn("wifi", "DNS probe failed while gateway %s reachable (upstream WAN issue)",
                         cfg_.static_gateway.c_str());
            }
        }
        return res;
    }

    // OFFLINE state: backoff reconnect 5s -> 15s -> 30s (NEVER falls back to cellular!)
    if (now_ms < next_reconnect_ms_) {
        return res;
    }

    log_info("wifi", "attempting STA reconnect (attempt=%u)",
             static_cast<unsigned>(reconnect_attempt_ + 1));
    stop_wpa_supplicant(kick_wd);

    bool ok = false;
    if (ensure_hostapd_disabled(5, kick_wd)) {
        ok = start_wpa_and_static_net(kick_wd);
    }

    uint64_t after = monotonic_ms();
    if (ok) {
        online_ = true;
        upstream_degraded_ = false;
        hw_missing_ = false;
        if (was_ever_online_ && offline_since_ms_ > 0 && after >= offline_since_ms_) {
            res.offline_duration_sec = (after - offline_since_ms_) / 1000ULL;
        }
        was_ever_online_ = true;
        res.became_online = true;
        reconnect_attempt_ = 0;
        last_patrol_ms_ = after;
        last_probe_ms_ = after;
        force_probe_ = false;
    } else {
        uint8_t idx = (reconnect_attempt_ < 2) ? reconnect_attempt_ : 2;
        if (reconnect_attempt_ < 2) ++reconnect_attempt_;
        next_reconnect_ms_ = after + static_cast<uint64_t>(kReconnectBackoffSec[idx]) * 1000ULL;
        log_warn("wifi", "reconnect failed; next retry in %us", kReconnectBackoffSec[idx]);
    }
    return res;
}

void WifiManager::shutdown() {
    log_info("wifi", "shutting down WifiManager");
    stop_wpa_supplicant(nullptr);
    online_ = false;
}

}  // namespace smsfwd
