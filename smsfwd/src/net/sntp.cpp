#include "sntp.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "core/logger.hpp"
#include "core/scoped_fd.hpp"
#include "core/types.hpp"
#include "dns.hpp"

namespace smsfwd {

namespace {

constexpr uint64_t kNtpUnixOffset = 2208988800ULL;
constexpr uint64_t kMinValidUnixSec = 1700000000ULL;  // ~2023-11-14

bool query_sntp_ip(const char* ip, const char* bind_iface,
                   uint64_t deadline_ms, uint64_t& unix_sec_out) {
    uint64_t now = monotonic_ms();
    if (now >= deadline_ms) return false;

    ScopedFd fd(::socket(AF_INET, SOCK_DGRAM, 0));
    if (!fd.valid()) return false;

    int flags = ::fcntl(fd.get(), F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK);

    if (!bind_socket_to_iface(fd.get(), bind_iface)) {
        return false;
    }

    struct sockaddr_in dst;
    std::memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(123);
    if (::inet_pton(AF_INET, ip, &dst.sin_addr) != 1) return false;

    uint8_t req[48];
    std::memset(req, 0, sizeof(req));
    req[0] = 0x1B;  // LI=0, VN=3, Mode=3 (client)

    if (::sendto(fd.get(), req, sizeof(req), 0,
                 reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst)) != 48) {
        return false;
    }

    uint64_t wait_dl = now + 3000ULL;
    if (wait_dl > deadline_ms) wait_dl = deadline_ms;

    while (true) {
        uint64_t cur = monotonic_ms();
        if (cur >= wait_dl) return false;
        int ms = static_cast<int>(wait_dl - cur);
        if (ms > 1000) ms = 1000;

        struct pollfd pfd;
        pfd.fd = fd.get();
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = ::poll(&pfd, 1, ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) continue;

        uint8_t resp[48];
        ssize_t n = ::recvfrom(fd.get(), resp, sizeof(resp), 0, nullptr, nullptr);
        if (n < 48) return false;

        uint8_t mode = resp[0] & 0x07;
        uint8_t stratum = resp[1];
        if ((mode != 4 && mode != 5) || stratum == 0) {
            return false;
        }

        uint32_t sec1900 = (static_cast<uint32_t>(resp[40]) << 24) |
                           (static_cast<uint32_t>(resp[41]) << 16) |
                           (static_cast<uint32_t>(resp[42]) << 8) |
                           static_cast<uint32_t>(resp[43]);
        if (sec1900 <= kNtpUnixOffset) return false;
        uint64_t unix_sec = static_cast<uint64_t>(sec1900) - kNtpUnixOffset;
        if (unix_sec < kMinValidUnixSec) return false;
        unix_sec_out = unix_sec;
        return true;
    }
}

}  // namespace

bool SntpClient::sync(const char* dns_primary,
                      const char* dns_secondary,
                      const char* bind_iface,
                      uint32_t timeout_sec) {
    if (bind_iface && bind_iface[0]) {
        if (!check_default_route_sole_iface(bind_iface)) {
            log_warn("sntp", "refusing SNTP sync: default route is not exclusively %s", bind_iface);
            return false;
        }
    }

    static constexpr const char* kServers[3] = {
        "ntp.aliyun.com",
        "time.cloudflare.com",
        "203.107.6.88",
    };

    uint64_t overall_dl = monotonic_ms() + static_cast<uint64_t>(timeout_sec) * 1000ULL;
    for (int i = 0; i < 3; ++i) {
        if (monotonic_ms() >= overall_dl) break;
        FixedStr<20> ip;
        Error derr = DnsResolver::resolve(kServers[i], dns_primary, dns_secondary,
                                          bind_iface, overall_dl, ip);
        if (derr != Error::Ok) continue;

        uint64_t utc = 0;
        if (query_sntp_ip(ip.c_str(), bind_iface, overall_dl, utc)) {
            synced_ = true;
            synced_unix_sec_ = utc;
            synced_mono_ms_ = monotonic_ms();
            FixedStr<32> cst;
            format_cst_time(cst);
            log_info("sntp", "synced via %s (%s): %s", kServers[i], ip.c_str(), cst.c_str());
            return true;
        }
    }

    log_warn("sntp", "all SNTP servers failed");
    return false;
}

uint64_t SntpClient::now_utc_sec() const {
    if (!synced_) return 0;
    uint64_t now_ms = monotonic_ms();
    uint64_t elapsed_sec = (now_ms >= synced_mono_ms_)
                               ? ((now_ms - synced_mono_ms_) / 1000ULL)
                               : 0ULL;
    return synced_unix_sec_ + elapsed_sec;
}

bool SntpClient::needs_resync(uint64_t now_ms, uint64_t interval_ms) const {
    if (!synced_) return true;
    return (now_ms >= synced_mono_ms_) && ((now_ms - synced_mono_ms_) >= interval_ms);
}

bool SntpClient::get_bearssl_time(uint32_t& days, uint32_t& secs) const {
    uint64_t utc = now_utc_sec();
    if (utc < kMinValidUnixSec) return false;
    days = static_cast<uint32_t>(utc / 86400ULL) + 719528U;
    secs = static_cast<uint32_t>(utc % 86400ULL);
    return true;
}

void SntpClient::format_cst_time(FixedStr<32>& out) const {
    uint64_t utc = now_utc_sec();
    if (utc < kMinValidUnixSec) {
        out.assign("unsynced");
        return;
    }
    time_t t_cst = static_cast<time_t>(utc + 8ULL * 3600ULL);
    struct tm tm_val;
    gmtime_r(&t_cst, &tm_val);
    out.set_fmt("%04d-%02d-%02d %02d:%02d:%02d CST",
                tm_val.tm_year + 1900, tm_val.tm_mon + 1, tm_val.tm_mday,
                tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec);
}

}  // namespace smsfwd
