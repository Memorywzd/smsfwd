#include "dns.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "core/config.hpp"
#include "core/logger.hpp"
#include "core/scoped_fd.hpp"

namespace smsfwd {

bool read_urandom(uint8_t* dst, size_t len) {
    if (!dst || len == 0) return true;
    ScopedFd fd(::open("/dev/urandom", O_RDONLY));
    if (!fd.valid()) return false;
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::read(fd.get(), dst + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

bool bind_socket_to_iface(int fd, const char* iface) {
    if (!iface || !iface[0]) return true;
    size_t len = std::strlen(iface);
    if (len >= 16) return false;
    return ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
                        iface, static_cast<socklen_t>(len + 1)) == 0;
}

namespace {

bool parse_hex_ulong(const char* s, size_t len, unsigned long& out) {
    if (len == 0 || len > 16) return false;
    unsigned long v = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = s[i];
        unsigned d = 0;
        if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') d = static_cast<unsigned>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = static_cast<unsigned>(c - 'A' + 10);
        else return false;
        v = (v << 4) | d;
    }
    out = v;
    return true;
}

bool next_ws_token(const char*& p, const char*& tok_start, size_t& tok_len) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    if (!*p) return false;
    tok_start = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') ++p;
    tok_len = static_cast<size_t>(p - tok_start);
    return true;
}

}  // namespace

bool check_default_route_sole_iface(const char* expected_iface) {
    if (!expected_iface || !expected_iface[0]) return false;
    std::FILE* f = std::fopen("/proc/net/route", "r");
    if (!f) return false;

    char line[256];
    // Skip header
    if (!std::fgets(line, sizeof(line), f)) {
        std::fclose(f);
        return false;
    }

    size_t exp_len = std::strlen(expected_iface);
    int default_count = 0;
    bool all_match = true;
    while (std::fgets(line, sizeof(line), f)) {
        const char* p = line;
        const char* cols[8] = {};
        size_t lens[8] = {};
        bool ok = true;
        for (int c = 0; c < 8; ++c) {
            if (!next_ws_token(p, cols[c], lens[c])) {
                ok = false;
                break;
            }
        }
        if (!ok) continue;
        unsigned long dest = 0, flags = 0, mask = 0;
        if (parse_hex_ulong(cols[1], lens[1], dest) &&
            parse_hex_ulong(cols[3], lens[3], flags) &&
            parse_hex_ulong(cols[7], lens[7], mask)) {
            // RTF_UP = 0x0001
            if (dest == 0UL && mask == 0UL && (flags & 0x0001UL) != 0UL) {
                ++default_count;
                if (lens[0] != exp_len || std::memcmp(cols[0], expected_iface, exp_len) != 0) {
                    all_match = false;
                }
            }
        }
    }
    std::fclose(f);
    return default_count > 0 && all_match;
}

namespace {

int skip_dns_name(const uint8_t* pkt, size_t pkt_len, size_t pos, size_t& next_pos) {
    size_t cur = pos;
    int jumps = 0;
    while (cur < pkt_len) {
        uint8_t lbl = pkt[cur];
        if (lbl == 0) {
            next_pos = cur + 1;
            return 0;
        }
        if ((lbl & 0xC0) == 0xC0) {
            if (cur + 1 >= pkt_len) return -1;
            next_pos = cur + 2;
            return 0;
        }
        if (lbl > 63 || ++jumps > 64) return -1;
        cur += 1U + lbl;
    }
    return -1;
}

Error query_dns_server(const char* host, const char* dns_ip,
                       const char* bind_iface, uint64_t deadline_ms,
                       FixedStr<20>& ip_out) {
    uint64_t now = monotonic_ms();
    if (now >= deadline_ms) return Error::Timeout;

    ScopedFd fd(::socket(AF_INET, SOCK_DGRAM, 0));
    if (!fd.valid()) return Error::IoError;

    int flags = ::fcntl(fd.get(), F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK);

    if (!bind_socket_to_iface(fd.get(), bind_iface)) {
        return Error::IoError;
    }

    uint8_t pkt[512];
    std::memset(pkt, 0, sizeof(pkt));
    uint8_t rnd[2] = {0x42, 0x24};
    if (!read_urandom(rnd, sizeof(rnd))) {
        uint64_t m = monotonic_ms();
        rnd[0] = static_cast<uint8_t>((m >> 8) & 0xFF);
        rnd[1] = static_cast<uint8_t>(m & 0xFF);
    }
    pkt[0] = rnd[0];
    pkt[1] = rnd[1];
    pkt[2] = 0x01;  // Standard query, RD=1
    pkt[3] = 0x00;
    pkt[4] = 0x00;
    pkt[5] = 0x01;  // QDCOUNT=1

    size_t pos = 12;
    const char* p = host;
    while (*p) {
        const char* dot = std::strchr(p, '.');
        size_t l = dot ? static_cast<size_t>(dot - p) : std::strlen(p);
        if (l == 0 || l > 63 || pos + l + 6 >= sizeof(pkt)) {
            return Error::InvalidArg;
        }
        pkt[pos++] = static_cast<uint8_t>(l);
        std::memcpy(pkt + pos, p, l);
        pos += l;
        if (!dot) break;
        p = dot + 1;
    }
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x01;  // QTYPE = A
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x01;  // QCLASS = IN

    struct sockaddr_in dst;
    std::memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    if (::inet_pton(AF_INET, dns_ip, &dst.sin_addr) != 1) {
        return Error::InvalidArg;
    }

    ssize_t sent = ::sendto(fd.get(), pkt, pos, 0,
                            reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
    if (sent != static_cast<ssize_t>(pos)) {
        return Error::IoError;
    }

    uint64_t per_srv_deadline = now + 3000ULL;
    if (per_srv_deadline > deadline_ms) per_srv_deadline = deadline_ms;

    while (true) {
        uint64_t cur = monotonic_ms();
        if (cur >= per_srv_deadline) return Error::Timeout;
        int wait_ms = static_cast<int>(per_srv_deadline - cur);
        if (wait_ms > 1000) wait_ms = 1000;

        struct pollfd pfd;
        pfd.fd = fd.get();
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = ::poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return Error::IoError;
        }
        if (pr == 0) continue;

        uint8_t resp[512];
        ssize_t n = ::recvfrom(fd.get(), resp, sizeof(resp), 0, nullptr, nullptr);
        if (n < 12) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
            return Error::DnsFailed;
        }
        if (resp[0] != pkt[0] || resp[1] != pkt[1]) {
            continue;  // mismatched TXID, keep waiting until deadline
        }
        if ((resp[3] & 0x0F) != 0) {
            return Error::DnsFailed;  // RCODE != NOERROR
        }

        uint16_t qdcount = static_cast<uint16_t>((resp[4] << 8) | resp[5]);
        uint16_t ancount = static_cast<uint16_t>((resp[6] << 8) | resp[7]);
        if (ancount == 0) return Error::DnsFailed;

        size_t rpos = 12;
        for (uint16_t q = 0; q < qdcount; ++q) {
            if (skip_dns_name(resp, static_cast<size_t>(n), rpos, rpos) != 0) {
                return Error::DnsFailed;
            }
            if (rpos + 4 > static_cast<size_t>(n)) return Error::DnsFailed;
            rpos += 4;
        }

        for (uint16_t a = 0; a < ancount && rpos + 12 <= static_cast<size_t>(n); ++a) {
            if (skip_dns_name(resp, static_cast<size_t>(n), rpos, rpos) != 0) {
                return Error::DnsFailed;
            }
            if (rpos + 10 > static_cast<size_t>(n)) return Error::DnsFailed;
            uint16_t type = static_cast<uint16_t>((resp[rpos] << 8) | resp[rpos + 1]);
            uint16_t cls = static_cast<uint16_t>((resp[rpos + 2] << 8) | resp[rpos + 3]);
            uint16_t rdlen = static_cast<uint16_t>((resp[rpos + 8] << 8) | resp[rpos + 9]);
            rpos += 10;
            if (rpos + rdlen > static_cast<size_t>(n)) return Error::DnsFailed;
            if (type == 1 && cls == 1 && rdlen == 4) {
                ip_out.set_fmt("%u.%u.%u.%u",
                               static_cast<unsigned>(resp[rpos]),
                               static_cast<unsigned>(resp[rpos + 1]),
                               static_cast<unsigned>(resp[rpos + 2]),
                               static_cast<unsigned>(resp[rpos + 3]));
                return Error::Ok;
            }
            rpos += rdlen;
        }
        return Error::DnsFailed;
    }
}

}  // namespace

Error DnsResolver::resolve(const char* host,
                           const char* dns_primary,
                           const char* dns_secondary,
                           const char* bind_iface,
                           uint64_t deadline_ms,
                           FixedStr<20>& ip_out) {
    ip_out.clear();
    if (!host || !host[0]) return Error::InvalidArg;

    // Direct IPv4 literal pass-through
    if (is_valid_ipv4(host)) {
        ip_out.assign(host);
        return Error::Ok;
    }

    if (bind_iface && bind_iface[0]) {
        if (!check_default_route_sole_iface(bind_iface)) {
            log_warn("dns", "refusing DNS query for %s: default route is not exclusively %s",
                     host, bind_iface);
            return Error::RouteBlocked;
        }
    }

    const char* servers[2] = {dns_primary, dns_secondary};
    Error last_err = Error::DnsFailed;
    for (int i = 0; i < 2; ++i) {
        if (!servers[i] || !servers[i][0]) continue;
        Error err = query_dns_server(host, servers[i], bind_iface, deadline_ms, ip_out);
        if (err == Error::Ok) return Error::Ok;
        last_err = err;
        if (monotonic_ms() >= deadline_ms) return Error::Timeout;
    }
    return last_err;
}

bool DnsResolver::probe_dns(const char* dns_ip,
                            const char* bind_iface,
                            uint32_t timeout_ms) {
    if (!dns_ip || !dns_ip[0]) return false;
    if (bind_iface && bind_iface[0] && !check_default_route_sole_iface(bind_iface)) {
        return false;
    }
    FixedStr<20> ip;
    uint64_t dl = monotonic_ms() + timeout_ms;
    return query_dns_server("ntp.aliyun.com", dns_ip, bind_iface, dl, ip) == Error::Ok;
}

}  // namespace smsfwd
