#pragma once

#include <cstddef>
#include <cstdint>

#include "core/fixed_str.hpp"
#include "core/types.hpp"

namespace smsfwd {

// Read cryptographic randomness strictly from /dev/urandom (NEVER SYS_getrandom / getentropy).
bool read_urandom(uint8_t* dst, size_t len);

// Bind socket fd to a specific network interface via SO_BINDTODEVICE (no-op if iface is empty).
bool bind_socket_to_iface(int fd, const char* iface);

// Read /proc/net/route and verify that a default route (0.0.0.0/0, RTF_UP) exists
// AND every active default route exits solely through expected_iface.
bool check_default_route_sole_iface(const char* expected_iface);

// Built-in UDP DNS A-record resolver (no /etc/resolv.conf writes).
// Enforces SO_BINDTODEVICE and default-route assertion when bind_iface is non-empty.
class DnsResolver {
public:
    static Error resolve(const char* host,
                         const char* dns_primary,
                         const char* dns_secondary,
                         const char* bind_iface,
                         uint64_t deadline_ms,
                         FixedStr<20>& ip_out);

    // Lightweight UDP DNS reachability probe (used by WifiManager 60s health check).
    static bool probe_dns(const char* dns_ip,
                          const char* bind_iface,
                          uint32_t timeout_ms);
};

}  // namespace smsfwd
