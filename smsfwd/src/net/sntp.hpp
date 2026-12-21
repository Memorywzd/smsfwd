#pragma once

#include <cstdint>

#include "core/fixed_str.hpp"

namespace smsfwd {

// Built-in UDP SNTP client maintaining monotonic offset from UTC (avoids 1987 RTC).
class SntpClient {
public:
    bool sync(const char* dns_primary,
              const char* dns_secondary,
              const char* bind_iface,
              uint32_t timeout_sec);

    bool is_synced() const { return synced_; }

    // Current estimated Unix UTC seconds (0 if never synced).
    uint64_t now_utc_sec() const;

    bool needs_resync(uint64_t now_ms,
                      uint64_t interval_ms = 6ULL * 3600ULL * 1000ULL) const;

    // BearSSL br_x509_minimal_set_time() epoch: days since year 0 (Unix epoch = 719528).
    bool get_bearssl_time(uint32_t& days, uint32_t& secs) const;

    // Format current CST (UTC+8) time as "YYYY-MM-DD HH:MM:SS CST".
    void format_cst_time(FixedStr<32>& out) const;

private:
    bool synced_ = false;
    uint64_t synced_unix_sec_ = 0;
    uint64_t synced_mono_ms_ = 0;
};

}  // namespace smsfwd
