#pragma once

#include <string_view>

#include "core/fixed_str.hpp"
#include "core/types.hpp"

namespace smsfwd {

// Abstract modem boundary (Phase 1: GoAheadModem; Phase 2/3: SqliteModem / direct AT/RPM).
class ModemInterface {
public:
    virtual ~ModemInterface() = default;

    // Authenticate with modem. On AuthError, result_code_out contains firmware code ("3"/"5").
    virtual LoginResult login(FixedStr<16>& result_code_out) = 0;

    // Query signal, operator, ppp_status, dial_mode, and login state.
    virtual bool get_status(ModemStatus& out, bool& auth_expired) = 0;

    // Read-only check of dial_mode & ppp_status; sends SET_CONNECTION_MODE / DISCONNECT_NETWORK
    // ONLY if deviated from (manual_dial, ppp_disconnected). Zero flash writes in steady state.
    virtual bool ensure_cellular_disabled(bool& had_deviation, bool& auth_expired) = 0;

    // Query SMS NV storage capacity (used = rev + send + draft, total = nv_total).
    virtual bool get_sms_capacity(SmsCapacity& out, bool& auth_expired) = 0;

    // Stream SMS filtered by tag (0=read, 1=unread) sorted ascending by id.
    virtual bool list_sms(int tag, int fetch_count, SmsCallback cb, void* ctx, bool& auth_expired) = 0;

    // Mark SMS as read (tag=0).
    virtual bool mark_sms_read(std::string_view id, bool& auth_expired) = 0;

    // Permanently delete SMS by id.
    virtual bool delete_sms(std::string_view id, bool& auth_expired) = 0;
};

}  // namespace smsfwd
