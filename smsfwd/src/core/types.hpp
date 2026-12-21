#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "fixed_str.hpp"

namespace smsfwd {

constexpr size_t kHttpRespMaxBytes = 32768;
constexpr size_t kHttpReqMaxBytes = 8192;
constexpr size_t kMaxPendingSms = 32;
constexpr size_t kMaxSmsFetchList = 32;
constexpr size_t kDefaultSmsMaxContentBytes = 2048;
constexpr size_t kSmsContentBufCap = 2048 + 32;
constexpr size_t kLogMaxBytes = 65536;
constexpr size_t kStateMaxBytes = 4096;

enum class Error : uint8_t {
    Ok = 0,
    InvalidArg,
    IoError,
    ParseError,
    Timeout,
    DnsFailed,
    RouteBlocked,
    ConnectFailed,
    TlsFailed,
    HttpError,
    BufferOverflow,
    AuthFailed,
    AuthLocked,
    NotLoggedIn,
    WifiError,
    NotFound,
};

enum class ChannelState : uint8_t {
    Disabled = 0,
    Pending = 1,
    Done = 2,
    Failed = 3,
};

enum class SendStatus : uint8_t {
    Ok = 0,
    Retryable = 1,
    RateLimited = 2,
    PermanentFail = 3,
};

enum class LoginResult : uint8_t {
    Ok = 0,
    AuthError = 1,
    Locked = 2,
    TransientError = 3,
};

struct SendOutcome {
    SendStatus status = SendStatus::Retryable;
    int http_status = 0;
    uint32_t retry_after_sec = 0;
    FixedStr<128> detail;
};

struct SmsMessage {
    FixedStr<16> id;
    FixedStr<48> number;
    FixedStr<32> date;
    FixedStr<8> tag;
    FixedStr<kSmsContentBufCap> content;
    uint32_t raw_content_len = 0;

    uint32_t effective_content_len() const {
        return raw_content_len != 0 ? raw_content_len : static_cast<uint32_t>(content.size());
    }
};

// Streaming callback for listing SMS without allocating large multi-SMS arrays.
// Return true to continue receiving items, false to stop early.
using SmsCallback = bool (*)(const SmsMessage& msg, void* ctx);

struct ModemStatus {
    bool logged_in = false;
    FixedStr<64> provider;
    FixedStr<32> network_type;
    FixedStr<32> sub_network_type;
    FixedStr<16> signalbar;
    FixedStr<32> rsrp;
    FixedStr<32> ppp_status;
    FixedStr<32> dial_mode;
};

struct SmsCapacity {
    int nv_total = 0;
    int nv_rev_total = 0;
    int nv_send_total = 0;
    int nv_draft_total = 0;

    int used() const {
        return nv_rev_total + nv_send_total + nv_draft_total;
    }
};

struct DbStat {
    int64_t mtime = 0;
    int64_t size = 0;
    bool valid = false;

    bool operator==(const DbStat& rhs) const {
        return valid == rhs.valid && mtime == rhs.mtime && size == rhs.size;
    }
    bool operator!=(const DbStat& rhs) const { return !(*this == rhs); }
};

// Monotonic clock in milliseconds (implemented in logger.cpp / platform helper)
uint64_t monotonic_ms();

}  // namespace smsfwd
