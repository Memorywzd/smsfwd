#include "qq_notifier.hpp"

#include <cstdio>
#include <cstring>

#include "core/codec.hpp"
#include "core/logger.hpp"

namespace smsfwd {

SendOutcome classify_qq_response(int http_status,
                                 uint32_t header_retry_after,
                                 std::string_view body) {
    SendOutcome out{};
    out.http_status = http_status;

    if (http_status == 429) {
        out.status = SendStatus::RateLimited;
        out.retry_after_sec = header_retry_after > 0 ? header_retry_after : 30U;
        out.detail.set_fmt("HTTP 429 rate limited (retry_after=%us)", out.retry_after_sec);
        return out;
    }

    if (http_status >= 500 && http_status <= 599) {
        out.status = SendStatus::Retryable;
        out.detail.set_fmt("HTTP %d server error", http_status);
        return out;
    }

    if (http_status >= 400 && http_status <= 499) {
        out.status = SendStatus::PermanentFail;
        out.detail.set_fmt("HTTP %d OneBot client/auth error", http_status);
        return out;
    }

    if (http_status == 200) {
        char st[32] = {};
        if (!json_get_string(body, "status", st, sizeof(st))) {
            out.status = SendStatus::Retryable;
            out.detail.assign("HTTP 200 invalid OneBot JSON (missing status)");
            return out;
        }
        if (std::strcmp(st, "ok") == 0) {
            out.status = SendStatus::Ok;
            return out;
        }
        // Per H4 / Design §4.4: OneBot HTTP 200 with status != "ok" (e.g. retcode=100 GROUP_NOT_FOUND)
        // stays retryable (drops to 10-min slow retry after 30m) to avoid false permanent stop on bot relogin.
        int64_t retcode = 0;
        json_get_int(body, "retcode", retcode);
        char msg[64] = {};
        json_get_string(body, "msg", msg, sizeof(msg));
        out.status = SendStatus::Retryable;
        out.detail.set_fmt("OneBot status=%s retcode=%lld %s",
                           st, static_cast<long long>(retcode), msg);
        return out;
    }

    out.status = SendStatus::Retryable;
    out.detail.set_fmt("unexpected HTTP %d", http_status);
    return out;
}

QqNotifier::QqNotifier(const Config& cfg, HttpClient& http, const SntpClient& sntp)
    : cfg_(cfg), http_(http), sntp_(sntp) {}

SendOutcome QqNotifier::send(std::string_view text) {
    SendOutcome out{};
    if (!cfg_.qq_enabled) {
        out.status = SendStatus::Ok;
        return out;
    }

    static char esc_id[128];
    static char esc_msg[6144];
    static char payload[6656];

    if (!json_escape(cfg_.qq_id.view(), esc_id, sizeof(esc_id)) ||
        !json_escape(text, esc_msg, sizeof(esc_msg))) {
        out.status = SendStatus::Retryable;
        out.detail.assign("JSON escape buffer overflow");
        return out;
    }

    // Always include "auto_escape":true to prevent [CQ:...] injection from SMS body (Design §4.7 / H2)
    int plen = 0;
    if (cfg_.qq_message_type == "group") {
        plen = std::snprintf(payload, sizeof(payload),
                             "{\"message_type\":\"group\",\"group_id\":\"%s\","
                             "\"message\":\"%s\",\"auto_escape\":true}",
                             esc_id, esc_msg);
    } else {
        plen = std::snprintf(payload, sizeof(payload),
                             "{\"message_type\":\"private\",\"user_id\":\"%s\","
                             "\"message\":\"%s\",\"auto_escape\":true}",
                             esc_id, esc_msg);
    }
    if (plen <= 0 || static_cast<size_t>(plen) >= sizeof(payload)) {
        out.status = SendStatus::Retryable;
        out.detail.assign("QQ JSON payload overflow");
        return out;
    }

    FixedStr<256> path;
    if (!cfg_.qq_access_token.empty()) {
        char enc_tok[192] = {};
        if (!url_encode(cfg_.qq_access_token.view(), enc_tok, sizeof(enc_tok))) {
            out.status = SendStatus::PermanentFail;
            out.detail.assign("qq_access_token url_encode overflow");
            return out;
        }
        const char* sep = (cfg_.qq_path.contains("?")) ? "&" : "?";
        if (!path.set_fmt("%s%saccess_token=%s", cfg_.qq_path.c_str(), sep, enc_tok)) {
            out.status = SendStatus::PermanentFail;
            out.detail.assign("qq_path overflow");
            return out;
        }
    } else {
        path.assign(cfg_.qq_path.view());
    }

    HttpRequest req{};
    req.method = "POST";
    req.host = cfg_.qq_host.c_str();
    req.port = cfg_.qq_port;
    req.path = path.c_str();
    req.use_tls = true;
    req.tls_verify = cfg_.tls_verify;
    req.bind_iface = "wlan0-vxd";
    req.dns_primary = cfg_.dns_primary.c_str();
    req.dns_secondary = cfg_.dns_secondary.c_str();
    req.content_type = "application/json";
    req.body = std::string_view(payload, static_cast<size_t>(plen));
    req.timeout_sec = cfg_.http_timeout_sec;
    req.utc_now_sec = sntp_.now_utc_sec();

    HttpResponseMeta resp;
    Error err = http_.request(req, resp);
    if (err != Error::Ok) {
        out.status = SendStatus::Retryable;
        out.detail.set_fmt("transport err=%u tls=%d", static_cast<unsigned>(err), resp.tls_error);
        log_warn("qq", "send failed: %s", out.detail.c_str());
        return out;
    }

    out = classify_qq_response(resp.status_code, resp.retry_after_sec, resp.body);
    if (out.status != SendStatus::Ok) {
        log_warn("qq", "API error: %s", out.detail.c_str());
    }
    return out;
}

}  // namespace smsfwd
