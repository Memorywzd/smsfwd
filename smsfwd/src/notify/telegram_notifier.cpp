#include "telegram_notifier.hpp"

#include <cstdio>
#include <cstring>

#include "core/codec.hpp"
#include "core/logger.hpp"

namespace smsfwd {

SendOutcome classify_telegram_response(int http_status,
                                       uint32_t header_retry_after,
                                       std::string_view body) {
    SendOutcome out{};
    out.http_status = http_status;

    char desc[96] = {};
    json_get_string(body, "description", desc, sizeof(desc));

    auto extract_retry_after = [&]() -> uint32_t {
        std::string_view params;
        if (json_find_value(body, "parameters", params)) {
            int64_t ra = 0;
            if (json_get_int(params, "retry_after", ra) && ra > 0 && ra <= 86400) {
                return static_cast<uint32_t>(ra);
            }
        }
        return header_retry_after > 0 ? header_retry_after : 30U;
    };

    if (http_status == 429) {
        out.status = SendStatus::RateLimited;
        out.retry_after_sec = extract_retry_after();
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
        if (desc[0]) {
            out.detail.set_fmt("HTTP %d %s", http_status, desc);
        } else {
            out.detail.set_fmt("HTTP %d client error", http_status);
        }
        return out;
    }

    if (http_status == 200) {
        bool ok = false;
        if (!json_get_bool(body, "ok", ok)) {
            out.status = SendStatus::Retryable;
            out.detail.assign("HTTP 200 invalid JSON (missing ok)");
            return out;
        }
        if (ok) {
            out.status = SendStatus::Ok;
            return out;
        }
        int64_t err_code = 0;
        json_get_int(body, "error_code", err_code);
        if (err_code == 429) {
            out.status = SendStatus::RateLimited;
            out.retry_after_sec = extract_retry_after();
            out.detail.set_fmt("TG 429 (retry_after=%us)", out.retry_after_sec);
            return out;
        }
        if (err_code >= 400 && err_code <= 499) {
            out.status = SendStatus::PermanentFail;
            out.detail.set_fmt("TG %lld %s", static_cast<long long>(err_code), desc);
            return out;
        }
        out.status = SendStatus::Retryable;
        out.detail.set_fmt("TG ok=false err=%lld %s", static_cast<long long>(err_code), desc);
        return out;
    }

    out.status = SendStatus::Retryable;
    out.detail.set_fmt("unexpected HTTP %d", http_status);
    return out;
}

TelegramNotifier::TelegramNotifier(const Config& cfg, HttpClient& http, const SntpClient& sntp)
    : cfg_(cfg), http_(http), sntp_(sntp) {}

SendOutcome TelegramNotifier::send(std::string_view text) {
    SendOutcome out{};
    if (!cfg_.tg_enabled) {
        out.status = SendStatus::Ok;
        return out;
    }

    // Build JSON body directly into stack buffer: {"chat_id":"...","text":"..."} (NO parse_mode per §4.7)
    char payload[6144];
    size_t pos = 0;
    auto append_lit = [&](std::string_view sv) -> bool {
        if (pos + sv.size() >= sizeof(payload)) return false;
        std::memcpy(payload + pos, sv.data(), sv.size());
        pos += sv.size();
        return true;
    };
    auto append_esc = [&](std::string_view sv) -> bool {
        size_t written = 0;
        if (!json_escape(sv, payload + pos, sizeof(payload) - pos, &written)) return false;
        pos += written;
        return true;
    };

    if (!append_lit("{\"chat_id\":\"") ||
        !append_esc(cfg_.tg_chat_id.view()) ||
        !append_lit("\",\"text\":\"") ||
        !append_esc(text) ||
        !append_lit("\"}")) {
        out.status = SendStatus::Retryable;
        out.detail.assign("Telegram JSON payload overflow");
        return out;
    }
    payload[pos] = '\0';

    FixedStr<192> path;
    if (!path.set_fmt("/bot%s/sendMessage", cfg_.tg_bot_token.c_str())) {
        out.status = SendStatus::PermanentFail;
        out.detail.assign("tg_bot_token path overflow");
        return out;
    }

    HttpRequest req{};
    req.method = "POST";
    req.host = cfg_.tg_host.c_str();
    req.port = cfg_.tg_port;
    req.path = path.c_str();
    req.use_tls = true;
    req.tls_verify = cfg_.tls_verify;
    req.bind_iface = "wlan0-vxd";
    req.dns_primary = cfg_.dns_primary.c_str();
    req.dns_secondary = cfg_.dns_secondary.c_str();
    req.content_type = "application/json";
    req.body = std::string_view(payload, pos);
    req.timeout_sec = cfg_.http_timeout_sec;
    req.utc_now_sec = sntp_.now_utc_sec();

    HttpResponseMeta resp;
    Error err = http_.request(req, resp);
    if (err != Error::Ok) {
        out.status = SendStatus::Retryable;
        out.detail.set_fmt("transport err=%u tls=%d", static_cast<unsigned>(err), resp.tls_error);
        log_warn("tg", "send failed: %s", out.detail.c_str());
        return out;
    }

    out = classify_telegram_response(resp.status_code, resp.retry_after_sec, resp.body);
    if (out.status != SendStatus::Ok) {
        log_warn("tg", "API error: %s", out.detail.c_str());
    }
    return out;
}

}  // namespace smsfwd
