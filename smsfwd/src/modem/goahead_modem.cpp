#include "goahead_modem.hpp"

#include <cstdio>
#include <cstring>

#include "core/codec.hpp"
#include "core/logger.hpp"

namespace smsfwd {

namespace {

constexpr const char* kLocalHost = "127.0.0.1";
constexpr uint16_t kLocalPort = 80;
constexpr const char* kLocalExtraHeaders =
    "Origin: http://127.0.0.1\r\n"
    "Referer: http://127.0.0.1/index.html\r\n"
    "X-Requested-With: XMLHttpRequest\r\n";

struct ParseSmsCtx {
    SmsList* list;
    uint32_t max_content_bytes;
};

bool parse_one_sms(std::string_view obj_json, void* ctx_ptr) {
    auto* ctx = static_cast<ParseSmsCtx*>(ctx_ptr);
    if (ctx->list->count >= ctx->list->items.size()) {
        return false;
    }

    char id_buf[24] = {};
    char num_buf[64] = {};
    char tag_buf[16] = {};
    char date_buf[48] = {};
    static char hex_buf[4096];  // Max firmware content is 2144 hex chars (S8)
    size_t hex_len = 0;

    if (!json_get_string(obj_json, "id", id_buf, sizeof(id_buf))) {
        return true;
    }
    json_get_string(obj_json, "number", num_buf, sizeof(num_buf));
    json_get_string(obj_json, "tag", tag_buf, sizeof(tag_buf));
    json_get_string(obj_json, "date", date_buf, sizeof(date_buf));
    hex_buf[0] = '\0';
    json_get_string(obj_json, "content", hex_buf, sizeof(hex_buf), &hex_len);

    SmsMessage& msg = ctx->list->items[ctx->list->count];
    msg = SmsMessage{};
    msg.id.assign(id_buf);
    msg.number.assign(num_buf);
    msg.tag.assign(tag_buf);
    format_zxic_date(date_buf, msg.date);
    msg.raw_content_len = static_cast<uint32_t>(hex_len);

    char decoded[kSmsContentBufCap + 1];
    size_t dlen = 0;
    ucs2_hex_to_utf8(std::string_view(hex_buf, hex_len), decoded, sizeof(decoded),
                     ctx->max_content_bytes, &dlen, nullptr);
    msg.content.assign(decoded, dlen);

    ++ctx->list->count;
    return true;
}

}  // namespace

GoAheadModem::GoAheadModem(const Config& cfg, HttpClient& http)
    : cfg_(cfg), http_(http) {}

Error GoAheadModem::local_get(const char* path, HttpResponseMeta& resp) {
    HttpRequest req{};
    req.method = "GET";
    req.host = kLocalHost;
    req.port = kLocalPort;
    req.path = path;
    req.use_tls = false;
    req.bind_iface = nullptr;  // Loopback must NOT bind to wlan0-vxd
    req.extra_headers = kLocalExtraHeaders;
    req.timeout_sec = (cfg_.http_timeout_sec < 10) ? cfg_.http_timeout_sec : 10;
    return http_.request(req, resp);
}

Error GoAheadModem::local_post(const char* form_body, HttpResponseMeta& resp) {
    HttpRequest req{};
    req.method = "POST";
    req.host = kLocalHost;
    req.port = kLocalPort;
    req.path = "/goform/goform_set_cmd_process";
    req.use_tls = false;
    req.bind_iface = nullptr;
    req.content_type = "application/x-www-form-urlencoded; charset=UTF-8";
    req.extra_headers = kLocalExtraHeaders;
    req.body = std::string_view(form_body ? form_body : "");
    req.timeout_sec = (cfg_.http_timeout_sec < 10) ? cfg_.http_timeout_sec : 10;
    return http_.request(req, resp);
}

bool GoAheadModem::check_if_auth_expired() {
    HttpResponseMeta resp;
    if (local_get("/goform/goform_get_cmd_process?multi_data=1&cmd=loginfo", resp) != Error::Ok ||
        resp.status_code != 200) {
        return false;
    }
    char li[32] = {};
    if (json_get_string(resp.body, "loginfo", li, sizeof(li))) {
        return std::strcmp(li, "ok") != 0;
    }
    return false;
}

LoginResult GoAheadModem::login(FixedStr<16>& result_code_out) {
    result_code_out.clear();

    char b64[128] = {};
    size_t blen = base64_encode(reinterpret_cast<const uint8_t*>(cfg_.webui_password.c_str()),
                                cfg_.webui_password.size(), b64, sizeof(b64));
    if (blen == 0) {
        return LoginResult::TransientError;
    }

    char enc[256] = {};
    if (!url_encode(std::string_view(b64, blen), enc, sizeof(enc))) {
        return LoginResult::TransientError;
    }

    char body[320];
    std::snprintf(body, sizeof(body), "goformId=LOGIN&password=%s", enc);

    HttpResponseMeta resp;
    Error err = local_post(body, resp);
    if (err != Error::Ok || resp.status_code != 200) {
        log_warn("modem", "LOGIN HTTP failed: err=%u status=%d",
                 static_cast<unsigned>(err), resp.status_code);
        return LoginResult::TransientError;
    }

    char res[16] = {};
    if (!json_get_string(resp.body, "result", res, sizeof(res))) {
        log_warn("modem", "LOGIN invalid JSON response");
        return LoginResult::TransientError;
    }
    result_code_out.assign(res);

    if (std::strcmp(res, "0") == 0) {
        log_info("modem", "GoAhead LOGIN succeeded");
        return LoginResult::Ok;
    }
    if (std::strcmp(res, "3") == 0 || std::strcmp(res, "5") == 0) {
        log_error("modem", "GoAhead LOGIN rejected credentials (result=%s)", res);
        return LoginResult::AuthError;
    }
    if (std::strcmp(res, "1") == 0) {
        log_warn("modem", "GoAhead LOGIN returned result=1 (firmware lockout)");
        return LoginResult::Locked;
    }

    log_warn("modem", "GoAhead LOGIN unexpected result=%s", res);
    return LoginResult::TransientError;
}

bool GoAheadModem::get_status(ModemStatus& out, bool& auth_expired) {
    out = ModemStatus{};
    auth_expired = false;

    HttpResponseMeta resp;
    Error err = local_get(
        "/goform/goform_get_cmd_process?isTest=false&multi_data=1&cmd="
        "loginfo,network_provider,network_type,sub_network_type,"
        "signalbar,lte_rsrp,ppp_status,dial_mode",
        resp);
    if (err != Error::Ok || resp.status_code != 200) {
        return false;
    }

    char buf[96] = {};
    if (json_get_string(resp.body, "loginfo", buf, sizeof(buf))) {
        out.logged_in = (std::strcmp(buf, "ok") == 0);
        if (!out.logged_in) {
            auth_expired = true;
            return false;
        }
    } else {
        return false;
    }

    if (json_get_string(resp.body, "network_provider", buf, sizeof(buf))) out.provider.assign(buf);
    if (json_get_string(resp.body, "network_type", buf, sizeof(buf))) out.network_type.assign(buf);
    if (json_get_string(resp.body, "sub_network_type", buf, sizeof(buf))) out.sub_network_type.assign(buf);
    if (json_get_string(resp.body, "signalbar", buf, sizeof(buf))) out.signalbar.assign(buf);
    if (json_get_string(resp.body, "lte_rsrp", buf, sizeof(buf))) out.rsrp.assign(buf);
    if (json_get_string(resp.body, "ppp_status", buf, sizeof(buf))) out.ppp_status.assign(buf);
    if (json_get_string(resp.body, "dial_mode", buf, sizeof(buf))) out.dial_mode.assign(buf);
    return true;
}

bool GoAheadModem::ensure_cellular_disabled(bool& had_deviation, bool& auth_expired) {
    had_deviation = false;
    auth_expired = false;

    HttpResponseMeta resp;
    Error err = local_get(
        "/goform/goform_get_cmd_process?isTest=false&multi_data=1&cmd="
        "loginfo,dial_mode,ppp_status",
        resp);
    if (err != Error::Ok || resp.status_code != 200) {
        return false;
    }

    char loginfo[32] = {};
    if (!json_get_string(resp.body, "loginfo", loginfo, sizeof(loginfo)) ||
        std::strcmp(loginfo, "ok") != 0) {
        auth_expired = true;
        return false;
    }

    char dial_mode[32] = {};
    char ppp_status[32] = {};
    json_get_string(resp.body, "dial_mode", dial_mode, sizeof(dial_mode));
    json_get_string(resp.body, "ppp_status", ppp_status, sizeof(ppp_status));

    // Steady state: zero write requests (zero JFFS2 flash wear)
    bool dial_ok = (std::strcmp(dial_mode, "manual_dial") == 0);
    bool ppp_ok = (std::strcmp(ppp_status, "ppp_disconnected") == 0);
    if (dial_ok && ppp_ok) {
        return true;
    }

    had_deviation = true;
    bool all_ok = true;

    if (!dial_ok) {
        log_warn("modem", "dial_mode drifted to '%s', forcing manual_dial + roam off", dial_mode);
        HttpResponseMeta set_resp;
        if (local_post("goformId=SET_CONNECTION_MODE&ConnectionMode=manual_dial&roam_setting_option=off",
                       set_resp) != Error::Ok || set_resp.status_code != 200) {
            all_ok = false;
        }
    }

    if (!ppp_ok) {
        log_warn("modem", "ppp_status is '%s', forcing DISCONNECT_NETWORK", ppp_status);
        HttpResponseMeta dis_resp;
        if (local_post("goformId=DISCONNECT_NETWORK&notCallback=true", dis_resp) != Error::Ok ||
            dis_resp.status_code != 200) {
            all_ok = false;
        }
    }

    return all_ok;
}

bool GoAheadModem::get_sms_capacity(SmsCapacity& out, bool& auth_expired) {
    out = SmsCapacity{};
    auth_expired = false;

    HttpResponseMeta resp;
    Error err = local_get("/goform/goform_get_cmd_process?cmd=sms_capacity_info", resp);
    if (err != Error::Ok || resp.status_code != 200) {
        return false;
    }

    // Unauthenticated GoAhead returns {"sms_capacity_info":""}
    char empty_chk[16] = {};
    if (json_get_string(resp.body, "sms_capacity_info", empty_chk, sizeof(empty_chk)) &&
        empty_chk[0] == '\0') {
        auth_expired = true;
        return false;
    }

    int64_t total = 0, rev = 0, send = 0, draft = 0;
    if (!json_get_int(resp.body, "sms_nv_total", total) ||
        !json_get_int(resp.body, "sms_nv_rev_total", rev) ||
        !json_get_int(resp.body, "sms_nv_send_total", send) ||
        !json_get_int(resp.body, "sms_nv_draftbox_total", draft)) {
        return false;
    }

    out.nv_total = static_cast<int>(total);
    out.nv_rev_total = static_cast<int>(rev);
    out.nv_send_total = static_cast<int>(send);
    out.nv_draft_total = static_cast<int>(draft);
    return true;
}

bool GoAheadModem::list_sms(int tag, int fetch_count, SmsList& out, bool& auth_expired) {
    out.clear();
    auth_expired = false;

    if (fetch_count < 1) fetch_count = 10;
    if (fetch_count > 30) fetch_count = 30;

    char path[256];
    std::snprintf(path, sizeof(path),
                  "/goform/goform_get_cmd_process?cmd=sms_data_total&page=0&"
                  "data_per_page=%d&mem_store=1&tags=%d&order_by=order+by+id+asc",
                  fetch_count, tag);

    HttpResponseMeta resp;
    Error err = local_get(path, resp);
    if (err != Error::Ok || resp.status_code != 200) {
        return false;
    }

    // Unauthenticated GoAhead returns {"sms_data_total":""}
    char empty_chk[16] = {};
    if (json_get_string(resp.body, "sms_data_total", empty_chk, sizeof(empty_chk)) &&
        empty_chk[0] == '\0') {
        auth_expired = true;
        return false;
    }

    ParseSmsCtx ctx{&out, cfg_.sms_max_content_bytes};
    if (!json_for_each_object_in_array(resp.body, "messages", parse_one_sms, &ctx)) {
        return false;
    }
    return true;
}

bool GoAheadModem::mark_sms_read(std::string_view id, bool& auth_expired) {
    auth_expired = false;
    if (id.empty() || id.size() > 16) return false;

    // Mandatory trailing ';' verified in S4 (without ';' GoAhead returns success but does NOT update tag!)
    char body[96];
    std::snprintf(body, sizeof(body), "goformId=SET_MSG_READ&msg_id=%.*s;&tag=0",
                  static_cast<int>(id.size()), id.data());

    HttpResponseMeta resp;
    Error err = local_post(body, resp);
    if (err != Error::Ok || resp.status_code != 200) {
        return false;
    }

    char res[32] = {};
    if (json_get_string(resp.body, "result", res, sizeof(res)) &&
        std::strcmp(res, "success") == 0) {
        return true;
    }
    auth_expired = check_if_auth_expired();
    return false;
}

bool GoAheadModem::delete_sms(std::string_view id, bool& auth_expired) {
    auth_expired = false;
    if (id.empty() || id.size() > 16) return false;

    char body[96];
    std::snprintf(body, sizeof(body), "goformId=DELETE_SMS&msg_id=%.*s;&notCallback=true",
                  static_cast<int>(id.size()), id.data());

    HttpResponseMeta resp;
    Error err = local_post(body, resp);
    if (err != Error::Ok || resp.status_code != 200) {
        return false;
    }

    char res[32] = {};
    if (json_get_string(resp.body, "result", res, sizeof(res)) &&
        std::strcmp(res, "success") == 0) {
        return true;
    }
    auth_expired = check_if_auth_expired();
    return false;
}

}  // namespace smsfwd
