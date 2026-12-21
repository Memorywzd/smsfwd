#pragma once

#include <string_view>

#include "core/config.hpp"
#include "modem_interface.hpp"
#include "net/http_client.hpp"

namespace smsfwd {

// Phase 1 ModemInterface implementation: direct loopback HTTP to GoAhead on 127.0.0.1:80.
// Uses fixed Host/Referer 127.0.0.1, no SO_BINDTODEVICE, and handles GoAhead's "\n\n" headers.
class GoAheadModem final : public ModemInterface {
public:
    GoAheadModem(const Config& cfg, HttpClient& http);

    LoginResult login(FixedStr<16>& result_code_out) override;
    bool get_status(ModemStatus& out, bool& auth_expired) override;
    bool ensure_cellular_disabled(bool& had_deviation, bool& auth_expired) override;
    bool get_sms_capacity(SmsCapacity& out, bool& auth_expired) override;
    bool list_sms(int tag, int fetch_count, SmsCallback cb, void* ctx, bool& auth_expired) override;
    bool mark_sms_read(std::string_view id, bool& auth_expired) override;
    bool delete_sms(std::string_view id, bool& auth_expired) override;

private:
    Error local_get(const char* path, HttpResponseMeta& resp);
    Error local_post(const char* form_body, HttpResponseMeta& resp);
    bool check_if_auth_expired();

    const Config& cfg_;
    HttpClient& http_;
};

}  // namespace smsfwd
