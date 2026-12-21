#pragma once

#include <cstdint>
#include <string_view>

#include "core/config.hpp"
#include "net/http_client.hpp"
#include "net/sntp.hpp"
#include "notifier.hpp"

namespace smsfwd {

// Pure classification helper (unit-tested on host without network I/O).
SendOutcome classify_qq_response(int http_status,
                                 uint32_t header_retry_after,
                                 std::string_view body);

class QqNotifier final : public Notifier {
public:
    QqNotifier(const Config& cfg, HttpClient& http, const SntpClient& sntp);

    const char* name() const override { return "QQ"; }
    bool enabled() const override { return cfg_.qq_enabled; }
    SendOutcome send(std::string_view text) override;

private:
    const Config& cfg_;
    HttpClient& http_;
    const SntpClient& sntp_;
};

}  // namespace smsfwd
