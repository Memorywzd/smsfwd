#pragma once

#include <bearssl.h>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "core/types.hpp"
#include "trust_anchors.hpp"

namespace smsfwd {

struct HttpRequest {
    const char* method = "GET";
    const char* host = nullptr;
    uint16_t port = 80;
    const char* path = "/";
    bool use_tls = false;
    bool tls_verify = true;
    const char* bind_iface = nullptr;   // nullptr/"" for loopback; "wlan0-vxd" for external
    const char* dns_primary = nullptr;
    const char* dns_secondary = nullptr;
    const char* content_type = nullptr;
    const char* extra_headers = nullptr;  // optional "\r\n"-terminated lines
    std::string_view body{};
    uint32_t timeout_sec = 15;
    uint64_t utc_now_sec = 0;
};

struct HttpResponseMeta {
    int status_code = 0;
    uint32_t retry_after_sec = 0;
    int tls_error = 0;
    std::string_view body{};  // points into HttpClient's internal 32 KB response buffer
};

// Reusable, zero-heap-allocation HTTP/1.1 + BearSSL TLS 1.2 client.
// Owns fixed internal buffers (32 KB response, 8 KB request, 33 KB BearSSL bidi I/O)
// so instances should live as long-lived objects rather than stack locals.
class HttpClient {
public:
    HttpClient();

    // Optionally load additional DER-encoded CA anchors from dir_path.
    size_t load_extra_anchors(const char* dir_path);

    // Execute HTTP or HTTPS request. meta_out.body stays valid until the next request() call.
    Error request(const HttpRequest& req, HttpResponseMeta& meta_out);

private:
    Error exchange_plain(int fd, std::string_view hdr, std::string_view body,
                         uint64_t deadline_ms, size_t& raw_len);
    Error exchange_tls(int fd, const HttpRequest& req, std::string_view hdr, std::string_view body,
                       uint64_t deadline_ms, size_t& raw_len, int& tls_err_out);
    Error finalize_response(size_t raw_len, HttpResponseMeta& meta_out);

    TrustAnchorStore anchors_;
    br_ssl_client_context sc_{};
    br_x509_minimal_context xc_{};
    unsigned char tls_iobuf_[BR_SSL_BUFSIZE_BIDI]{};
    char raw_buf_[kHttpRespMaxBytes + 1]{};
};

}  // namespace smsfwd
