#include "http_client.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "core/codec.hpp"
#include "core/logger.hpp"
#include "core/scoped_fd.hpp"
#include "dns.hpp"

namespace smsfwd {

namespace {

// ---- Optional extra DER anchor loader ----
struct DnAppendCtx {
    unsigned char* dst;
    size_t cap;
    size_t len;
    bool overflow;
};

void dn_append_cb(void* ctx, const void* buf, size_t len) {
    auto* c = static_cast<DnAppendCtx*>(ctx);
    if (c->overflow || c->len + len > c->cap) {
        c->overflow = true;
        return;
    }
    std::memcpy(c->dst + c->len, buf, len);
    c->len += len;
}

bool has_der_suffix(const char* name) {
    size_t n = std::strlen(name);
    auto ends = [&](const char* suf) {
        size_t sl = std::strlen(suf);
        return n >= sl && std::strcmp(name + n - sl, suf) == 0;
    };
    return ends(".der") || ends(".DER") || ends(".cer") || ends(".crt");
}

// ---- Minimal no-verify X.509 engine (only used when tls_verify=0) ----
struct NoVerifyX509Context {
    const br_x509_class* vtable;
    br_x509_decoder_context dc;
    bool in_leaf;
    bool leaf_done;
};

void nv_start_chain(const br_x509_class** ctx, const char* /*server_name*/) {
    auto* c = reinterpret_cast<NoVerifyX509Context*>(ctx);
    c->in_leaf = false;
    c->leaf_done = false;
}

void nv_start_cert(const br_x509_class** ctx, uint32_t /*length*/) {
    auto* c = reinterpret_cast<NoVerifyX509Context*>(ctx);
    if (!c->leaf_done) {
        c->in_leaf = true;
        br_x509_decoder_init(&c->dc, nullptr, nullptr);
    }
}

void nv_append(const br_x509_class** ctx, const unsigned char* buf, size_t len) {
    auto* c = reinterpret_cast<NoVerifyX509Context*>(ctx);
    if (c->in_leaf) {
        br_x509_decoder_push(&c->dc, buf, len);
    }
}

void nv_end_cert(const br_x509_class** ctx) {
    auto* c = reinterpret_cast<NoVerifyX509Context*>(ctx);
    if (c->in_leaf) {
        c->in_leaf = false;
        c->leaf_done = true;
    }
}

unsigned nv_end_chain(const br_x509_class** ctx) {
    auto* c = reinterpret_cast<NoVerifyX509Context*>(ctx);
    if (!c->leaf_done) return BR_ERR_X509_EMPTY_CHAIN;
    int err = br_x509_decoder_last_error(&c->dc);
    return err == 0 ? 0U : static_cast<unsigned>(err);
}

const br_x509_pkey* nv_get_pkey(const br_x509_class* const* ctx, unsigned* usages) {
    auto* c = reinterpret_cast<const NoVerifyX509Context*>(ctx);
    // BearSSL br_x509_decoder_get_pkey takes non-const pointer to inspect decoded flag
    auto* nc = const_cast<NoVerifyX509Context*>(c);
    const br_x509_pkey* pk = br_x509_decoder_get_pkey(&nc->dc);
    if (pk && usages) {
        *usages = BR_KEYTYPE_KEYX | BR_KEYTYPE_SIGN;
    }
    return pk;
}

const br_x509_class kNoVerifyX509Vtable = {
    sizeof(NoVerifyX509Context),
    nv_start_chain,
    nv_start_cert,
    nv_append,
    nv_end_cert,
    nv_end_chain,
    nv_get_pkey,
};

// ---- Non-blocking socket helpers with overall deadline ----
int poll_until(int fd, short events, uint64_t deadline_ms) {
    while (true) {
        uint64_t now = monotonic_ms();
        if (now >= deadline_ms) return 0;  // timeout
        uint64_t rem = deadline_ms - now;
        int wait_ms = (rem > 1000ULL) ? 1000 : static_cast<int>(rem);

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int pr = ::poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr > 0) return 1;
    }
}

Error tcp_connect_deadline(const char* ip, uint16_t port, const char* bind_iface,
                           uint64_t deadline_ms, ScopedFd& fd_out) {
    ScopedFd fd(::socket(AF_INET, SOCK_STREAM, 0));
    if (!fd.valid()) return Error::ConnectFailed;

    if (!bind_socket_to_iface(fd.get(), bind_iface)) {
        log_warn("http", "SO_BINDTODEVICE(%s) failed: errno=%d", bind_iface, errno);
        return Error::ConnectFailed;
    }

    int flags = ::fcntl(fd.get(), F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) < 0) {
        return Error::ConnectFailed;
    }

    struct sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        return Error::InvalidArg;
    }

    int cr = ::connect(fd.get(), reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr));
    if (cr < 0) {
        if (errno != EINPROGRESS) {
            return Error::ConnectFailed;
        }
        int pr = poll_until(fd.get(), POLLOUT, deadline_ms);
        if (pr == 0) return Error::Timeout;
        if (pr < 0) return Error::ConnectFailed;

        int so_err = 0;
        socklen_t so_len = sizeof(so_err);
        if (::getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0 || so_err != 0) {
            return Error::ConnectFailed;
        }
    }

    fd_out = std::move(fd);
    return Error::Ok;
}

struct TlsIoCtx {
    int fd;
    uint64_t deadline_ms;
    bool timed_out;
};

int tls_sock_read(void* ctx, unsigned char* buf, size_t len) {
    auto* io = static_cast<TlsIoCtx*>(ctx);
    while (true) {
        int pr = poll_until(io->fd, POLLIN, io->deadline_ms);
        if (pr == 0) {
            io->timed_out = true;
            return -1;
        }
        if (pr < 0) return -1;
        ssize_t n = ::recv(io->fd, buf, len, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -1;
        }
        if (n == 0) return -1;  // EOF
        return static_cast<int>(n);
    }
}

int tls_sock_write(void* ctx, const unsigned char* buf, size_t len) {
    auto* io = static_cast<TlsIoCtx*>(ctx);
    while (true) {
        int pr = poll_until(io->fd, POLLOUT, io->deadline_ms);
        if (pr == 0) {
            io->timed_out = true;
            return -1;
        }
        if (pr < 0) return -1;
        ssize_t n = ::send(io->fd, buf, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -1;
        }
        if (n == 0) return -1;
        return static_cast<int>(n);
    }
}

// Check if we have received a complete HTTP response according to Content-Length.
bool response_is_complete(const char* raw, size_t raw_len, bool& header_overflow_out) {
    header_overflow_out = false;
    HttpHeaderView hdr;
    if (!http_parse_response_headers(std::string_view(raw, raw_len), hdr)) {
        return false;
    }
    if (!hdr.is_chunked && hdr.has_content_length) {
        if (hdr.body_offset + hdr.content_length > kHttpRespMaxBytes) {
            header_overflow_out = true;
            return true;
        }
        if (raw_len >= hdr.body_offset + hdr.content_length) {
            return true;
        }
    }
    return false;
}

}  // namespace

size_t TrustAnchorStore::load_extra_der_dir(const char* dir_path) {
    if (!dir_path || !dir_path[0]) return 0;
    DIR* dir = ::opendir(dir_path);
    if (!dir) return 0;

    size_t added = 0;
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr && extra_used_ < kMaxExtraTrustAnchors) {
        if (ent->d_name[0] == '.' || !has_der_suffix(ent->d_name)) continue;

        FixedStr<256> full_path;
        if (!full_path.set_fmt("%s/%s", dir_path, ent->d_name)) continue;

        std::FILE* f = std::fopen(full_path.c_str(), "rb");
        if (!f) continue;

        unsigned char der_buf[4096];
        size_t der_len = std::fread(der_buf, 1, sizeof(der_buf), f);
        int extra_byte = std::fgetc(f);
        std::fclose(f);
        if (der_len == 0 || extra_byte != EOF) continue;

        ExtraAnchorStorage& st = extra_storage_[extra_used_];
        DnAppendCtx dn_ctx{st.dn, sizeof(st.dn), 0, false};

        br_x509_decoder_context dc;
        br_x509_decoder_init(&dc, dn_append_cb, &dn_ctx);
        br_x509_decoder_push(&dc, der_buf, der_len);
        if (dn_ctx.overflow || dn_ctx.len == 0 || br_x509_decoder_last_error(&dc) != 0) {
            continue;
        }
        const br_x509_pkey* pk = br_x509_decoder_get_pkey(&dc);
        if (!pk) continue;

        br_x509_trust_anchor ta{};
        ta.dn.data = st.dn;
        ta.dn.len = dn_ctx.len;
        ta.flags = br_x509_decoder_isCA(&dc) ? BR_X509_TA_CA : 0U;

        if (pk->key_type == BR_KEYTYPE_RSA) {
            if (pk->key.rsa.nlen > sizeof(st.key_a) || pk->key.rsa.elen > sizeof(st.key_b)) {
                continue;
            }
            std::memcpy(st.key_a, pk->key.rsa.n, pk->key.rsa.nlen);
            std::memcpy(st.key_b, pk->key.rsa.e, pk->key.rsa.elen);
            ta.pkey.key_type = BR_KEYTYPE_RSA;
            ta.pkey.key.rsa.n = st.key_a;
            ta.pkey.key.rsa.nlen = pk->key.rsa.nlen;
            ta.pkey.key.rsa.e = st.key_b;
            ta.pkey.key.rsa.elen = pk->key.rsa.elen;
        } else if (pk->key_type == BR_KEYTYPE_EC) {
            if (pk->key.ec.qlen > sizeof(st.key_a)) continue;
            std::memcpy(st.key_a, pk->key.ec.q, pk->key.ec.qlen);
            ta.pkey.key_type = BR_KEYTYPE_EC;
            ta.pkey.key.ec.curve = pk->key.ec.curve;
            ta.pkey.key.ec.q = st.key_a;
            ta.pkey.key.ec.qlen = pk->key.ec.qlen;
        } else {
            continue;
        }

        anchors_[count_++] = ta;
        ++extra_used_;
        ++added;
    }

    ::closedir(dir);
    return added;
}

HttpClient::HttpClient() = default;

size_t HttpClient::load_extra_anchors(const char* dir_path) {
    size_t n = anchors_.load_extra_der_dir(dir_path);
    if (n > 0) {
        log_info("http", "loaded %zu extra DER trust anchor(s) from %s (total=%zu)",
                 n, dir_path, anchors_.size());
    }
    return n;
}

Error HttpClient::request(const HttpRequest& req, HttpResponseMeta& meta_out) {
    meta_out = HttpResponseMeta{};
    if (!req.host || !req.host[0] || !req.path || !req.path[0] || !req.method) {
        return Error::InvalidArg;
    }

    uint64_t deadline_ms = monotonic_ms() + static_cast<uint64_t>(req.timeout_sec) * 1000ULL;

    // Layer 2 cellular protection: verify sole default route before any external traffic
    if (req.bind_iface && req.bind_iface[0]) {
        if (!check_default_route_sole_iface(req.bind_iface)) {
            log_warn("http", "blocked request to %s:%u: default route is not exclusively %s",
                     req.host, static_cast<unsigned>(req.port), req.bind_iface);
            return Error::RouteBlocked;
        }
    }

    // Build HTTP/1.1 headers in compact stack buffer (body is sent directly without copying)
    bool is_default_port = (!req.use_tls && req.port == 80) || (req.use_tls && req.port == 443);
    FixedStr<128> host_hdr;
    if (is_default_port) {
        host_hdr.assign(req.host);
    } else {
        host_hdr.set_fmt("%s:%u", req.host, static_cast<unsigned>(req.port));
    }

    char hdr_buf[1024];
    int hdr_len = 0;
    if (!req.body.empty()) {
        hdr_len = std::snprintf(
            hdr_buf, sizeof(hdr_buf),
            "%s %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: smsfwd/1.0\r\n"
            "%s"
            "%s%s%s"
            "Content-Length: %zu\r\n"
            "Connection: close\r\n"
            "\r\n",
            req.method, req.path, host_hdr.c_str(),
            req.extra_headers ? req.extra_headers : "",
            req.content_type ? "Content-Type: " : "",
            req.content_type ? req.content_type : "",
            req.content_type ? "\r\n" : "",
            req.body.size());
    } else {
        hdr_len = std::snprintf(
            hdr_buf, sizeof(hdr_buf),
            "%s %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: smsfwd/1.0\r\n"
            "%s"
            "Connection: close\r\n"
            "\r\n",
            req.method, req.path, host_hdr.c_str(),
            req.extra_headers ? req.extra_headers : "");
    }
    if (hdr_len <= 0 || static_cast<size_t>(hdr_len) >= sizeof(hdr_buf)) {
        return Error::BufferOverflow;
    }
    std::string_view hdr_sv(hdr_buf, static_cast<size_t>(hdr_len));

    // Resolve host -> IPv4 (no-op for IPv4 literals like 127.0.0.1)
    FixedStr<20> ip;
    Error derr = DnsResolver::resolve(req.host, req.dns_primary, req.dns_secondary,
                                      req.bind_iface, deadline_ms, ip);
    if (derr != Error::Ok) {
        return derr;
    }

    ScopedFd fd;
    Error cerr = tcp_connect_deadline(ip.c_str(), req.port, req.bind_iface, deadline_ms, fd);
    if (cerr != Error::Ok) {
        return cerr;
    }

    size_t raw_len = 0;
    Error io_err = Error::Ok;
    if (req.use_tls) {
        io_err = exchange_tls(fd.get(), req, hdr_sv, req.body, deadline_ms, raw_len, meta_out.tls_error);
    } else {
        io_err = exchange_plain(fd.get(), hdr_sv, req.body, deadline_ms, raw_len);
    }
    if (io_err != Error::Ok) {
        return io_err;
    }

    return finalize_response(raw_len, meta_out);
}

Error HttpClient::exchange_plain(int fd, std::string_view hdr, std::string_view body,
                                 uint64_t deadline_ms, size_t& raw_len) {
    raw_len = 0;
    auto send_all = [&](std::string_view data) -> Error {
        size_t sent = 0;
        while (sent < data.size()) {
            int pr = poll_until(fd, POLLOUT, deadline_ms);
            if (pr == 0) return Error::Timeout;
            if (pr < 0) return Error::IoError;
            ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                return Error::IoError;
            }
            if (n == 0) return Error::IoError;
            sent += static_cast<size_t>(n);
        }
        return Error::Ok;
    };

    Error serr = send_all(hdr);
    if (serr != Error::Ok) return serr;
    if (!body.empty()) {
        serr = send_all(body);
        if (serr != Error::Ok) return serr;
    }

    while (true) {
        bool overflow = false;
        if (response_is_complete(raw_buf_, raw_len, overflow)) {
            if (overflow) return Error::BufferOverflow;
            break;
        }
        if (raw_len >= kHttpRespMaxBytes) {
            // Probe for 1 extra byte to distinguish exact 32 KB response from overflow
            int pr = poll_until(fd, POLLIN, deadline_ms);
            if (pr == 0) return Error::Timeout;
            if (pr < 0) return Error::IoError;
            char extra = 0;
            ssize_t n = ::recv(fd, &extra, 1, 0);
            if (n > 0) return Error::BufferOverflow;
            break;  // clean EOF at exact 32 KB
        }
        int pr = poll_until(fd, POLLIN, deadline_ms);
        if (pr == 0) return Error::Timeout;
        if (pr < 0) return Error::IoError;
        ssize_t n = ::recv(fd, raw_buf_ + raw_len, kHttpRespMaxBytes - raw_len, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return Error::IoError;
        }
        if (n == 0) break;
        raw_len += static_cast<size_t>(n);
    }
    raw_buf_[raw_len] = '\0';
    return raw_len > 0 ? Error::Ok : Error::IoError;
}

Error HttpClient::exchange_tls(int fd, const HttpRequest& req, std::string_view hdr,
                               std::string_view body, uint64_t deadline_ms,
                               size_t& raw_len, int& tls_err_out) {
    raw_len = 0;
    tls_err_out = 0;

    NoVerifyX509Context nv_xc{};
    br_ssl_client_init_full(&sc_, &xc_, anchors_.data(), anchors_.size());

    if (req.tls_verify) {
        if (req.utc_now_sec > 1700000000ULL) {
            uint32_t days = static_cast<uint32_t>(req.utc_now_sec / 86400ULL) + 719528U;
            uint32_t secs = static_cast<uint32_t>(req.utc_now_sec % 86400ULL);
            br_x509_minimal_set_time(&xc_, days, secs);
        }
    } else {
        nv_xc.vtable = &kNoVerifyX509Vtable;
        br_ssl_engine_set_x509(&sc_.eng, &nv_xc.vtable);
    }

    // Strictly seed BearSSL from /dev/urandom (NEVER SYS_getrandom)
    uint8_t seed[32];
    if (!read_urandom(seed, sizeof(seed))) {
        log_error("http", "failed reading /dev/urandom for TLS entropy");
        return Error::TlsFailed;
    }
    br_ssl_engine_inject_entropy(&sc_.eng, seed, sizeof(seed));
    // Half-duplex HTTP/1.1 (flush full request, then read full response) uses MONO (saves 16.5 KB RAM)
    br_ssl_engine_set_buffer(&sc_.eng, tls_iobuf_, sizeof(tls_iobuf_), 0);

    if (br_ssl_client_reset(&sc_, req.host, 0) == 0) {
        tls_err_out = br_ssl_engine_last_error(&sc_.eng);
        return Error::TlsFailed;
    }

    TlsIoCtx io_ctx{fd, deadline_ms, false};
    br_sslio_context ioc;
    br_sslio_init(&ioc, &sc_.eng, tls_sock_read, &io_ctx, tls_sock_write, &io_ctx);

    bool write_ok = (br_sslio_write_all(&ioc, hdr.data(), hdr.size()) == 0);
    if (write_ok && !body.empty()) {
        write_ok = (br_sslio_write_all(&ioc, body.data(), body.size()) == 0);
    }
    if (!write_ok || br_sslio_flush(&ioc) != 0) {
        tls_err_out = br_ssl_engine_last_error(&sc_.eng);
        return io_ctx.timed_out ? Error::Timeout : Error::TlsFailed;
    }

    while (true) {
        bool overflow = false;
        if (response_is_complete(raw_buf_, raw_len, overflow)) {
            if (overflow) return Error::BufferOverflow;
            break;
        }
        if (raw_len >= kHttpRespMaxBytes) {
            unsigned char extra = 0;
            int r = br_sslio_read(&ioc, &extra, 1);
            if (r > 0) return Error::BufferOverflow;
            break;
        }
        int r = br_sslio_read(&ioc, raw_buf_ + raw_len, kHttpRespMaxBytes - raw_len);
        if (r < 0) {
            tls_err_out = br_ssl_engine_last_error(&sc_.eng);
            if (io_ctx.timed_out) return Error::Timeout;
            // Peer closed after sending HTTP response (clean close_notify err=0 or TCP close BR_ERR_IO)
            if (raw_len > 0 && (tls_err_out == BR_ERR_OK || tls_err_out == BR_ERR_IO)) {
                break;
            }
            return Error::TlsFailed;
        }
        raw_len += static_cast<size_t>(r);
    }

    raw_buf_[raw_len] = '\0';
    return raw_len > 0 ? Error::Ok : Error::TlsFailed;
}

Error HttpClient::finalize_response(size_t raw_len, HttpResponseMeta& meta_out) {
    HttpHeaderView hdr;
    if (!http_parse_response_headers(std::string_view(raw_buf_, raw_len), hdr)) {
        return Error::ParseError;
    }

    meta_out.status_code = hdr.status_code;
    meta_out.retry_after_sec = hdr.retry_after_sec;

    size_t body_avail = (raw_len >= hdr.body_offset) ? (raw_len - hdr.body_offset) : 0;

    if (hdr.is_chunked) {
        // In-place chunked decode: decoded bytes always lag behind encoded source bytes
        // because body_offset > 0 and each chunk has a size header prefix.
        size_t decoded_len = 0;
        if (!http_decode_chunked(std::string_view(raw_buf_ + hdr.body_offset, body_avail),
                                 raw_buf_, kHttpRespMaxBytes + 1, &decoded_len)) {
            return Error::ParseError;
        }
        meta_out.body = std::string_view(raw_buf_, decoded_len);
        return Error::Ok;
    }

    if (hdr.has_content_length) {
        if (body_avail < hdr.content_length) {
            return Error::IoError;  // truncated body
        }
        body_avail = hdr.content_length;
    }

    if (body_avail > 0 && hdr.body_offset > 0) {
        std::memmove(raw_buf_, raw_buf_ + hdr.body_offset, body_avail);
    }
    raw_buf_[body_avail] = '\0';
    meta_out.body = std::string_view(raw_buf_, body_avail);
    return Error::Ok;
}

}  // namespace smsfwd
