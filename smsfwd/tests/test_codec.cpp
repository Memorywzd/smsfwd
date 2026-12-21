#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "core/codec.hpp"
#include "core/state_file.hpp"
#include "notify/qq_notifier.hpp"
#include "notify/telegram_notifier.hpp"

// Host test stubs for HttpClient/SntpClient symbols referenced by TelegramNotifier::send / QqNotifier::send
// (test_codec only invokes the pure classify_* functions directly).
namespace smsfwd {
Error HttpClient::request(const HttpRequest&, HttpResponseMeta&) { return Error::IoError; }
uint64_t SntpClient::now_utc_sec() const { return 0; }
}  // namespace smsfwd

namespace {

int g_fails = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_fails;                                                                \
        }                                                                             \
    } while (0)

#define CHECK_STREQ(a, b)                                                             \
    do {                                                                              \
        if (std::strcmp((a), (b)) != 0) {                                             \
            std::fprintf(stderr, "FAIL %s:%d: '%s' != '%s'\n", __FILE__, __LINE__,    \
                         (a), (b));                                                   \
            ++g_fails;                                                                \
        }                                                                             \
    } while (0)

bool is_valid_utf8(std::string_view s) {
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            ++i;
        } else if ((c & 0xE0) == 0xC0) {
            if (i + 1 >= s.size() || (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80) return false;
            i += 2;
        } else if ((c & 0xF0) == 0xE0) {
            if (i + 2 >= s.size() ||
                (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80 ||
                (static_cast<unsigned char>(s[i + 2]) & 0xC0) != 0x80) return false;
            i += 3;
        } else if ((c & 0xF8) == 0xF0) {
            if (i + 3 >= s.size() ||
                (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80 ||
                (static_cast<unsigned char>(s[i + 2]) & 0xC0) != 0x80 ||
                (static_cast<unsigned char>(s[i + 3]) & 0xC0) != 0x80) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

void test_base64_and_url() {
    char out[128];
    CHECK(smsfwd::base64_encode(reinterpret_cast<const uint8_t*>(""), 0, out, sizeof(out)) == 0);
    CHECK_STREQ(out, "");

    CHECK(smsfwd::base64_encode(reinterpret_cast<const uint8_t*>("a"), 1, out, sizeof(out)) == 4);
    CHECK_STREQ(out, "YQ==");

    CHECK(smsfwd::base64_encode(reinterpret_cast<const uint8_t*>("ab"), 2, out, sizeof(out)) == 4);
    CHECK_STREQ(out, "YWI=");

    CHECK(smsfwd::base64_encode(reinterpret_cast<const uint8_t*>("abc"), 3, out, sizeof(out)) == 4);
    CHECK_STREQ(out, "YWJj");

    CHECK(smsfwd::base64_encode(reinterpret_cast<const uint8_t*>("admin+/?="), 9, out, sizeof(out)) == 12);
    CHECK_STREQ(out, "YWRtaW4rLz89");

    char enc[128], dec[128];
    size_t elen = 0, dlen = 0;
    CHECK(smsfwd::url_encode("a+b/c=d&e 1~_.-", enc, sizeof(enc), &elen));
    CHECK_STREQ(enc, "a%2Bb%2Fc%3Dd%26e%201~_.-");
    CHECK(smsfwd::url_decode(enc, dec, sizeof(dec), &dlen));
    CHECK_STREQ(dec, "a+b/c=d&e 1~_.-");
}

void test_ucs2_and_truncation() {
    char out[256];
    size_t len = 0;
    bool trunc = false;

    // "你好 4G😀" (CJK + ASCII + Emoji UTF-16 surrogate pair D83D DE00)
    CHECK(smsfwd::ucs2_hex_to_utf8("4F60597D002000340047D83DDE00",
                                   out, sizeof(out), 2048, &len, &trunc));
    CHECK(!trunc);
    CHECK_STREQ(out, "\xE4\xBD\xA0\xE5\xA5\xBD 4G\xF0\x9F\x98\x80");
    CHECK(is_valid_utf8(std::string_view(out, len)));

    // Truncation boundary on 3-byte CJK + 4-byte Emoji: must stay valid UTF-8, <= max_bytes, end with "…[已截断]"
    // 10 CJK chars (30 UTF-8 bytes) with max_utf8_bytes = 20 -> 2 CJK chars (6B) + 14B suffix = 20B
    std::string ten_cjk;
    for (int i = 0; i < 10; ++i) ten_cjk += "4F60";
    CHECK(smsfwd::ucs2_hex_to_utf8(ten_cjk, out, sizeof(out), 20, &len, &trunc));
    CHECK(trunc);
    CHECK(len <= 20);
    CHECK(is_valid_utf8(std::string_view(out, len)));
    const char* suffix = "\xE2\x80\xA6[\xE5\xB7\xB2\xE6\x88\xAA\xE6\x96\xAD]";
    CHECK(len >= std::strlen(suffix));
    CHECK_STREQ(out + len - std::strlen(suffix), suffix);

    // Truncation right inside an Emoji sequence (max_utf8_bytes = 19 -> 1 emoji 4B + 14B = 18B <= 19)
    std::string five_emoji;
    for (int i = 0; i < 5; ++i) five_emoji += "D83DDE00";
    CHECK(smsfwd::ucs2_hex_to_utf8(five_emoji, out, sizeof(out), 19, &len, &trunc));
    CHECK(trunc);
    CHECK(len == 18);
    CHECK(is_valid_utf8(std::string_view(out, len)));
    CHECK_STREQ(out + len - std::strlen(suffix), suffix);
}

void test_date_and_json() {
    smsfwd::FixedStr<32> dt;
    CHECK(smsfwd::format_zxic_date("26,12,21,13,20,05,+8", dt));
    CHECK_STREQ(dt.c_str(), "2026-12-21 13:20:05");

    char esc[256];
    CHECK(smsfwd::json_escape("a\"b\\c\nd\te\x01[CQ:at]\xE4\xBD\xA0", esc, sizeof(esc)));
    CHECK_STREQ(esc, "a\\\"b\\\\c\\nd\\te\\u0001[CQ:at]\xE4\xBD\xA0");

    // Structural JSON: decoy key inside string value must NOT match!
    const char* json =
        "{\"decoy\":\"\\\"result\\\":\\\"999\\\"\",\"ok\":false,\"error_code\":429,"
        "\"parameters\":{\"retry_after\":42},\"result\":\"0\"}";
    char val[64];
    CHECK(smsfwd::json_get_string(json, "result", val, sizeof(val)));
    CHECK_STREQ(val, "0");

    bool ok_b = true;
    CHECK(smsfwd::json_get_bool(json, "ok", ok_b));
    CHECK(!ok_b);

    std::string_view params;
    int64_t ra = 0;
    CHECK(smsfwd::json_find_value(json, "parameters", params));
    CHECK(smsfwd::json_get_int(params, "retry_after", ra));
    CHECK(ra == 42);

    // Array iteration on GoAhead messages JSON
    const char* sms_json =
        "{\"messages\":[{\"id\":\"10\",\"number\":\"10010\",\"tag\":\"1\"},"
        "{\"id\":\"11\",\"number\":\"+447000\",\"tag\":\"0\"}]}";
    std::vector<std::string> ids;
    auto cb = [](std::string_view obj, void* ctx) -> bool {
        auto* vec = static_cast<std::vector<std::string>*>(ctx);
        char id[16] = {};
        if (smsfwd::json_get_string(obj, "id", id, sizeof(id))) {
            vec->push_back(id);
        }
        return true;
    };
    CHECK(smsfwd::json_for_each_object_in_array(sms_json, "messages", cb, &ids));
    CHECK(ids.size() == 2);
    CHECK(ids[0] == "10" && ids[1] == "11");
}

void test_http_headers_and_chunked() {
    // 1. Standard CRLF CRLF
    smsfwd::HttpHeaderView hdr;
    const char* r1 =
        "HTTP/1.1 429 Too Many Requests\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 12\r\n"
        "Retry-After: 17\r\n\r\n"
        "{\"ok\":false}";
    CHECK(smsfwd::http_parse_response_headers(r1, hdr));
    CHECK(hdr.status_code == 429);
    CHECK(hdr.has_content_length && hdr.content_length == 12);
    CHECK(!hdr.is_chunked);
    CHECK(hdr.retry_after_sec == 17);
    CHECK_STREQ(r1 + hdr.body_offset, "{\"ok\":false}");

    // 2. GoAhead non-standard LF LF (even when body later contains CRLF CRLF!)
    const char* r2 =
        "HTTP/1.0 200 OK\n"
        "Server: Demo-Webs\n"
        "Content-Type: text/html\n\n"
        "{\"result\":\"0\",\"note\":\"a\r\n\r\nb\"}";
    CHECK(smsfwd::http_parse_response_headers(r2, hdr));
    CHECK(hdr.status_code == 200);
    CHECK(!hdr.has_content_length);
    CHECK_STREQ(r2 + hdr.body_offset, "{\"result\":\"0\",\"note\":\"a\r\n\r\nb\"}");

    // 3. Chunked Transfer-Encoding
    const char* r3 =
        "HTTP/1.1 200 OK\r\n"
        "transfer-encoding: gzip, CHUNKED\r\n\r\n"
        "5;ext=foo\r\nHello\r\n"
        "7\r\n, world\r\n"
        "0\r\n\r\n";
    CHECK(smsfwd::http_parse_response_headers(r3, hdr));
    CHECK(hdr.is_chunked);
    char decoded[64];
    size_t dlen = 0;
    CHECK(smsfwd::http_decode_chunked(std::string_view(r3 + hdr.body_offset),
                                      decoded, sizeof(decoded), &dlen));
    CHECK(dlen == 12);
    CHECK_STREQ(decoded, "Hello, world");

    // 4. Chunked error cases: missing 0-terminator & buffer overflow
    CHECK(!smsfwd::http_decode_chunked("5\r\nHello\r\n", decoded, sizeof(decoded), &dlen));
    char tiny[8];
    CHECK(!smsfwd::http_decode_chunked("A\r\n0123456789\r\n0\r\n\r\n", tiny, sizeof(tiny), &dlen));
}

void test_notifier_classification() {
    // Telegram H4 samples
    auto tg_ok = smsfwd::classify_telegram_response(200, 0, "{\"ok\":true,\"result\":{}}");
    CHECK(tg_ok.status == smsfwd::SendStatus::Ok);

    auto tg_401 = smsfwd::classify_telegram_response(
        401, 0, "{\"ok\":false,\"error_code\":401,\"description\":\"Unauthorized\"}");
    CHECK(tg_401.status == smsfwd::SendStatus::PermanentFail);

    auto tg_400 = smsfwd::classify_telegram_response(
        400, 0, "{\"ok\":false,\"error_code\":400,\"description\":\"Bad Request: chat not found\"}");
    CHECK(tg_400.status == smsfwd::SendStatus::PermanentFail);

    auto tg_429 = smsfwd::classify_telegram_response(
        429, 10,
        "{\"ok\":false,\"error_code\":429,\"description\":\"Too Many Requests\","
        "\"parameters\":{\"retry_after\":25}}");
    CHECK(tg_429.status == smsfwd::SendStatus::RateLimited);
    CHECK(tg_429.retry_after_sec == 25);

    auto tg_502 = smsfwd::classify_telegram_response(502, 0, "<html>502 Bad Gateway</html>");
    CHECK(tg_502.status == smsfwd::SendStatus::Retryable);

    // OneBot QQ H4 samples
    auto qq_ok = smsfwd::classify_qq_response(
        200, 0, "{\"status\":\"ok\",\"retcode\":0,\"data\":{\"message_id\":123}}");
    CHECK(qq_ok.status == smsfwd::SendStatus::Ok);

    // Crucial H4: OneBot HTTP 200 + GROUP_NOT_FOUND MUST be Retryable (not PermanentFail)
    auto qq_grp_nf = smsfwd::classify_qq_response(
        200, 0,
        "{\"data\":null,\"msg\":\"GROUP_NOT_FOUND\",\"retcode\":100,"
        "\"status\":\"failed\",\"wording\":\"群聊不存在\"}");
    CHECK(qq_grp_nf.status == smsfwd::SendStatus::Retryable);

    auto qq_401 = smsfwd::classify_qq_response(401, 0, "Unauthorized");
    CHECK(qq_401.status == smsfwd::SendStatus::PermanentFail);

    auto qq_404 = smsfwd::classify_qq_response(404, 0, "Not Found");
    CHECK(qq_404.status == smsfwd::SendStatus::PermanentFail);

    auto qq_503 = smsfwd::classify_qq_response(503, 0, "Service Unavailable");
    CHECK(qq_503.status == smsfwd::SendStatus::Retryable);
}

void test_state_snapshot_codec() {
    smsfwd::StateSnapshot in;
    in.count = 2;
    in.entries[0].id.assign("522");
    in.entries[0].number.assign("+8610010|test");
    in.entries[0].date.assign("2026-12-21 13:20:05");
    in.entries[0].content_len = 804;
    in.entries[0].tg_state = smsfwd::ChannelState::Done;
    in.entries[0].qq_state = smsfwd::ChannelState::Pending;
    in.entries[0].marked_read = true;

    in.entries[1].id.assign("523");
    in.entries[1].number.assign("10086");
    in.entries[1].date.assign("2026-12-21 13:25:00");
    in.entries[1].content_len = 128;
    in.entries[1].tg_state = smsfwd::ChannelState::Failed;
    in.entries[1].qq_state = smsfwd::ChannelState::Done;
    in.entries[1].marked_read = false;

    char buf[smsfwd::kStateMaxBytes + 1];
    size_t len = 0;
    CHECK(smsfwd::serialize_state(in, buf, sizeof(buf), &len));
    CHECK(len > 0 && len <= smsfwd::kStateMaxBytes);

    smsfwd::StateSnapshot out;
    CHECK(smsfwd::parse_state(std::string_view(buf, len), out));
    CHECK(out.count == 2);
    CHECK(out.entries[0].matches_key("522", "+8610010|test", "2026-12-21 13:20:05", 804));
    CHECK(!out.entries[0].matches_key("522", "+8610010|test", "2026-12-21 13:20:05", 900));
    CHECK(out.entries[0].tg_state == smsfwd::ChannelState::Done);
    CHECK(out.entries[0].qq_state == smsfwd::ChannelState::Pending);
    CHECK(out.entries[0].marked_read == true);
    CHECK(out.entries[1].tg_state == smsfwd::ChannelState::Failed);
    CHECK(out.entries[1].qq_state == smsfwd::ChannelState::Done);
}

}  // namespace

int main() {
    test_base64_and_url();
    test_ucs2_and_truncation();
    test_date_and_json();
    test_http_headers_and_chunked();
    test_notifier_classification();
    test_state_snapshot_codec();

    if (g_fails == 0) {
        std::printf("test_codec: ALL PASSED\n");
        return 0;
    }
    std::fprintf(stderr, "test_codec: %d FAILURE(S)\n", g_fails);
    return 1;
}
