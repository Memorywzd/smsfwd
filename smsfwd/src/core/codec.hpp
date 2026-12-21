#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "fixed_str.hpp"

namespace smsfwd {

// Base64 encode binary input into NUL-terminated buffer. Returns encoded length (0 on insufficient space if len>0).
size_t base64_encode(const uint8_t* in, size_t len, char* out, size_t out_sz);

// RFC 3986 percent-encoding (unreserved: A-Z a-z 0-9 - _ . ~).
bool url_encode(std::string_view in, char* out, size_t out_sz, size_t* out_len = nullptr);
bool url_decode(std::string_view in, char* out, size_t out_sz, size_t* out_len = nullptr);

// Decode UCS-2BE / UTF-16BE hex string (including Emoji surrogate pairs) to UTF-8.
// If decoded UTF-8 exceeds max_utf8_bytes (or out_sz - 1), truncates on a UTF-8 codepoint boundary
// and appends "…[已截断]" (14 UTF-8 bytes) while staying within the byte limit.
bool ucs2_hex_to_utf8(std::string_view hex, char* out, size_t out_sz,
                      size_t max_utf8_bytes, size_t* out_len = nullptr,
                      bool* truncated = nullptr);

// Format GoAhead SMS date "yy,mm,dd,HH,MM,SS,+zz" into "20YY-MM-DD HH:MM:SS".
bool format_zxic_date(std::string_view raw, FixedStr<32>& out);

// RFC 8259 JSON string escaping (without surrounding quotes). Non-ASCII UTF-8 bytes pass through verbatim.
bool json_escape(std::string_view in, char* out, size_t out_sz, size_t* out_len = nullptr);

// Structural zero-heap JSON inspection helpers for top-level object fields.
bool json_find_value(std::string_view json, std::string_view key, std::string_view& raw_val);
bool json_decode_string(std::string_view raw_quoted, char* out, size_t out_sz, size_t* out_len = nullptr);
bool json_get_string(std::string_view json, std::string_view key, char* out, size_t out_sz, size_t* out_len = nullptr);
bool json_get_int(std::string_view json, std::string_view key, int64_t& out);
bool json_get_bool(std::string_view json, std::string_view key, bool& out);

// Iterate objects inside a JSON array field (e.g. {"messages":[{...},{...}]}).
// Callback returns true to continue, false to stop early.
bool json_for_each_object_in_array(std::string_view json, std::string_view array_key,
                                   bool (*cb)(std::string_view obj_json, void* ctx),
                                   void* ctx);

// HTTP/1.1 response header parser supporting both "\r\n\r\n" and GoAhead's "\n\n".
struct HttpHeaderView {
    int status_code = 0;
    bool has_content_length = false;
    size_t content_length = 0;
    bool is_chunked = false;
    uint32_t retry_after_sec = 0;
    size_t body_offset = 0;
};

bool http_parse_response_headers(std::string_view raw, HttpHeaderView& out);

// RFC 7230 Transfer-Encoding: chunked body decoder.
// Returns false on malformed chunk framing, incomplete stream, or buffer overflow.
bool http_decode_chunked(std::string_view encoded, char* out, size_t out_sz, size_t* out_len = nullptr);

}  // namespace smsfwd
