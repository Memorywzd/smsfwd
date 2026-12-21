#include "codec.hpp"

#include <cctype>
#include <cstdio>
#include <cstring>

namespace smsfwd {

namespace {

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool parse_hex4(const char* p, uint16_t& out) {
    int h0 = hex_nibble(p[0]);
    int h1 = hex_nibble(p[1]);
    int h2 = hex_nibble(p[2]);
    int h3 = hex_nibble(p[3]);
    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return false;
    out = static_cast<uint16_t>((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
    return true;
}

size_t encode_utf8_cp(uint32_t cp, char out[4]) {
    if (cp < 0x80) {
        out[0] = static_cast<char>(cp);
        return 1;
    }
    if (cp < 0x800) {
        out[0] = static_cast<char>(0xC0 | (cp >> 6));
        out[1] = static_cast<char>(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = static_cast<char>(0xE0 | (cp >> 12));
        out[1] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out[2] = static_cast<char>(0x80 | (cp & 0x3F));
        return 3;
    }
    if (cp <= 0x10FFFF) {
        out[0] = static_cast<char>(0xF0 | (cp >> 18));
        out[1] = static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out[2] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out[3] = static_cast<char>(0x80 | (cp & 0x3F));
        return 4;
    }
    // Replacement character U+FFFD
    out[0] = static_cast<char>(0xEF);
    out[1] = static_cast<char>(0xBF);
    out[2] = static_cast<char>(0xBD);
    return 3;
}

void skip_ws(std::string_view s, size_t& pos) {
    while (pos < s.size() &&
           (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) {
        ++pos;
    }
}

bool skip_json_string(std::string_view s, size_t& pos) {
    if (pos >= s.size() || s[pos] != '"') return false;
    ++pos;
    while (pos < s.size()) {
        char c = s[pos++];
        if (c == '"') return true;
        if (c == '\\') {
            if (pos >= s.size()) return false;
            ++pos;
        }
    }
    return false;
}

bool skip_json_value(std::string_view s, size_t& pos, int depth = 0) {
    if (depth > 32) return false;
    skip_ws(s, pos);
    if (pos >= s.size()) return false;
    char c = s[pos];
    if (c == '"') {
        return skip_json_string(s, pos);
    }
    if (c == '{') {
        ++pos;
        skip_ws(s, pos);
        if (pos < s.size() && s[pos] == '}') {
            ++pos;
            return true;
        }
        while (pos < s.size()) {
            skip_ws(s, pos);
            if (!skip_json_string(s, pos)) return false;
            skip_ws(s, pos);
            if (pos >= s.size() || s[pos] != ':') return false;
            ++pos;
            if (!skip_json_value(s, pos, depth + 1)) return false;
            skip_ws(s, pos);
            if (pos >= s.size()) return false;
            if (s[pos] == '}') {
                ++pos;
                return true;
            }
            if (s[pos] != ',') return false;
            ++pos;
        }
        return false;
    }
    if (c == '[') {
        ++pos;
        skip_ws(s, pos);
        if (pos < s.size() && s[pos] == ']') {
            ++pos;
            return true;
        }
        while (pos < s.size()) {
            if (!skip_json_value(s, pos, depth + 1)) return false;
            skip_ws(s, pos);
            if (pos >= s.size()) return false;
            if (s[pos] == ']') {
                ++pos;
                return true;
            }
            if (s[pos] != ',') return false;
            ++pos;
        }
        return false;
    }
    // Primitive: number, true, false, null
    size_t start = pos;
    while (pos < s.size()) {
        char ch = s[pos];
        if (ch == ',' || ch == '}' || ch == ']' || ch == ' ' || ch == '\t' ||
            ch == '\r' || ch == '\n') {
            break;
        }
        ++pos;
    }
    return pos > start;
}

bool equals_ci_sv(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool contains_ci_sv(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return true;
    if (needle.size() > haystack.size()) return false;
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        if (equals_ci_sv(haystack.substr(i, needle.size()), needle)) {
            return true;
        }
    }
    return false;
}

std::string_view trim_ows(std::string_view sv) {
    size_t s = 0;
    while (s < sv.size() && (sv[s] == ' ' || sv[s] == '\t')) ++s;
    size_t e = sv.size();
    while (e > s && (sv[e - 1] == ' ' || sv[e - 1] == '\t' || sv[e - 1] == '\r')) --e;
    return sv.substr(s, e - s);
}

bool parse_decimal_u64(std::string_view sv, uint64_t& out) {
    if (sv.empty()) return false;
    uint64_t v = 0;
    for (char c : sv) {
        if (c < '0' || c > '9') return false;
        if (v > (0xFFFFFFFFFFFFFFFFULL - 9ULL) / 10ULL) return false;
        v = v * 10ULL + static_cast<uint64_t>(c - '0');
    }
    out = v;
    return true;
}

}  // namespace

size_t base64_encode(const uint8_t* in, size_t len, char* out, size_t out_sz) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!out || out_sz == 0) return 0;
    size_t needed = ((len + 2) / 3) * 4;
    if (needed + 1 > out_sz) {
        out[0] = '\0';
        return 0;
    }
    size_t i = 0;
    size_t j = 0;
    while (i < len) {
        uint32_t a = in[i++];
        uint32_t b = (i < len) ? in[i++] : 0;
        uint32_t c = (i < len) ? in[i++] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[j++] = kTbl[(triple >> 18) & 0x3F];
        out[j++] = kTbl[(triple >> 12) & 0x3F];
        out[j++] = kTbl[(triple >> 6) & 0x3F];
        out[j++] = kTbl[triple & 0x3F];
    }
    size_t mod = len % 3;
    if (mod == 1) {
        out[j - 1] = '=';
        out[j - 2] = '=';
    } else if (mod == 2) {
        out[j - 1] = '=';
    }
    out[j] = '\0';
    return j;
}

bool url_encode(std::string_view in, char* out, size_t out_sz, size_t* out_len) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    if (!out || out_sz == 0) return false;
    size_t pos = 0;
    for (char ch : in) {
        unsigned char c = static_cast<unsigned char>(ch);
        bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                          (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                          c == '.' || c == '~';
        if (unreserved) {
            if (pos + 1 >= out_sz) {
                out[pos] = '\0';
                return false;
            }
            out[pos++] = static_cast<char>(c);
        } else {
            if (pos + 3 >= out_sz) {
                out[pos] = '\0';
                return false;
            }
            out[pos++] = '%';
            out[pos++] = kHex[(c >> 4) & 0xF];
            out[pos++] = kHex[c & 0xF];
        }
    }
    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return true;
}

bool url_decode(std::string_view in, char* out, size_t out_sz, size_t* out_len) {
    if (!out || out_sz == 0) return false;
    size_t pos = 0;
    for (size_t i = 0; i < in.size(); ++i) {
        if (pos + 1 >= out_sz) {
            out[pos] = '\0';
            return false;
        }
        if (in[i] == '%') {
            if (i + 2 >= in.size()) return false;
            int hi = hex_nibble(in[i + 1]);
            int lo = hex_nibble(in[i + 2]);
            if (hi < 0 || lo < 0) return false;
            out[pos++] = static_cast<char>((hi << 4) | lo);
            i += 2;
        } else if (in[i] == '+') {
            out[pos++] = ' ';
        } else {
            out[pos++] = in[i];
        }
    }
    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return true;
}

bool ucs2_hex_to_utf8(std::string_view hex, char* out, size_t out_sz,
                      size_t max_utf8_bytes, size_t* out_len, bool* truncated) {
    // UTF-8 bytes for "…[已截断]" (U+2026 + "[已截断]")
    static constexpr char kTruncSuffix[] =
        "\xE2\x80\xA6[\xE5\xB7\xB2\xE6\x88\xAA\xE6\x96\xAD]";
    static constexpr size_t kTruncSuffixLen = sizeof(kTruncSuffix) - 1;  // 14 bytes

    if (truncated) *truncated = false;
    if (!out || out_sz == 0) return false;
    out[0] = '\0';
    if (out_len) *out_len = 0;

    size_t limit = max_utf8_bytes;
    if (limit > out_sz - 1) limit = out_sz - 1;

    size_t pos = 0;
    bool was_truncated = false;

    for (size_t i = 0; i + 3 < hex.size(); i += 4) {
        uint16_t u16 = 0;
        if (!parse_hex4(hex.data() + i, u16)) {
            break;
        }
        uint32_t cp = u16;
        // Handle UTF-16BE surrogate pair (e.g., Emoji)
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 7 < hex.size()) {
            uint16_t low = 0;
            if (parse_hex4(hex.data() + i + 4, low) && low >= 0xDC00 && low <= 0xDFFF) {
                cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
                i += 4;
            } else {
                cp = 0xFFFD;
            }
        } else if (cp >= 0xD800 && cp <= 0xDFFF) {
            cp = 0xFFFD;
        }

        char utf8[4];
        size_t clen = encode_utf8_cp(cp, utf8);
        if (pos + clen > limit) {
            was_truncated = true;
            break;
        }
        std::memcpy(out + pos, utf8, clen);
        pos += clen;
    }

    if (was_truncated) {
        if (truncated) *truncated = true;
        if (limit >= kTruncSuffixLen) {
            // Roll back complete UTF-8 codepoints so suffix fits within limit.
            while (pos > 0 && pos + kTruncSuffixLen > limit) {
                --pos;
                while (pos > 0 && (static_cast<unsigned char>(out[pos]) & 0xC0) == 0x80) {
                    --pos;
                }
            }
            if (pos + kTruncSuffixLen <= limit) {
                std::memcpy(out + pos, kTruncSuffix, kTruncSuffixLen);
                pos += kTruncSuffixLen;
            }
        }
    }

    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return true;
}

bool format_zxic_date(std::string_view raw, FixedStr<32>& out) {
    // Expected: "26,12,21,13,20,05,+8" -> "2026-12-21 13:20:05"
    int parts[6] = {0};
    size_t pos = 0;
    for (int p = 0; p < 6; ++p) {
        size_t comma = raw.find(',', pos);
        if (comma == std::string_view::npos && p < 5) {
            out.assign(raw);
            return false;
        }
        std::string_view tok =
            (comma == std::string_view::npos) ? raw.substr(pos) : raw.substr(pos, comma - pos);
        if (tok.empty() || tok.size() > 4) {
            out.assign(raw);
            return false;
        }
        int val = 0;
        for (char c : tok) {
            if (c < '0' || c > '9') {
                out.assign(raw);
                return false;
            }
            val = val * 10 + (c - '0');
        }
        parts[p] = val;
        if (comma == std::string_view::npos) {
            pos = raw.size();
        } else {
            pos = comma + 1;
        }
    }
    int year = (parts[0] < 100) ? (2000 + parts[0]) : parts[0];
    out.set_fmt("%04d-%02d-%02d %02d:%02d:%02d",
                year, parts[1], parts[2], parts[3], parts[4], parts[5]);
    return true;
}

bool json_escape(std::string_view in, char* out, size_t out_sz, size_t* out_len) {
    if (!out || out_sz == 0) return false;
    size_t pos = 0;
    for (char ch : in) {
        unsigned char c = static_cast<unsigned char>(ch);
        const char* esc = nullptr;
        char ubuf[7];
        size_t elen = 0;
        switch (c) {
            case '"':  esc = "\\\""; elen = 2; break;
            case '\\': esc = "\\\\"; elen = 2; break;
            case '\b': esc = "\\b";  elen = 2; break;
            case '\f': esc = "\\f";  elen = 2; break;
            case '\n': esc = "\\n";  elen = 2; break;
            case '\r': esc = "\\r";  elen = 2; break;
            case '\t': esc = "\\t";  elen = 2; break;
            default:
                if (c < 0x20) {
                    std::snprintf(ubuf, sizeof(ubuf), "\\u%04x", static_cast<unsigned>(c));
                    esc = ubuf;
                    elen = 6;
                }
                break;
        }
        if (esc) {
            if (pos + elen >= out_sz) {
                out[pos] = '\0';
                return false;
            }
            std::memcpy(out + pos, esc, elen);
            pos += elen;
        } else {
            if (pos + 1 >= out_sz) {
                out[pos] = '\0';
                return false;
            }
            out[pos++] = static_cast<char>(c);
        }
    }
    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return true;
}

bool json_decode_string(std::string_view raw_quoted, char* out, size_t out_sz, size_t* out_len) {
    if (!out || out_sz == 0) return false;
    out[0] = '\0';
    if (out_len) *out_len = 0;
    if (raw_quoted.size() < 2 || raw_quoted.front() != '"' || raw_quoted.back() != '"') {
        return false;
    }
    size_t pos = 0;
    for (size_t i = 1; i + 1 < raw_quoted.size(); ++i) {
        char c = raw_quoted[i];
        if (c == '\\') {
            ++i;
            if (i + 1 >= raw_quoted.size()) return false;
            char esc = raw_quoted[i];
            if (esc == 'u') {
                if (i + 4 >= raw_quoted.size()) return false;
                uint16_t u16 = 0;
                if (!parse_hex4(raw_quoted.data() + i + 1, u16)) return false;
                i += 4;
                uint32_t cp = u16;
                // Handle escaped UTF-16 surrogate pair \uD8xx\uDCxx
                if (cp >= 0xD800 && cp <= 0xDBFF &&
                    i + 6 < raw_quoted.size() &&
                    raw_quoted[i + 1] == '\\' && raw_quoted[i + 2] == 'u') {
                    uint16_t low = 0;
                    if (parse_hex4(raw_quoted.data() + i + 3, low) &&
                        low >= 0xDC00 && low <= 0xDFFF) {
                        cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
                        i += 6;
                    }
                }
                char utf8[4];
                size_t clen = encode_utf8_cp(cp, utf8);
                if (pos + clen >= out_sz) {
                    out[pos] = '\0';
                    return false;
                }
                std::memcpy(out + pos, utf8, clen);
                pos += clen;
                continue;
            }
            char decoded = 0;
            switch (esc) {
                case '"':  decoded = '"';  break;
                case '\\': decoded = '\\'; break;
                case '/':  decoded = '/';  break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                default:   decoded = esc;  break;
            }
            if (pos + 1 >= out_sz) {
                out[pos] = '\0';
                return false;
            }
            out[pos++] = decoded;
        } else {
            if (pos + 1 >= out_sz) {
                out[pos] = '\0';
                return false;
            }
            out[pos++] = c;
        }
    }
    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return true;
}

bool json_find_value(std::string_view json, std::string_view key, std::string_view& raw_val) {
    size_t pos = 0;
    skip_ws(json, pos);
    if (pos >= json.size() || json[pos] != '{') return false;
    ++pos;
    skip_ws(json, pos);
    if (pos < json.size() && json[pos] == '}') return false;

    while (pos < json.size()) {
        skip_ws(json, pos);
        size_t kstart = pos;
        if (!skip_json_string(json, pos)) return false;
        std::string_view raw_key = json.substr(kstart, pos - kstart);

        skip_ws(json, pos);
        if (pos >= json.size() || json[pos] != ':') return false;
        ++pos;
        skip_ws(json, pos);

        size_t vstart = pos;
        if (!skip_json_value(json, pos)) return false;
        std::string_view val = json.substr(vstart, pos - vstart);

        // Compare unescaped key (fast path when no backslash)
        bool matched = false;
        if (raw_key.find('\\') == std::string_view::npos) {
            matched = (raw_key.size() >= 2 &&
                       raw_key.substr(1, raw_key.size() - 2) == key);
        } else {
            char decoded_key[128];
            size_t dlen = 0;
            if (json_decode_string(raw_key, decoded_key, sizeof(decoded_key), &dlen)) {
                matched = (std::string_view(decoded_key, dlen) == key);
            }
        }
        if (matched) {
            raw_val = val;
            return true;
        }

        skip_ws(json, pos);
        if (pos >= json.size()) return false;
        if (json[pos] == '}') return false;
        if (json[pos] != ',') return false;
        ++pos;
    }
    return false;
}

bool json_get_string(std::string_view json, std::string_view key,
                     char* out, size_t out_sz, size_t* out_len) {
    std::string_view raw;
    if (!json_find_value(json, key, raw)) return false;
    return json_decode_string(raw, out, out_sz, out_len);
}

bool json_get_int(std::string_view json, std::string_view key, int64_t& out) {
    std::string_view raw;
    if (!json_find_value(json, key, raw)) return false;
    if (raw.size() >= 2 && raw.front() == '"' && raw.back() == '"') {
        raw = raw.substr(1, raw.size() - 2);
    }
    if (raw.empty()) return false;
    size_t i = 0;
    bool neg = false;
    if (raw[i] == '-') {
        neg = true;
        ++i;
    } else if (raw[i] == '+') {
        ++i;
    }
    if (i >= raw.size()) return false;
    uint64_t acc = 0;
    for (; i < raw.size(); ++i) {
        if (raw[i] < '0' || raw[i] > '9') return false;
        if (acc > 922337203685477580ULL) return false;
        acc = acc * 10ULL + static_cast<uint64_t>(raw[i] - '0');
    }
    out = neg ? -static_cast<int64_t>(acc) : static_cast<int64_t>(acc);
    return true;
}

bool json_get_bool(std::string_view json, std::string_view key, bool& out) {
    std::string_view raw;
    if (!json_find_value(json, key, raw)) return false;
    if (raw == "true") {
        out = true;
        return true;
    }
    if (raw == "false") {
        out = false;
        return true;
    }
    return false;
}

bool json_for_each_object_in_array(std::string_view json, std::string_view array_key,
                                   bool (*cb)(std::string_view obj_json, void* ctx),
                                   void* ctx) {
    if (!cb) return false;
    std::string_view arr;
    if (!json_find_value(json, array_key, arr)) return false;
    if (arr.size() < 2 || arr.front() != '[' || arr.back() != ']') return false;

    size_t pos = 1;
    skip_ws(arr, pos);
    if (pos < arr.size() && arr[pos] == ']') return true;

    while (pos < arr.size()) {
        skip_ws(arr, pos);
        size_t estart = pos;
        if (!skip_json_value(arr, pos)) return false;
        std::string_view elem = arr.substr(estart, pos - estart);
        if (!elem.empty() && elem.front() == '{') {
            if (!cb(elem, ctx)) break;
        }
        skip_ws(arr, pos);
        if (pos >= arr.size()) return false;
        if (arr[pos] == ']') return true;
        if (arr[pos] != ',') return false;
        ++pos;
    }
    return false;
}

bool http_parse_response_headers(std::string_view raw, HttpHeaderView& out) {
    out = HttpHeaderView{};

    size_t pos_crlf = raw.find("\r\n\r\n");
    size_t pos_lf = raw.find("\n\n");

    size_t hdr_end = std::string_view::npos;
    size_t sep_len = 0;
    if (pos_crlf != std::string_view::npos &&
        (pos_lf == std::string_view::npos || pos_crlf < pos_lf)) {
        hdr_end = pos_crlf;
        sep_len = 4;
    } else if (pos_lf != std::string_view::npos) {
        hdr_end = pos_lf;
        sep_len = 2;
    } else {
        return false;
    }

    out.body_offset = hdr_end + sep_len;
    std::string_view hdrs = raw.substr(0, hdr_end);

    // Parse status line: HTTP/1.x NNN ...
    size_t nl = hdrs.find('\n');
    std::string_view status_line =
        (nl == std::string_view::npos) ? hdrs : hdrs.substr(0, nl);
    if (!status_line.empty() && status_line.back() == '\r') {
        status_line.remove_suffix(1);
    }
    if (status_line.size() < 12 || status_line.substr(0, 5) != "HTTP/") {
        return false;
    }
    size_t sp = status_line.find(' ');
    if (sp == std::string_view::npos) return false;
    while (sp < status_line.size() && status_line[sp] == ' ') ++sp;
    if (sp + 3 > status_line.size()) return false;
    uint64_t code = 0;
    if (!parse_decimal_u64(status_line.substr(sp, 3), code) || code < 100 || code > 599) {
        return false;
    }
    out.status_code = static_cast<int>(code);

    if (nl == std::string_view::npos) return true;
    size_t cur = nl + 1;
    while (cur < hdrs.size()) {
        size_t next_nl = hdrs.find('\n', cur);
        std::string_view line = (next_nl == std::string_view::npos)
                                    ? hdrs.substr(cur)
                                    : hdrs.substr(cur, next_nl - cur);
        cur = (next_nl == std::string_view::npos) ? hdrs.size() : next_nl + 1;

        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;

        std::string_view name = trim_ows(line.substr(0, colon));
        std::string_view val = trim_ows(line.substr(colon + 1));

        if (equals_ci_sv(name, "Content-Length")) {
            uint64_t cl = 0;
            if (parse_decimal_u64(val, cl)) {
                out.has_content_length = true;
                out.content_length = static_cast<size_t>(cl);
            }
        } else if (equals_ci_sv(name, "Transfer-Encoding")) {
            if (contains_ci_sv(val, "chunked")) {
                out.is_chunked = true;
            }
        } else if (equals_ci_sv(name, "Retry-After")) {
            uint64_t ra = 0;
            if (parse_decimal_u64(val, ra) && ra <= 86400ULL) {
                out.retry_after_sec = static_cast<uint32_t>(ra);
            }
        }
    }

    return true;
}

bool http_decode_chunked(std::string_view encoded, char* out, size_t out_sz, size_t* out_len) {
    if (!out || out_sz == 0) return false;
    out[0] = '\0';
    if (out_len) *out_len = 0;

    size_t pos = 0;
    size_t out_pos = 0;

    while (pos < encoded.size()) {
        size_t line_end = encoded.find('\n', pos);
        if (line_end == std::string_view::npos) return false;
        std::string_view sz_line = encoded.substr(pos, line_end - pos);
        pos = line_end + 1;
        if (!sz_line.empty() && sz_line.back() == '\r') sz_line.remove_suffix(1);

        // Strip optional ";chunk-ext"
        size_t semi = sz_line.find(';');
        if (semi != std::string_view::npos) sz_line = sz_line.substr(0, semi);
        sz_line = trim_ows(sz_line);
        if (sz_line.empty()) return false;

        size_t chunk_sz = 0;
        for (char c : sz_line) {
            int nib = hex_nibble(c);
            if (nib < 0) return false;
            if (chunk_sz > (out_sz >> 4)) return false;
            chunk_sz = (chunk_sz << 4) | static_cast<size_t>(nib);
        }

        if (chunk_sz == 0) {
            // Skip optional trailers until blank line (or accept clean EOF after "0\r\n")
            out[out_pos] = '\0';
            if (out_len) *out_len = out_pos;
            return true;
        }

        if (pos + chunk_sz > encoded.size()) return false;
        if (out_pos + chunk_sz >= out_sz) return false;

        std::memcpy(out + out_pos, encoded.data() + pos, chunk_sz);
        out_pos += chunk_sz;
        pos += chunk_sz;

        // Expect CRLF (or LF) after chunk data
        if (pos < encoded.size() && encoded[pos] == '\r') ++pos;
        if (pos >= encoded.size() || encoded[pos] != '\n') return false;
        ++pos;
    }

    // Missing terminating 0-size chunk
    return false;
}

}  // namespace smsfwd
