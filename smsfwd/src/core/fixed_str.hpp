#pragma once

#include <cctype>
#include <cstdarg>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <string_view>

namespace smsfwd {

// Zero-heap, always NUL-terminated fixed-capacity string.
template <size_t N>
class FixedStr {
public:
    static constexpr size_t kCapacity = N;

    FixedStr() : len_(0) { buf_[0] = '\0'; }

    explicit FixedStr(const char* s) : len_(0) {
        buf_[0] = '\0';
        if (s) assign(s);
    }

    explicit FixedStr(std::string_view sv) : len_(0) {
        buf_[0] = '\0';
        assign(sv);
    }

    void clear() {
        len_ = 0;
        buf_[0] = '\0';
    }

    bool assign(const char* s) {
        if (!s) {
            clear();
            return true;
        }
        return assign(std::string_view(s));
    }

    bool assign(const char* s, size_t n) {
        if (!s) {
            clear();
            return n == 0;
        }
        return assign(std::string_view(s, n));
    }

    bool assign(std::string_view sv) {
        bool fit = (sv.size() <= N);
        size_t copy_len = fit ? sv.size() : N;
        if (copy_len > 0) {
            std::memcpy(buf_, sv.data(), copy_len);
        }
        len_ = copy_len;
        buf_[len_] = '\0';
        return fit;
    }

    bool append(char c) {
        if (len_ >= N) return false;
        buf_[len_++] = c;
        buf_[len_] = '\0';
        return true;
    }

    bool append(const char* s) {
        if (!s) return true;
        return append(std::string_view(s));
    }

    bool append(const char* s, size_t n) {
        if (!s || n == 0) return true;
        return append(std::string_view(s, n));
    }

    bool append(std::string_view sv) {
        if (sv.empty()) return true;
        size_t avail = N - len_;
        bool fit = (sv.size() <= avail);
        size_t copy_len = fit ? sv.size() : avail;
        if (copy_len > 0) {
            std::memcpy(buf_ + len_, sv.data(), copy_len);
            len_ += copy_len;
            buf_[len_] = '\0';
        }
        return fit;
    }

    bool append_fmt(const char* fmt, ...) {
        if (len_ >= N) return false;
        size_t avail = N - len_ + 1;
        va_list ap;
        va_start(ap, fmt);
        int written = std::vsnprintf(buf_ + len_, avail, fmt, ap);
        va_end(ap);
        if (written < 0) {
            buf_[len_] = '\0';
            return false;
        }
        if (static_cast<size_t>(written) >= avail) {
            len_ = N;
            buf_[len_] = '\0';
            return false;
        }
        len_ += static_cast<size_t>(written);
        return true;
    }

    bool set_fmt(const char* fmt, ...) {
        clear();
        va_list ap;
        va_start(ap, fmt);
        int written = std::vsnprintf(buf_, N + 1, fmt, ap);
        va_end(ap);
        if (written < 0) {
            clear();
            return false;
        }
        if (static_cast<size_t>(written) > N) {
            len_ = N;
            buf_[len_] = '\0';
            return false;
        }
        len_ = static_cast<size_t>(written);
        return true;
    }

    void trim_ascii() {
        size_t start = 0;
        while (start < len_ && is_ascii_space(buf_[start])) {
            ++start;
        }
        size_t end = len_;
        while (end > start && is_ascii_space(buf_[end - 1])) {
            --end;
        }
        size_t new_len = end - start;
        if (start > 0 && new_len > 0) {
            std::memmove(buf_, buf_ + start, new_len);
        }
        len_ = new_len;
        buf_[len_] = '\0';
    }

    const char* c_str() const { return buf_; }
    char* data() { return buf_; }
    const char* data() const { return buf_; }
    size_t size() const { return len_; }
    bool empty() const { return len_ == 0; }
    static constexpr size_t capacity() { return N; }
    bool full() const { return len_ >= N; }
    std::string_view view() const { return std::string_view(buf_, len_); }

    bool equals(std::string_view sv) const { return view() == sv; }

    bool equals_ci(std::string_view sv) const {
        if (len_ != sv.size()) return false;
        for (size_t i = 0; i < len_; ++i) {
            unsigned char a = static_cast<unsigned char>(buf_[i]);
            unsigned char b = static_cast<unsigned char>(sv[i]);
            if (std::tolower(a) != std::tolower(b)) return false;
        }
        return true;
    }

    bool starts_with(std::string_view prefix) const {
        return len_ >= prefix.size() &&
               std::memcmp(buf_, prefix.data(), prefix.size()) == 0;
    }

    bool contains(std::string_view needle) const {
        return view().find(needle) != std::string_view::npos;
    }

    template <size_t M>
    bool operator==(const FixedStr<M>& rhs) const {
        return view() == rhs.view();
    }

    template <size_t M>
    bool operator!=(const FixedStr<M>& rhs) const {
        return view() != rhs.view();
    }

    bool operator==(const char* rhs) const {
        return rhs ? (view() == std::string_view(rhs)) : false;
    }

    bool operator!=(const char* rhs) const { return !(*this == rhs); }

private:
    static bool is_ascii_space(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    char buf_[N + 1];
    size_t len_;
};

}  // namespace smsfwd
