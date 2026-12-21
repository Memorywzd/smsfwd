#include "logger.hpp"

#include <cstdio>
#include <cstring>
#include <ctime>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

namespace smsfwd {

uint64_t monotonic_ms() {
#ifdef _WIN32
    return static_cast<uint64_t>(GetTickCount64());
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec / 1000000L);
#endif
}

namespace {

const char* level_str(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::Debug: return "DBG";
        case LogLevel::Info:  return "INF";
        case LogLevel::Warn:  return "WRN";
        case LogLevel::Error: return "ERR";
    }
    return "INF";
}

void format_timestamp(UtcTimeFn utc_fn, char* out, size_t out_sz) {
    uint64_t utc = utc_fn ? utc_fn() : 0;
    if (utc > 1700000000ULL) {
        // Format in CST (UTC+8)
        time_t t_cst = static_cast<time_t>(utc + 8ULL * 3600ULL);
        struct tm tm_val;
#ifdef _WIN32
        gmtime_s(&tm_val, &t_cst);
#else
        gmtime_r(&t_cst, &tm_val);
#endif
        std::snprintf(out, out_sz, "%04d-%02d-%02d %02d:%02d:%02d",
                      tm_val.tm_year + 1900, tm_val.tm_mon + 1, tm_val.tm_mday,
                      tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec);
    } else {
        uint64_t ms = monotonic_ms();
        std::snprintf(out, out_sz, "+%llu.%03llus",
                      static_cast<unsigned long long>(ms / 1000ULL),
                      static_cast<unsigned long long>(ms % 1000ULL));
    }
}

}  // namespace

Logger& Logger::instance() {
    static Logger inst;
    return inst;
}

void Logger::init(const char* file_path, bool mirror_stderr,
                  size_t max_bytes, LogLevel min_level) {
    path_.assign(file_path ? file_path : "");
    mirror_stderr_ = mirror_stderr;
    max_bytes_ = (max_bytes >= 1024 && max_bytes <= kLogMaxBytes) ? max_bytes : kLogMaxBytes;
    min_level_ = min_level;
}

void Logger::set_utc_time_fn(UtcTimeFn fn) {
    utc_fn_ = fn;
}

void Logger::set_min_level(LogLevel min_level) {
    min_level_ = min_level;
}

void Logger::log(LogLevel lvl, const char* tag, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vlog(lvl, tag, fmt, ap);
    va_end(ap);
}

void Logger::vlog(LogLevel lvl, const char* tag, const char* fmt, va_list ap) {
    if (static_cast<uint8_t>(lvl) < static_cast<uint8_t>(min_level_)) {
        return;
    }

    char ts[32];
    format_timestamp(utc_fn_, ts, sizeof(ts));

    char msg[512];
    int mlen = std::vsnprintf(msg, sizeof(msg), fmt, ap);
    if (mlen < 0) {
        msg[0] = '\0';
    } else if (static_cast<size_t>(mlen) >= sizeof(msg)) {
        msg[sizeof(msg) - 1] = '\0';
    }
    // Strip trailing newlines to keep one line per log record
    size_t len = std::strlen(msg);
    while (len > 0 && (msg[len - 1] == '\n' || msg[len - 1] == '\r')) {
        msg[--len] = '\0';
    }

    char line[640];
    int llen = std::snprintf(line, sizeof(line), "[%s] [%s] [%s] %s\n",
                             ts, level_str(lvl), tag ? tag : "app", msg);
    if (llen <= 0) return;
    size_t out_len = (static_cast<size_t>(llen) >= sizeof(line))
                         ? (sizeof(line) - 1)
                         : static_cast<size_t>(llen);
    line[out_len] = '\0';
    if (out_len > 0 && line[out_len - 1] != '\n') {
        line[out_len - 1] = '\n';
    }

    if (mirror_stderr_) {
        std::fwrite(line, 1, out_len, stderr);
        std::fflush(stderr);
    }
    if (!path_.empty()) {
        write_line_bounded(line, out_len);
    }
}

void Logger::write_line_bounded(const char* line, size_t len) {
    // Keep /tmp/smsfwd.log strictly <= max_bytes_ (default 64 KB) with NO secondary backup file
    // and ZERO large static BSS buffer, because /tmp on ZX297520V3 is unswappable ramfs.
    std::FILE* f = std::fopen(path_.c_str(), "r+b");
    if (f) {
        size_t cur_size = 0;
        if (std::fseek(f, 0, SEEK_END) == 0) {
            long sz = std::ftell(f);
            if (sz > 0) cur_size = static_cast<size_t>(sz);
        }
        if (cur_size + len > max_bytes_) {
            // Compact in-place: keep newest half of the file aligned to next '\n' using a 2 KB stack chunk.
            size_t keep_target = max_bytes_ / 2;
            if (keep_target + len > max_bytes_) {
                keep_target = (max_bytes_ > len) ? (max_bytes_ - len) : 0;
            }
            size_t src_off = (cur_size > keep_target) ? (cur_size - keep_target) : 0;
            if (src_off > 0 && std::fseek(f, static_cast<long>(src_off), SEEK_SET) == 0) {
                int ch = 0;
                while (src_off < cur_size && (ch = std::fgetc(f)) != EOF) {
                    ++src_off;
                    if (ch == '\n') break;
                }
            }

            char chunk[2048];
            size_t dst_off = 0;
            while (src_off < cur_size) {
                size_t to_read = cur_size - src_off;
                if (to_read > sizeof(chunk)) to_read = sizeof(chunk);
                if (std::fseek(f, static_cast<long>(src_off), SEEK_SET) != 0) break;
                size_t rd = std::fread(chunk, 1, to_read, f);
                if (rd == 0) break;
                if (std::fseek(f, static_cast<long>(dst_off), SEEK_SET) != 0) break;
                std::fwrite(chunk, 1, rd, f);
                src_off += rd;
                dst_off += rd;
            }
            std::fseek(f, static_cast<long>(dst_off), SEEK_SET);
            std::fwrite(line, 1, len, f);
            std::fflush(f);
            size_t final_len = dst_off + len;
#ifdef _WIN32
            ::_chsize_s(::_fileno(f), static_cast<__int64>(final_len));
#else
            int tr = ::ftruncate(::fileno(f), static_cast<off_t>(final_len));
            (void)tr;
#endif
            std::fclose(f);
            return;
        }
        std::fwrite(line, 1, len, f);
        std::fclose(f);
        return;
    }

    std::FILE* af = std::fopen(path_.c_str(), "ab");
    if (af) {
        std::fwrite(line, 1, len, af);
        std::fclose(af);
    }
}

void log_debug(const char* tag, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    Logger::instance().vlog(LogLevel::Debug, tag, fmt, ap);
    va_end(ap);
}

void log_info(const char* tag, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    Logger::instance().vlog(LogLevel::Info, tag, fmt, ap);
    va_end(ap);
}

void log_warn(const char* tag, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    Logger::instance().vlog(LogLevel::Warn, tag, fmt, ap);
    va_end(ap);
}

void log_error(const char* tag, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    Logger::instance().vlog(LogLevel::Error, tag, fmt, ap);
    va_end(ap);
}

}  // namespace smsfwd
