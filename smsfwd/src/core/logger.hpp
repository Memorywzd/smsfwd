#pragma once

#include <cstdarg>
#include <cstddef>
#include <cstdint>

#include "fixed_str.hpp"
#include "types.hpp"

namespace smsfwd {

enum class LogLevel : uint8_t {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
};

using UtcTimeFn = uint64_t (*)();

class Logger {
public:
    static Logger& instance();

    void init(const char* file_path, bool mirror_stderr,
              size_t max_bytes = kLogMaxBytes, LogLevel min_level = LogLevel::Info);
    void set_utc_time_fn(UtcTimeFn fn);
    void set_min_level(LogLevel min_level);

    void log(LogLevel lvl, const char* tag, const char* fmt, ...);
    void vlog(LogLevel lvl, const char* tag, const char* fmt, va_list ap);

private:
    Logger() = default;
    void write_line_bounded(const char* line, size_t len);

    FixedStr<128> path_;
    bool mirror_stderr_ = false;
    size_t max_bytes_ = kLogMaxBytes;
    LogLevel min_level_ = LogLevel::Info;
    UtcTimeFn utc_fn_ = nullptr;
};

void log_debug(const char* tag, const char* fmt, ...);
void log_info(const char* tag, const char* fmt, ...);
void log_warn(const char* tag, const char* fmt, ...);
void log_error(const char* tag, const char* fmt, ...);

}  // namespace smsfwd
