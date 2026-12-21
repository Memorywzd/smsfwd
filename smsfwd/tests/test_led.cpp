#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>

#ifdef _WIN32
#include <direct.h>
#define MKDIR_ONE(p) ::_mkdir(p)
#define RMDIR_ONE(p) ::_rmdir(p)
#else
#include <unistd.h>
#define MKDIR_ONE(p) ::mkdir(p, 0755)
#define RMDIR_ONE(p) ::rmdir(p)
#endif

#include "app/led_controller.hpp"
#include "core/logger.hpp"

namespace {

int g_fails = 0;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            ++g_fails;                                                                   \
        }                                                                                \
    } while (0)

void write_file(const std::string& p, const char* content) {
    std::FILE* f = std::fopen(p.c_str(), "wb");
    if (f) {
        std::fwrite(content, 1, std::strlen(content), f);
        std::fclose(f);
    }
}

std::string read_file(const std::string& p) {
    std::FILE* f = std::fopen(p.c_str(), "rb");
    if (!f) return {};
    char buf[128] = {};
    size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
    std::fclose(f);
    return std::string(buf, n);
}

void test_led_mode_priority() {
    using smsfwd::LedHealthInput;
    using smsfwd::LedMode;
    using smsfwd::compute_led_mode;

    // 1. Healthy -> Off (pure factory blue/red cellular LED)
    LedHealthInput in{};
    in.wifi_online = true;
    CHECK(compute_led_mode(in) == LedMode::Off);

    // 2. Partial degradation / retry / lockout wait -> SolidOn
    {
        LedHealthInput d = in;
        d.any_channel_degraded = true;
        CHECK(compute_led_mode(d) == LedMode::SolidOn);
    }
    {
        LedHealthInput d = in;
        d.auth_locked_waiting = true;
        CHECK(compute_led_mode(d) == LedMode::SolidOn);
    }

    // 3. STA offline or upstream DNS unreachable -> SlowBlink (overrides SolidOn)
    {
        LedHealthInput d = in;
        d.wifi_online = false;
        d.any_channel_degraded = true;
        CHECK(compute_led_mode(d) == LedMode::SlowBlink);
    }
    {
        LedHealthInput d = in;
        d.wifi_upstream_degraded = true;
        d.any_channel_degraded = true;
        CHECK(compute_led_mode(d) == LedMode::SlowBlink);
    }

    // 4. Critical faults -> FastBlink (highest priority, overrides SlowBlink & SolidOn)
    {
        LedHealthInput d = in;
        d.wifi_online = false;
        d.auth_failed = true;
        CHECK(compute_led_mode(d) == LedMode::FastBlink);
    }
    {
        LedHealthInput d = in;
        d.all_channels_faulted = true;
        CHECK(compute_led_mode(d) == LedMode::FastBlink);
    }
    {
        LedHealthInput d = in;
        d.wifi_online = false;
        d.wifi_hw_missing = true;
        CHECK(compute_led_mode(d) == LedMode::FastBlink);
    }
}

void test_led_sysfs_io_and_drift_recovery() {
    const std::string dir = "test_mock_wifi_led_tmp";
    const std::string f_trig = dir + "/trigger";
    const std::string f_bright = dir + "/brightness";
    const std::string f_on = dir + "/delay_on";
    const std::string f_off = dir + "/delay_off";

    MKDIR_ONE(dir.c_str());
    write_file(f_trig, "[none] mmc0 mmc1 timer rfkill0 \n");
    write_file(f_bright, "1\n");
    write_file(f_on, "500\n");
    write_file(f_off, "500\n");

    smsfwd::LedController ctrl(dir.c_str());

    // Initial transition -> Off
    ctrl.sync(smsfwd::LedMode::Off, 1000);
    CHECK(ctrl.has_applied());
    CHECK(ctrl.current_mode() == smsfwd::LedMode::Off);
    CHECK(ctrl.write_count() == 1);
    CHECK(read_file(f_trig) == "none");
    CHECK(read_file(f_bright) == "0");

    // Steady-state calls must NOT trigger extra writes
    ctrl.sync(smsfwd::LedMode::Off, 2000);
    ctrl.sync(smsfwd::LedMode::Off, 6000);  // Triggers 5s read-only check -> matches -> 0 writes!
    CHECK(ctrl.write_count() == 1);

    // Simulate Linux sysfs format matching ("[none]" with brightness=0) -> still 0 writes!
    write_file(f_trig, "[none] mmc0 mmc1 timer rfkill0 \n");
    write_file(f_bright, "0\n");
    ctrl.sync(smsfwd::LedMode::Off, 12000);
    CHECK(ctrl.write_count() == 1);

    // Simulate zte_mifi trailing 3s timer overwrite: brightness flipped back to 1!
    write_file(f_bright, "1\n");
    ctrl.sync(smsfwd::LedMode::Off, 14000);  // Before 5s interval -> not yet checked
    CHECK(ctrl.write_count() == 1);
    ctrl.sync(smsfwd::LedMode::Off, 17000);  // At 5s check -> detects drift and restores Off!
    CHECK(ctrl.write_count() == 2);
    CHECK(read_file(f_bright) == "0");

    // Force-verify catches immediate drift (e.g., after forbidden zone recovery)
    write_file(f_bright, "1\n");
    ctrl.sync(smsfwd::LedMode::Off, 17500, /*force_verify=*/true);
    CHECK(ctrl.write_count() == 3);
    CHECK(read_file(f_bright) == "0");

    // Transition -> SlowBlink (500ms / 1500ms)
    ctrl.sync(smsfwd::LedMode::SlowBlink, 18000);
    CHECK(ctrl.write_count() == 4);
    CHECK(read_file(f_trig) == "timer");
    CHECK(read_file(f_on) == "500");
    CHECK(read_file(f_off) == "1500");

    // Linux sysfs bracketed [timer] format matches SlowBlink with 0 extra writes
    write_file(f_trig, "none mmc0 mmc1 [timer] rfkill0 \n");
    write_file(f_on, "500\n");
    write_file(f_off, "1500\n");
    ctrl.sync(smsfwd::LedMode::SlowBlink, 24000);
    CHECK(ctrl.write_count() == 4);

    // External drift while SlowBlink (e.g., zte_mifi changed delay_off to 1600) -> restored
    write_file(f_off, "1600\n");
    ctrl.sync(smsfwd::LedMode::SlowBlink, 30000);
    CHECK(ctrl.write_count() == 5);
    CHECK(read_file(f_on) == "500");
    CHECK(read_file(f_off) == "1500");

    // Transition -> SolidOn
    ctrl.sync(smsfwd::LedMode::SolidOn, 31000);
    CHECK(ctrl.write_count() == 6);
    CHECK(read_file(f_trig) == "none");
    CHECK(read_file(f_bright) == "1");

    // Transition -> FastBlink (100ms / 100ms)
    ctrl.sync(smsfwd::LedMode::FastBlink, 32000);
    CHECK(ctrl.write_count() == 7);
    CHECK(read_file(f_trig) == "timer");
    CHECK(read_file(f_on) == "100");
    CHECK(read_file(f_off) == "100");

    std::remove(f_trig.c_str());
    std::remove(f_bright.c_str());
    std::remove(f_on.c_str());
    std::remove(f_off.c_str());
    RMDIR_ONE(dir.c_str());
}

}  // namespace

int main() {
    smsfwd::Logger::instance().init(nullptr, false, smsfwd::kLogMaxBytes, smsfwd::LogLevel::Error);

    test_led_mode_priority();
    test_led_sysfs_io_and_drift_recovery();

    if (g_fails == 0) {
        std::printf("test_led: ALL PASSED\n");
        return 0;
    }
    std::fprintf(stderr, "test_led: %d FAILURE(S)\n", g_fails);
    return 1;
}
