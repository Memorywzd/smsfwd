#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
#include <type_traits>

#include "core/config.hpp"
#include "core/fixed_str.hpp"
#include "core/state_file.hpp"
#include "core/types.hpp"
#include "modem/modem_interface.hpp"
#include "notify/notifier.hpp"

namespace smsfwd {

enum class AuthState : uint8_t {
    LoggedOut = 0,
    LoggedIn = 1,
    LockedWaiting = 2,
    AuthFailed = 3,
};

struct PipelineHooks {
    DbStat (*stat_db)(void* ctx) = nullptr;
    void (*format_time)(FixedStr<32>& out, void* ctx) = nullptr;
    void (*on_push_failure)(uint64_t now_ms, void* ctx) = nullptr;
    void (*on_after_delete)(void* ctx) = nullptr;
    void* ctx = nullptr;
};

struct PendingSmsItem {
    bool active = false;
    SmsMessage sms{};
    uint32_t content_len = 0;
    uint64_t first_seen_ms = 0;
    uint64_t last_change_ms = 0;
    bool debounce_done = false;

    ChannelState tg_state = ChannelState::Disabled;
    ChannelState qq_state = ChannelState::Disabled;
    uint8_t tg_retries = 0;
    uint8_t qq_retries = 0;
    uint64_t tg_first_fail_ms = 0;
    uint64_t qq_first_fail_ms = 0;
    uint64_t tg_next_retry_ms = 0;
    uint64_t qq_next_retry_ms = 0;

    bool marked_read = false;
    uint8_t mark_read_retries = 0;
    uint64_t mark_read_next_retry_ms = 0;
    bool stalled_logged = false;
};

// Pure-logic SMS forwarding state machine (fully testable on PC host with mocks).
class SmsPipeline {
public:
    SmsPipeline(const Config& cfg,
                ModemInterface& modem,
                Notifier* tg,
                Notifier* qq,
                const char* state_file_path,
                PipelineHooks hooks = PipelineHooks{});

    // Startup Step 2: local modem login, cellular check, send baseline, startup cleanup.
    void init_modem(uint64_t now_ms);

    // Startup Step 5a: load /tmp/smsfwd_state snapshot for cross-restart dedup.
    void load_state_snapshot();

    // Startup Step 5b: send [设备上线] (or [认证故障] if in AuthFailed).
    void send_boot_notification(uint64_t now_ms);

    // Triggered when WifiManager recovers from OFFLINE -> ONLINE.
    void on_network_recovered(uint64_t now_ms, uint64_t offline_duration_sec);

    // Periodic 1s event tick.
    void tick(uint64_t now_ms, bool network_online);

    // Inspection helpers (for unit tests and diagnostics).
    AuthState auth_state() const { return auth_state_; }
    size_t pending_count() const;
    const PendingSmsItem* find_pending_by_id(std::string_view id) const;
    bool tg_faulted() const { return tg_ch_.faulted; }
    bool qq_faulted() const { return qq_ch_.faulted; }
    bool all_enabled_channels_faulted() const;
    bool has_channel_degradation(uint64_t now_ms) const;

private:
    struct ChannelRuntime {
        bool faulted = false;
        bool fault_alert_sent = false;
        uint64_t last_send_ms = 0;
        uint64_t paused_until_ms = 0;
    };

    bool attempt_login(uint64_t now_ms);
    void on_auth_expired(uint64_t now_ms);
    void poll_unread_sms(uint64_t now_ms);
    void ingest_unread_sms(const SmsMessage& msg, uint64_t now_ms);
    void process_queue(uint64_t now_ms, bool network_online);
    void deliver_channel(PendingSmsItem& item, bool is_tg, uint64_t now_ms);
    void run_patrol(uint64_t now_ms, bool network_online);
    void run_cleanup_check(uint64_t now_ms, bool network_online);
    void persist_state();

    bool send_alert_to_healthy(std::string_view text, uint64_t now_ms,
                               bool allow_tg, bool allow_qq);
    void send_channel_fault_alert(const char* failed_ch_name,
                                  std::string_view err_desc,
                                  bool failed_is_tg,
                                  uint64_t now_ms);
    void send_auth_fault_alert_if_needed(uint64_t now_ms);
    void send_storage_alert(int used, int total, int forced_deleted,
                            bool allow_tg, bool allow_qq, uint64_t now_ms);
    void send_outbox_alert(int old_cnt, int new_cnt, uint64_t now_ms);

    void format_sms_text(const SmsMessage& sms, char* out, size_t out_sz) const;
    bool is_channel_enabled(bool is_tg) const;
    Notifier* get_notifier(bool is_tg) const;
    ChannelRuntime& get_channel_rt(bool is_tg);
    int find_slot_by_id(std::string_view id) const;
    int find_free_slot() const;
    PendingSmsItem& slot_at(size_t idx) {
        return *reinterpret_cast<PendingSmsItem*>(queue_raw_[idx]);
    }
    const PendingSmsItem& slot_at(size_t idx) const {
        return *reinterpret_cast<const PendingSmsItem*>(queue_raw_[idx]);
    }
    uint64_t compute_retry_delay_ms(uint8_t retries, uint64_t first_fail_ms, uint64_t now_ms) const;

    const Config& cfg_;
    ModemInterface& modem_;
    Notifier* tg_ = nullptr;
    Notifier* qq_ = nullptr;
    FixedStr<128> state_path_;
    PipelineHooks hooks_{};

    AuthState auth_state_ = AuthState::LoggedOut;
    FixedStr<16> auth_err_code_;
    bool pending_auth_alert_ = false;
    bool lock_retry_pending_ = false;
    uint8_t login_retries_ = 0;
    uint64_t next_login_retry_ms_ = 0;

    ModemStatus cached_status_{};
    SmsCapacity cached_cap_{};
    bool has_send_baseline_ = false;
    int baseline_send_total_ = 0;

    DbStat last_db_stat_{};
    uint64_t last_poll_ms_ = 0;
    uint64_t last_patrol_ms_ = 0;
    uint64_t last_no_cleanable_alert_ms_ = 0;

    ChannelRuntime tg_ch_{};
    ChannelRuntime qq_ch_{};

    StateSnapshot loaded_snapshot_{};
    bool slot_active_[kMaxPendingSms]{};
    // Untouched slots stay in zero-page .bss (saves ~64 KB physical VmRSS under normal load).
    alignas(PendingSmsItem) unsigned char queue_raw_[kMaxPendingSms][sizeof(PendingSmsItem)];
};

static_assert(std::is_trivially_destructible_v<PendingSmsItem>,
              "PendingSmsItem must remain trivially destructible");

}  // namespace smsfwd
