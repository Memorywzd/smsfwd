#include "sms_pipeline.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "core/logger.hpp"

namespace smsfwd {

namespace {

constexpr uint32_t kChannelBackoffSec[5] = {5, 15, 30, 60, 120};
constexpr uint32_t kLoginBackoffSec[4] = {5, 15, 30, 60};
constexpr uint32_t kMarkReadBackoffSec[3] = {5, 15, 30};
constexpr uint64_t kLockWaitMs = 330000ULL;           // 330s > 300s firmware lockout (Design §4.2)
constexpr uint64_t kPatrolIntervalMs = 60000ULL;      // 60s patrol (Design §4.3 / §4.4)
constexpr uint64_t kNoCleanableCooldownMs = 600000ULL;

int64_t parse_id_num(std::string_view id) {
    int64_t v = 0;
    for (char c : id) {
        if (c < '0' || c > '9') return -1;
        v = v * 10 + (c - '0');
    }
    return id.empty() ? -1 : v;
}

}  // namespace

SmsPipeline::SmsPipeline(const Config& cfg,
                         ModemInterface& modem,
                         Notifier* tg,
                         Notifier* qq,
                         const char* state_file_path,
                         PipelineHooks hooks)
    : cfg_(cfg),
      modem_(modem),
      tg_(tg),
      qq_(qq),
      hooks_(hooks) {
    if (state_file_path) {
        state_path_.assign(state_file_path);
    }
}

bool SmsPipeline::is_channel_enabled(bool is_tg) const {
    Notifier* n = get_notifier(is_tg);
    return n != nullptr && n->enabled();
}

Notifier* SmsPipeline::get_notifier(bool is_tg) const {
    return is_tg ? tg_ : qq_;
}

SmsPipeline::ChannelRuntime& SmsPipeline::get_channel_rt(bool is_tg) {
    return is_tg ? tg_ch_ : qq_ch_;
}

size_t SmsPipeline::pending_count() const {
    size_t c = 0;
    for (size_t i = 0; i < kMaxPendingSms; ++i) {
        if (slot_active_[i]) ++c;
    }
    return c;
}

const PendingSmsItem* SmsPipeline::find_pending_by_id(std::string_view id) const {
    int idx = find_slot_by_id(id);
    return (idx >= 0) ? &slot_at(static_cast<size_t>(idx)) : nullptr;
}

bool SmsPipeline::all_enabled_channels_faulted() const {
    bool tg_en = is_channel_enabled(true);
    bool qq_en = is_channel_enabled(false);
    if (!tg_en && !qq_en) return true;
    return (!tg_en || tg_ch_.faulted) && (!qq_en || qq_ch_.faulted);
}

bool SmsPipeline::has_channel_degradation(uint64_t now_ms) const {
    if (is_channel_enabled(true) && (tg_ch_.faulted || now_ms < tg_ch_.paused_until_ms)) {
        return true;
    }
    if (is_channel_enabled(false) && (qq_ch_.faulted || now_ms < qq_ch_.paused_until_ms)) {
        return true;
    }
    for (size_t i = 0; i < kMaxPendingSms; ++i) {
        if (!slot_active_[i]) continue;
        const PendingSmsItem& it = slot_at(i);
        if (it.tg_state == ChannelState::Pending &&
            (it.tg_retries > 0 || it.tg_first_fail_ms > 0)) {
            return true;
        }
        if (it.qq_state == ChannelState::Pending &&
            (it.qq_retries > 0 || it.qq_first_fail_ms > 0)) {
            return true;
        }
        if (it.mark_read_retries > 0) {
            return true;
        }
    }
    return false;
}

int SmsPipeline::find_slot_by_id(std::string_view id) const {
    for (size_t i = 0; i < kMaxPendingSms; ++i) {
        if (slot_active_[i] && slot_at(i).sms.id.view() == id) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

int SmsPipeline::find_free_slot() const {
    for (size_t i = 0; i < kMaxPendingSms; ++i) {
        if (!slot_active_[i]) return static_cast<int>(i);
    }
    return -1;
}

uint64_t SmsPipeline::compute_retry_delay_ms(uint8_t retries, uint64_t first_fail_ms,
                                             uint64_t now_ms) const {
    uint64_t slow_after_ms = static_cast<uint64_t>(cfg_.retry_slow_after_sec) * 1000ULL;
    if (first_fail_ms > 0 && now_ms >= first_fail_ms &&
        (now_ms - first_fail_ms) >= slow_after_ms) {
        return static_cast<uint64_t>(cfg_.retry_slow_interval_sec) * 1000ULL;
    }
    uint8_t idx = (retries < 5) ? retries : 4;
    return static_cast<uint64_t>(kChannelBackoffSec[idx]) * 1000ULL;
}

void SmsPipeline::persist_state() {
    if (state_path_.empty()) return;
    StateSnapshot snap;
    for (size_t i = 0; i < kMaxPendingSms; ++i) {
        if (!slot_active_[i] || snap.count >= snap.entries.size()) continue;
        const PendingSmsItem& item = slot_at(i);
        StateEntry& e = snap.entries[snap.count++];
        e.id = item.sms.id;
        e.number = item.sms.number;
        e.date = item.sms.date;
        e.content_len = item.content_len;
        e.tg_state = item.tg_state;
        e.qq_state = item.qq_state;
        e.marked_read = item.marked_read;
    }
    save_state_file(state_path_.c_str(), snap);
}

void SmsPipeline::load_state_snapshot() {
    loaded_snapshot_.clear();
    if (state_path_.empty()) return;
    if (load_state_file(state_path_.c_str(), loaded_snapshot_)) {
        log_info("pipe", "loaded %zu snapshot entries from %s",
                 loaded_snapshot_.count, state_path_.c_str());
    }
}

bool SmsPipeline::attempt_login(uint64_t now_ms) {
    if (auth_state_ == AuthState::AuthFailed) {
        return false;
    }
    if (now_ms < next_login_retry_ms_) {
        return false;
    }

    FixedStr<16> code;
    LoginResult r = modem_.login(code);
    switch (r) {
        case LoginResult::Ok: {
            auth_state_ = AuthState::LoggedIn;
            login_retries_ = 0;
            next_login_retry_ms_ = 0;
            lock_retry_pending_ = false;

            // Verify cellular protection immediately after every login (zero writes in steady state)
            bool had_dev = false;
            bool auth_exp = false;
            modem_.ensure_cellular_disabled(had_dev, auth_exp);
            if (auth_exp) {
                auth_state_ = AuthState::LoggedOut;
                return false;
            }
            modem_.get_status(cached_status_, auth_exp);
            SmsCapacity cap;
            if (modem_.get_sms_capacity(cap, auth_exp)) {
                cached_cap_ = cap;
                if (!has_send_baseline_) {
                    baseline_send_total_ = cap.nv_send_total;
                    has_send_baseline_ = true;
                }
            }
            return true;
        }
        case LoginResult::AuthError:
            // Permanent config error (result="3"/"5"): stop all future login attempts immediately
            auth_state_ = AuthState::AuthFailed;
            auth_err_code_ = code;
            pending_auth_alert_ = true;
            log_error("pipe", "entering AUTH_FAILED (result=%s); halting login retries",
                      auth_err_code_.c_str());
            return false;

        case LoginResult::Locked:
            // Firmware lockout (result="1"): wait 330s and retry once
            auth_state_ = AuthState::LockedWaiting;
            next_login_retry_ms_ = now_ms + kLockWaitMs;
            lock_retry_pending_ = true;
            log_warn("pipe", "modem login locked (result=1); retrying in 330s");
            return false;

        case LoginResult::TransientError: {
            auth_state_ = AuthState::LoggedOut;
            uint8_t idx = (login_retries_ < 4) ? login_retries_ : 3;
            if (login_retries_ < 4) ++login_retries_;
            next_login_retry_ms_ = now_ms + static_cast<uint64_t>(kLoginBackoffSec[idx]) * 1000ULL;
            log_warn("pipe", "modem login transient error; retrying in %us", kLoginBackoffSec[idx]);
            return false;
        }
    }
    return false;
}

void SmsPipeline::on_auth_expired(uint64_t now_ms) {
    if (auth_state_ == AuthState::AuthFailed) return;
    log_info("pipe", "modem session expired; marking LoggedOut for re-login");
    auth_state_ = AuthState::LoggedOut;
    next_login_retry_ms_ = now_ms;
}

void SmsPipeline::init_modem(uint64_t now_ms) {
    last_patrol_ms_ = now_ms;
    last_poll_ms_ = 0;  // Force immediate unread poll on first tick
    if (hooks_.stat_db) {
        last_db_stat_ = hooks_.stat_db(hooks_.ctx);
    }
    if (attempt_login(now_ms)) {
        run_cleanup_check(now_ms, /*network_online=*/false);
    }
}

bool SmsPipeline::send_alert_to_healthy(std::string_view text, uint64_t now_ms,
                                        bool allow_tg, bool allow_qq) {
    bool any_sent = false;
    bool channels[2] = {true, false};
    for (bool is_tg : channels) {
        if (is_tg && !allow_tg) continue;
        if (!is_tg && !allow_qq) continue;
        if (!is_channel_enabled(is_tg)) continue;
        ChannelRuntime& rt = get_channel_rt(is_tg);
        if (rt.faulted || now_ms < rt.paused_until_ms) continue;

        SendOutcome out = get_notifier(is_tg)->send(text);
        rt.last_send_ms = now_ms;
        if (out.status == SendStatus::Ok) {
            any_sent = true;
        } else if (out.status == SendStatus::RateLimited) {
            rt.paused_until_ms = now_ms + static_cast<uint64_t>(out.retry_after_sec) * 1000ULL;
        } else if (out.status == SendStatus::PermanentFail) {
            rt.faulted = true;
            if (!rt.fault_alert_sent) {
                rt.fault_alert_sent = true;
                send_channel_fault_alert(get_notifier(is_tg)->name(), out.detail.view(),
                                         is_tg, now_ms);
            }
        }
    }
    return any_sent;
}

void SmsPipeline::send_auth_fault_alert_if_needed(uint64_t now_ms) {
    if (!pending_auth_alert_) return;
    char msg[512];
    int n = std::snprintf(
        msg, sizeof(msg),
        "[认证故障]\n"
        "设备名称：%s\n"
        "错误：WebUI 登录密码错误 (result=%s)\n"
        "说明：已停止登录重试（防触发固件锁定），请修正 smsfwd.conf 中 webui_password 后重启 smsfwd",
        cfg_.device_name.c_str(),
        auth_err_code_.empty() ? "?" : auth_err_code_.c_str());
    if (n > 0 && static_cast<size_t>(n) < sizeof(msg)) {
        if (send_alert_to_healthy(std::string_view(msg, static_cast<size_t>(n)),
                                  now_ms, true, true)) {
            pending_auth_alert_ = false;
        }
    }
}

void SmsPipeline::send_channel_fault_alert(const char* failed_ch_name,
                                           std::string_view err_desc,
                                           bool failed_is_tg,
                                           uint64_t now_ms) {
    char msg[512];
    int n = std::snprintf(
        msg, sizeof(msg),
        "[渠道故障]\n"
        "设备名称：%s\n"
        "渠道：%s\n"
        "错误：%.*s\n"
        "说明：该渠道已停止重试，修正配置后重启 smsfwd 恢复",
        cfg_.device_name.c_str(),
        failed_ch_name,
        static_cast<int>(err_desc.size()), err_desc.data());
    if (n > 0 && static_cast<size_t>(n) < sizeof(msg)) {
        send_alert_to_healthy(std::string_view(msg, static_cast<size_t>(n)),
                              now_ms, !failed_is_tg, failed_is_tg);
    }
}

void SmsPipeline::send_storage_alert(int used, int total, int forced_deleted,
                                     bool allow_tg, bool allow_qq, uint64_t now_ms) {
    char action[96];
    if (forced_deleted > 0) {
        std::snprintf(action, sizeof(action), "已强制标已读并清理 %d 条", forced_deleted);
    } else {
        std::snprintf(action, sizeof(action), "无可清理短信");
    }
    char msg[512];
    int n = std::snprintf(
        msg, sizeof(msg),
        "[存储告警]\n"
        "设备名称：%s\n"
        "短信容量：%d/%d\n"
        "处理：%s",
        cfg_.device_name.c_str(), used, total, action);
    if (n > 0 && static_cast<size_t>(n) < sizeof(msg)) {
        send_alert_to_healthy(std::string_view(msg, static_cast<size_t>(n)),
                              now_ms, allow_tg, allow_qq);
    }
}

void SmsPipeline::send_outbox_alert(int old_cnt, int new_cnt, uint64_t now_ms) {
    char msg[384];
    int n = std::snprintf(
        msg, sizeof(msg),
        "[发件箱告警]\n"
        "设备名称：%s\n"
        "发件箱计数：%d -> %d",
        cfg_.device_name.c_str(), old_cnt, new_cnt);
    if (n > 0 && static_cast<size_t>(n) < sizeof(msg)) {
        send_alert_to_healthy(std::string_view(msg, static_cast<size_t>(n)),
                              now_ms, true, true);
    }
}

void SmsPipeline::send_boot_notification(uint64_t now_ms) {
    if (auth_state_ == AuthState::AuthFailed) {
        send_auth_fault_alert_if_needed(now_ms);
        return;
    }
    if (!cfg_.notify_on_boot) return;

    if (auth_state_ == AuthState::LoggedIn) {
        bool auth_exp = false;
        ModemStatus st;
        if (modem_.get_status(st, auth_exp)) {
            cached_status_ = st;
        }
        SmsCapacity cap;
        if (modem_.get_sms_capacity(cap, auth_exp)) {
            cached_cap_ = cap;
        }
    }

    FixedStr<32> time_str("unsynced");
    if (hooks_.format_time) {
        hooks_.format_time(time_str, hooks_.ctx);
    }

    char msg[768];
    int n = std::snprintf(
        msg, sizeof(msg),
        "[设备上线]\n"
        "设备名称：%s\n"
        "Wi-Fi IP：%s (%s)\n"
        "运营商：%s / %s / 信号%s格 / RSRP %s\n"
        "蜂窝数据：%s (%s)\n"
        "短信容量：%d/%d\n"
        "校准时间：%s",
        cfg_.device_name.c_str(),
        cfg_.static_ip.c_str(), cfg_.wifi_ssid.c_str(),
        cached_status_.provider.empty() ? "unknown" : cached_status_.provider.c_str(),
        cached_status_.network_type.empty() ? "unknown" : cached_status_.network_type.c_str(),
        cached_status_.signalbar.empty() ? "?" : cached_status_.signalbar.c_str(),
        cached_status_.rsrp.empty() ? "?" : cached_status_.rsrp.c_str(),
        cached_status_.ppp_status.empty() ? "unknown" : cached_status_.ppp_status.c_str(),
        cached_status_.dial_mode.empty() ? "unknown" : cached_status_.dial_mode.c_str(),
        cached_cap_.used(), cached_cap_.nv_total,
        time_str.c_str());

    if (n > 0 && static_cast<size_t>(n) < sizeof(msg)) {
        send_alert_to_healthy(std::string_view(msg, static_cast<size_t>(n)),
                              now_ms, true, true);
    }
}

void SmsPipeline::on_network_recovered(uint64_t now_ms, uint64_t offline_duration_sec) {
    // Allow immediate flush of pending retry queue (still paced by send_min_interval_ms)
    for (size_t i = 0; i < kMaxPendingSms; ++i) {
        if (!slot_active_[i]) continue;
        PendingSmsItem& item = slot_at(i);
        if (item.tg_state == ChannelState::Pending) item.tg_next_retry_ms = now_ms;
        if (item.qq_state == ChannelState::Pending) item.qq_next_retry_ms = now_ms;
    }

    if (auth_state_ == AuthState::AuthFailed) {
        send_auth_fault_alert_if_needed(now_ms);
        return;
    }
    if (!cfg_.notify_on_recovery) return;

    if (auth_state_ == AuthState::LoggedIn) {
        bool auth_exp = false;
        ModemStatus st;
        if (modem_.get_status(st, auth_exp)) {
            cached_status_ = st;
        }
    }

    char msg[640];
    int n = std::snprintf(
        msg, sizeof(msg),
        "[网络恢复]\n"
        "设备名称：%s\n"
        "Wi-Fi IP：%s (%s)\n"
        "断网时长：%llus\n"
        "待补发短信：%zu 条\n"
        "信号状态：%s / 信号%s格 / RSRP %s",
        cfg_.device_name.c_str(),
        cfg_.static_ip.c_str(), cfg_.wifi_ssid.c_str(),
        static_cast<unsigned long long>(offline_duration_sec),
        pending_count(),
        cached_status_.provider.empty() ? "unknown" : cached_status_.provider.c_str(),
        cached_status_.signalbar.empty() ? "?" : cached_status_.signalbar.c_str(),
        cached_status_.rsrp.empty() ? "?" : cached_status_.rsrp.c_str());

    if (n > 0 && static_cast<size_t>(n) < sizeof(msg)) {
        send_alert_to_healthy(std::string_view(msg, static_cast<size_t>(n)),
                              now_ms, true, true);
    }
}

void SmsPipeline::format_sms_text(const SmsMessage& sms, char* out, size_t out_sz) const {
    std::snprintf(out, out_sz,
                  "[收到短信]\n"
                  "接收设备：%s\n"
                  "来自：%s\n"
                  "收到日期：%s\n\n"
                  "%s",
                  cfg_.device_name.c_str(),
                  sms.number.c_str(),
                  sms.date.c_str(),
                  sms.content.c_str());
}

void SmsPipeline::ingest_unread_sms(const SmsMessage& msg, uint64_t now_ms) {
    if (msg.id.empty()) return;
    uint32_t cur_len = msg.effective_content_len();

    // Primary key in memory queue is strictly `id` (Design §4.4 & S1)
    int idx = find_slot_by_id(msg.id.view());
    if (idx >= 0) {
        PendingSmsItem& item = slot_at(static_cast<size_t>(idx));
        if (cur_len > item.content_len) {
            log_info("pipe", "SMS id=%s content grew (%u -> %u), extending debounce",
                     msg.id.c_str(), static_cast<unsigned>(item.content_len),
                     static_cast<unsigned>(cur_len));
            item.sms = msg;
            item.content_len = cur_len;
            item.last_change_ms = now_ms;

            if (item.debounce_done) {
                // Late fragment arrived after delivery started -> re-debounce & re-deliver full body
                item.first_seen_ms = now_ms;
                item.debounce_done = false;
                item.marked_read = false;
                item.stalled_logged = false;
                if (is_channel_enabled(true)) {
                    item.tg_state = tg_ch_.faulted ? ChannelState::Failed : ChannelState::Pending;
                    item.tg_retries = 0;
                    item.tg_first_fail_ms = 0;
                    item.tg_next_retry_ms = 0;
                }
                if (is_channel_enabled(false)) {
                    item.qq_state = qq_ch_.faulted ? ChannelState::Failed : ChannelState::Pending;
                    item.qq_retries = 0;
                    item.qq_first_fail_ms = 0;
                    item.qq_next_retry_ms = 0;
                }
                persist_state();
            }
        }
        return;
    }

    int free_idx = find_free_slot();
    if (free_idx < 0) {
        return;  // Queue full (32 items); remaining unread SMS stay unread for next rounds
    }

    size_t ufree = static_cast<size_t>(free_idx);
    slot_active_[ufree] = true;
    PendingSmsItem& item = *new (queue_raw_[ufree]) PendingSmsItem();
    item.active = true;
    item.sms = msg;
    item.content_len = cur_len;
    item.first_seen_ms = now_ms;
    item.last_change_ms = now_ms;
    item.debounce_done = (cfg_.sms_debounce_sec == 0);

    item.tg_state = is_channel_enabled(true)
                        ? (tg_ch_.faulted ? ChannelState::Failed : ChannelState::Pending)
                        : ChannelState::Disabled;
    item.qq_state = is_channel_enabled(false)
                        ? (qq_ch_.faulted ? ChannelState::Failed : ChannelState::Pending)
                        : ChannelState::Disabled;

    // Cross-restart dedup via 4-tuple (id, number, date, content_len) in snapshot (Design §4.4)
    for (size_t i = 0; i < loaded_snapshot_.count; ++i) {
        const StateEntry& se = loaded_snapshot_.entries[i];
        if (se.matches_key(msg.id.view(), msg.number.view(), msg.date.view(), cur_len)) {
            if (is_channel_enabled(true) && se.tg_state != ChannelState::Disabled) {
                item.tg_state = tg_ch_.faulted ? ChannelState::Failed : se.tg_state;
            }
            if (is_channel_enabled(false) && se.qq_state != ChannelState::Disabled) {
                item.qq_state = qq_ch_.faulted ? ChannelState::Failed : se.qq_state;
            }
            item.marked_read = se.marked_read;
            if (item.tg_state == ChannelState::Done || item.qq_state == ChannelState::Done ||
                item.tg_state == ChannelState::Failed || item.qq_state == ChannelState::Failed) {
                item.debounce_done = true;
            }
            log_info("pipe", "restored snapshot state for SMS id=%s (tg=%u qq=%u mr=%u)",
                     msg.id.c_str(), static_cast<unsigned>(item.tg_state),
                     static_cast<unsigned>(item.qq_state), item.marked_read ? 1U : 0U);
            break;
        }
    }

    log_info("pipe", "queued unread SMS id=%s from=%s len=%u",
             msg.id.c_str(), msg.number.c_str(), static_cast<unsigned>(cur_len));
    persist_state();
}

void SmsPipeline::poll_unread_sms(uint64_t now_ms) {
    if (auth_state_ != AuthState::LoggedIn) return;

    struct PollCtx {
        SmsPipeline* self;
        uint64_t now_ms;
        size_t returned;
        bool all_shadowed;
    };

    auto on_unread = [](const SmsMessage& m, void* ctx_ptr) -> bool {
        auto* ctx = static_cast<PollCtx*>(ctx_ptr);
        if (!m.tag.empty() && m.tag != "1") return true;
        ++ctx->returned;
        int idx = ctx->self->find_slot_by_id(m.id.view());
        if (idx < 0 || !ctx->self->slot_at(static_cast<size_t>(idx)).debounce_done) {
            ctx->all_shadowed = false;
        }
        ctx->self->ingest_unread_sms(m, ctx->now_ms);
        return true;
    };

    int fetch = static_cast<int>(cfg_.sms_fetch_count);
    if (fetch < 1) fetch = 10;

    PollCtx ctx{this, now_ms, 0, true};
    bool auth_exp = false;
    if (!modem_.list_sms(/*tag=*/1, fetch, on_unread, &ctx, auth_exp)) {
        if (auth_exp) on_auth_expired(now_ms);
        return;
    }

    // Dynamic expansion (Design §4.2): if all returned items were already tracked & past debounce
    // and count >= fetch, temporarily expand to 20 -> 30 so newer unread SMS aren't shadowed.
    while (ctx.all_shadowed && ctx.returned >= static_cast<size_t>(fetch) && fetch < 30) {
        fetch = (fetch < 20) ? 20 : 30;
        ctx.returned = 0;
        ctx.all_shadowed = true;
        if (!modem_.list_sms(/*tag=*/1, fetch, on_unread, &ctx, auth_exp)) {
            if (auth_exp) on_auth_expired(now_ms);
            break;
        }
    }
}

void SmsPipeline::deliver_channel(PendingSmsItem& item, bool is_tg, uint64_t now_ms) {
    ChannelState& st = is_tg ? item.tg_state : item.qq_state;
    if (st != ChannelState::Pending) return;

    Notifier* n = get_notifier(is_tg);
    if (!n || !n->enabled()) {
        st = ChannelState::Disabled;
        return;
    }

    ChannelRuntime& rt = get_channel_rt(is_tg);
    if (rt.faulted) {
        st = ChannelState::Failed;
        persist_state();
        return;
    }

    if (now_ms < rt.paused_until_ms) return;
    if (rt.last_send_ms != 0 &&
        now_ms < rt.last_send_ms + static_cast<uint64_t>(cfg_.send_min_interval_ms)) {
        return;
    }

    uint64_t& next_retry = is_tg ? item.tg_next_retry_ms : item.qq_next_retry_ms;
    if (now_ms < next_retry) return;

    char body[kSmsContentBufCap + 256];
    format_sms_text(item.sms, body, sizeof(body));

    SendOutcome out = n->send(body);
    rt.last_send_ms = now_ms;

    uint8_t& retries = is_tg ? item.tg_retries : item.qq_retries;
    uint64_t& first_fail = is_tg ? item.tg_first_fail_ms : item.qq_first_fail_ms;

    switch (out.status) {
        case SendStatus::Ok:
            st = ChannelState::Done;
            log_info("pipe", "SMS id=%s delivered via %s", item.sms.id.c_str(), n->name());
            persist_state();
            break;

        case SendStatus::RateLimited: {
            uint32_t wait_s = (out.retry_after_sec > 0) ? out.retry_after_sec : 30U;
            rt.paused_until_ms = now_ms + static_cast<uint64_t>(wait_s) * 1000ULL;
            next_retry = rt.paused_until_ms;
            if (first_fail == 0) first_fail = now_ms;
            log_warn("pipe", "SMS id=%s %s rate limited; pausing channel for %us",
                     item.sms.id.c_str(), n->name(), wait_s);
            break;
        }

        case SendStatus::Retryable: {
            if (first_fail == 0) first_fail = now_ms;
            uint64_t delay = compute_retry_delay_ms(retries, first_fail, now_ms);
            if (retries < 250) ++retries;
            next_retry = now_ms + delay;
            log_warn("pipe", "SMS id=%s %s retryable error (%s); retry #%u in %llus",
                     item.sms.id.c_str(), n->name(), out.detail.c_str(),
                     static_cast<unsigned>(retries),
                     static_cast<unsigned long long>(delay / 1000ULL));
            if (hooks_.on_push_failure) {
                hooks_.on_push_failure(now_ms, hooks_.ctx);
            }
            break;
        }

        case SendStatus::PermanentFail:
            st = ChannelState::Failed;
            rt.faulted = true;
            log_error("pipe", "SMS id=%s %s PERMANENT failure (%s); stopping channel",
                      item.sms.id.c_str(), n->name(), out.detail.c_str());
            persist_state();
            if (!rt.fault_alert_sent) {
                rt.fault_alert_sent = true;
                send_channel_fault_alert(n->name(), out.detail.view(), is_tg, now_ms);
            }
            break;
    }
}

void SmsPipeline::process_queue(uint64_t now_ms, bool network_online) {
    // Collect active indices sorted by ascending numeric id
    size_t order[kMaxPendingSms];
    size_t cnt = 0;
    for (size_t i = 0; i < kMaxPendingSms; ++i) {
        if (slot_active_[i]) order[cnt++] = i;
    }
    for (size_t i = 0; i < cnt; ++i) {
        for (size_t j = i + 1; j < cnt; ++j) {
            int64_t a = parse_id_num(slot_at(order[i]).sms.id.view());
            int64_t b = parse_id_num(slot_at(order[j]).sms.id.view());
            if (b >= 0 && (a < 0 || b < a)) {
                size_t tmp = order[i];
                order[i] = order[j];
                order[j] = tmp;
            }
        }
    }

    uint64_t debounce_ms = static_cast<uint64_t>(cfg_.sms_debounce_sec) * 1000ULL;
    uint64_t debounce_max_ms = static_cast<uint64_t>(cfg_.sms_debounce_max_sec) * 1000ULL;

    for (size_t k = 0; k < cnt; ++k) {
        size_t sidx = order[k];
        if (!slot_active_[sidx]) continue;
        PendingSmsItem& item = slot_at(sidx);

        // 1. Debounce stage
        if (!item.debounce_done) {
            bool stable = (now_ms >= item.last_change_ms) &&
                          ((now_ms - item.last_change_ms) >= debounce_ms);
            bool maxed = (now_ms >= item.first_seen_ms) &&
                         ((now_ms - item.first_seen_ms) >= debounce_max_ms);
            if (!stable && !maxed) {
                continue;
            }
            item.debounce_done = true;
        }

        // 2. Decoupled dual-channel delivery (only when network online)
        if (network_online) {
            deliver_channel(item, /*is_tg=*/true, now_ms);
            deliver_channel(item, /*is_tg=*/false, now_ms);
        }

        // 3. Completion / MarkRead / Stalled transitions
        bool any_pending = (item.tg_state == ChannelState::Pending) ||
                           (item.qq_state == ChannelState::Pending);
        bool any_done = (item.tg_state == ChannelState::Done) ||
                        (item.qq_state == ChannelState::Done);

        if (any_pending) {
            continue;
        }

        if (any_done) {
            if (item.marked_read) {
                // Already force-marked-read during storage pressure; all channels now finished
                log_info("pipe", "SMS id=%s completed remaining retries after forced mark-read",
                         item.sms.id.c_str());
                item.active = false;
                slot_active_[sidx] = false;
                persist_state();
                continue;
            }

            if (auth_state_ != AuthState::LoggedIn || now_ms < item.mark_read_next_retry_ms) {
                continue;
            }

            bool auth_exp = false;
            if (modem_.mark_sms_read(item.sms.id.view(), auth_exp)) {
                log_info("pipe", "SMS id=%s marked read", item.sms.id.c_str());
                item.active = false;
                slot_active_[sidx] = false;
                persist_state();
                run_cleanup_check(now_ms, network_online);
            } else {
                if (auth_exp) {
                    on_auth_expired(now_ms);
                } else {
                    uint8_t idx = (item.mark_read_retries < 3) ? item.mark_read_retries : 2;
                    if (item.mark_read_retries < 3) ++item.mark_read_retries;
                    item.mark_read_next_retry_ms =
                        now_ms + static_cast<uint64_t>(kMarkReadBackoffSec[idx]) * 1000ULL;
                    log_warn("pipe", "SET_MSG_READ failed for id=%s; retrying mark-read only in %us",
                             item.sms.id.c_str(), kMarkReadBackoffSec[idx]);
                }
            }
        } else {
            // All enabled channels permanently FAILED -> keep unread, do not delete
            if (!item.stalled_logged) {
                item.stalled_logged = true;
                log_error("pipe", "SMS id=%s stalled: all enabled channels FAILED; keeping unread",
                          item.sms.id.c_str());
            }
        }
    }
}

void SmsPipeline::run_cleanup_check(uint64_t now_ms, bool network_online) {
    if (auth_state_ != AuthState::LoggedIn) return;

    bool auth_exp = false;
    SmsCapacity cap;
    if (!modem_.get_sms_capacity(cap, auth_exp)) {
        if (auth_exp) on_auth_expired(now_ms);
        return;
    }
    cached_cap_ = cap;

    if (cap.nv_total <= 0) return;

    int forced_deleted = 0;
    bool forced_allow_tg = false;
    bool forced_allow_qq = false;
    bool no_cleanable = false;

    for (int iter = 0; iter < 20; ++iter) {
        if (cap.used() + static_cast<int>(cfg_.auto_delete_margin) < cap.nv_total) {
            break;
        }

        int prev_used = cap.used();
        FixedStr<16> victim_id;
        auto pick_oldest_read = [](const SmsMessage& m, void* ctx_ptr) -> bool {
            // Strict double-check: ONLY accept SMS verified as tag == "0" (read)
            if (m.tag == "0" && !m.id.empty()) {
                *static_cast<FixedStr<16>*>(ctx_ptr) = m.id;
                return false;  // stop on first (oldest) match
            }
            return true;
        };
        if (!modem_.list_sms(/*tag=*/0, 10, pick_oldest_read, &victim_id, auth_exp)) {
            if (auth_exp) on_auth_expired(now_ms);
            break;
        }

        if (!victim_id.empty()) {
            if (!modem_.delete_sms(victim_id.view(), auth_exp)) {
                if (auth_exp) on_auth_expired(now_ms);
                break;
            }
            log_info("pipe", "deleted oldest read SMS id=%s (used=%d/%d)",
                     victim_id.c_str(), prev_used, cap.nv_total);
            if (hooks_.on_after_delete) hooks_.on_after_delete(hooks_.ctx);

            if (!modem_.get_sms_capacity(cap, auth_exp)) {
                if (auth_exp) on_auth_expired(now_ms);
                break;
            }
            cached_cap_ = cap;
            if (cap.used() >= prev_used) {
                break;  // Guard against non-decreasing capacity loop
            }
            continue;
        }

        // Storage Pressure Valve (Design §4.4): no read SMS available to delete.
        // Pick earliest pending SMS with !marked_read and at least one channel DONE.
        int best_idx = -1;
        int64_t best_id_num = -1;
        for (size_t i = 0; i < kMaxPendingSms; ++i) {
            if (!slot_active_[i]) continue;
            const PendingSmsItem& it = slot_at(i);
            if (it.marked_read) continue;
            bool has_done = (it.tg_state == ChannelState::Done) ||
                            (it.qq_state == ChannelState::Done);
            if (!has_done) continue;
            int64_t idn = parse_id_num(it.sms.id.view());
            if (best_idx < 0 || (idn >= 0 && (best_id_num < 0 || idn < best_id_num))) {
                best_idx = static_cast<int>(i);
                best_id_num = idn;
            }
        }

        if (best_idx < 0) {
            no_cleanable = true;
            log_warn("pipe", "storage near full (%d/%d) with NO read or partially-delivered SMS to clean",
                     cap.used(), cap.nv_total);
            break;
        }

        PendingSmsItem& chosen = slot_at(static_cast<size_t>(best_idx));
        if (!modem_.mark_sms_read(chosen.sms.id.view(), auth_exp)) {
            if (auth_exp) on_auth_expired(now_ms);
            break;
        }
        chosen.marked_read = true;
        // Keep `chosen` in queue_ so remaining PENDING channel continues retrying!
        persist_state();

        if (!modem_.delete_sms(chosen.sms.id.view(), auth_exp)) {
            if (auth_exp) on_auth_expired(now_ms);
            break;
        }
        ++forced_deleted;
        if (chosen.tg_state == ChannelState::Done) forced_allow_tg = true;
        if (chosen.qq_state == ChannelState::Done) forced_allow_qq = true;
        log_warn("pipe", "storage pressure: force-read & deleted SMS id=%s (kept in retry queue)",
                 chosen.sms.id.c_str());

        if (hooks_.on_after_delete) hooks_.on_after_delete(hooks_.ctx);
        if (!modem_.get_sms_capacity(cap, auth_exp)) {
            if (auth_exp) on_auth_expired(now_ms);
            break;
        }
        cached_cap_ = cap;
        if (cap.used() >= prev_used) break;
    }

    if (network_online) {
        if (forced_deleted > 0) {
            send_storage_alert(cap.used(), cap.nv_total, forced_deleted,
                               forced_allow_tg, forced_allow_qq, now_ms);
        } else if (no_cleanable &&
                   (last_no_cleanable_alert_ms_ == 0 ||
                    now_ms - last_no_cleanable_alert_ms_ >= kNoCleanableCooldownMs)) {
            last_no_cleanable_alert_ms_ = now_ms;
            send_storage_alert(cap.used(), cap.nv_total, 0, true, true, now_ms);
        }
    }
}

void SmsPipeline::run_patrol(uint64_t now_ms, bool network_online) {
    if (auth_state_ != AuthState::LoggedIn) return;

    bool had_dev = false;
    bool auth_exp = false;
    modem_.ensure_cellular_disabled(had_dev, auth_exp);
    if (auth_exp) {
        on_auth_expired(now_ms);
        return;
    }

    SmsCapacity cap;
    if (modem_.get_sms_capacity(cap, auth_exp)) {
        cached_cap_ = cap;
        if (has_send_baseline_ && cap.nv_send_total > baseline_send_total_) {
            int old_cnt = baseline_send_total_;
            baseline_send_total_ = cap.nv_send_total;
            log_error("pipe", "OUTBOX ALERT: sms_nv_send_total increased %d -> %d",
                      old_cnt, cap.nv_send_total);
            if (network_online) {
                send_outbox_alert(old_cnt, cap.nv_send_total, now_ms);
            }
        } else if (!has_send_baseline_) {
            baseline_send_total_ = cap.nv_send_total;
            has_send_baseline_ = true;
        }
    } else if (auth_exp) {
        on_auth_expired(now_ms);
        return;
    }

    run_cleanup_check(now_ms, network_online);
}

void SmsPipeline::tick(uint64_t now_ms, bool network_online) {
    // 1. Send pending [认证故障] once network comes online
    if (network_online && pending_auth_alert_) {
        send_auth_fault_alert_if_needed(now_ms);
    }

    // 2. Maintain modem authentication (unless permanently AUTH_FAILED)
    if (auth_state_ == AuthState::LoggedOut || auth_state_ == AuthState::LockedWaiting) {
        if (attempt_login(now_ms)) {
            run_cleanup_check(now_ms, network_online);
        }
    }

    // 3. Detect sms.db change (1s stat) or fallback poll (15s) + active debounce polling
    if (auth_state_ == AuthState::LoggedIn) {
        bool db_changed = false;
        if (hooks_.stat_db) {
            DbStat st = hooks_.stat_db(hooks_.ctx);
            if (st.valid && st != last_db_stat_) {
                last_db_stat_ = st;
                db_changed = true;
            }
        }

        // Also poll every tick if any active item is still in Debouncing so we catch growing length promptly
        bool any_debouncing = false;
        for (size_t i = 0; i < kMaxPendingSms; ++i) {
            if (slot_active_[i] && !slot_at(i).debounce_done) {
                any_debouncing = true;
                break;
            }
        }

        uint64_t fallback_ms = static_cast<uint64_t>(cfg_.sms_fallback_poll_sec) * 1000ULL;
        bool fallback_due = (last_poll_ms_ == 0) ||
                            (now_ms >= last_poll_ms_ && (now_ms - last_poll_ms_) >= fallback_ms);

        if (db_changed || fallback_due || any_debouncing) {
            last_poll_ms_ = now_ms;
            poll_unread_sms(now_ms);
        }
    }

    // 4. Advance debounce, dual-channel delivery, retry, and mark-read state machine
    process_queue(now_ms, network_online);

    // 5. 60s patrol: cellular protection check, outbox counter check, capacity cleanup
    if (now_ms >= last_patrol_ms_ && (now_ms - last_patrol_ms_) >= kPatrolIntervalMs) {
        last_patrol_ms_ = now_ms;
        run_patrol(now_ms, network_online);
    }
}

}  // namespace smsfwd
