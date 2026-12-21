#include <cstdio>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

#include "app/sms_pipeline.hpp"
#include "core/logger.hpp"

namespace {

int g_fails = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++g_fails;                                                                \
        }                                                                             \
    } while (0)

struct MockSms {
    std::string id;
    std::string number;
    std::string date;
    std::string tag;  // "0" read, "1" unread
    std::string content;
    uint32_t raw_len = 0;
};

class MockModem final : public smsfwd::ModemInterface {
public:
    smsfwd::LoginResult next_login_result = smsfwd::LoginResult::Ok;
    std::string next_login_code = "0";
    int login_calls = 0;
    int cellular_check_calls = 0;
    int mark_read_calls = 0;
    int mark_read_fail_remaining = 0;
    std::vector<std::string> marked_read_ids;
    std::vector<std::string> deleted_ids;

    int nv_total = 100;
    int nv_send_total = 0;
    int nv_draft_total = 0;
    bool inject_unread_in_read_query = false;

    std::vector<MockSms> inbox;

    smsfwd::LoginResult login(smsfwd::FixedStr<16>& code_out) override {
        ++login_calls;
        code_out.assign(next_login_code.c_str());
        return next_login_result;
    }

    bool get_status(smsfwd::ModemStatus& out, bool& auth_expired) override {
        auth_expired = false;
        out.logged_in = true;
        out.provider.assign("China Unicom");
        out.network_type.assign("LTE");
        out.signalbar.assign("5");
        out.rsrp.assign("-85");
        out.ppp_status.assign("ppp_disconnected");
        out.dial_mode.assign("manual_dial");
        return true;
    }

    bool ensure_cellular_disabled(bool& had_deviation, bool& auth_expired) override {
        had_deviation = false;
        auth_expired = false;
        ++cellular_check_calls;
        return true;
    }

    bool get_sms_capacity(smsfwd::SmsCapacity& out, bool& auth_expired) override {
        auth_expired = false;
        out.nv_total = nv_total;
        out.nv_rev_total = static_cast<int>(inbox.size());
        out.nv_send_total = nv_send_total;
        out.nv_draft_total = nv_draft_total;
        return true;
    }

    bool list_sms(int tag, int fetch_count, smsfwd::SmsCallback cb, void* ctx,
                  bool& auth_expired) override {
        auth_expired = false;
        std::string want = (tag == 0) ? "0" : "1";
        int emitted = 0;
        for (const auto& m : inbox) {
            bool match = (m.tag == want);
            if (tag == 0 && inject_unread_in_read_query && m.tag == "1") {
                match = true;  // Simulate buggy/unfiltered response to verify safety check
            }
            if (!match) continue;
            if (emitted >= fetch_count) break;
            smsfwd::SmsMessage dst{};
            dst.id.assign(m.id.c_str());
            dst.number.assign(m.number.c_str());
            dst.date.assign(m.date.c_str());
            dst.tag.assign(m.tag.c_str());
            dst.content.assign(m.content.c_str());
            dst.raw_content_len = m.raw_len;
            ++emitted;
            if (!cb(dst, ctx)) break;
        }
        return true;
    }

    bool mark_sms_read(std::string_view id, bool& auth_expired) override {
        auth_expired = false;
        ++mark_read_calls;
        if (mark_read_fail_remaining > 0) {
            --mark_read_fail_remaining;
            return false;
        }
        for (auto& m : inbox) {
            if (m.id == id) {
                m.tag = "0";
                marked_read_ids.push_back(std::string(id));
                return true;
            }
        }
        return false;
    }

    bool delete_sms(std::string_view id, bool& auth_expired) override {
        auth_expired = false;
        for (auto it = inbox.begin(); it != inbox.end(); ++it) {
            if (it->id == id) {
                deleted_ids.push_back(std::string(id));
                inbox.erase(it);
                return true;
            }
        }
        return false;
    }
};

class MockNotifier final : public smsfwd::Notifier {
public:
    MockNotifier(const char* name_str, bool en = true) : name_(name_str), enabled_(en) {}

    const char* name() const override { return name_; }
    bool enabled() const override { return enabled_; }

    smsfwd::SendOutcome send(std::string_view text) override {
        sent_texts.push_back(std::string(text));
        if (!scripted.empty()) {
            auto out = scripted.front();
            scripted.pop_front();
            return out;
        }
        return default_outcome;
    }

    const char* name_;
    bool enabled_;
    smsfwd::SendOutcome default_outcome{smsfwd::SendStatus::Ok, 200, 0, {}};
    std::deque<smsfwd::SendOutcome> scripted;
    std::vector<std::string> sent_texts;
};

smsfwd::Config make_test_cfg() {
    smsfwd::Config cfg;
    cfg.device_name.assign("unicom");
    cfg.webui_password.assign("secret");
    cfg.wifi_ssid.assign("IoT");
    cfg.wifi_psk.assign("12345678");
    cfg.static_ip.assign("192.168.1.61");
    cfg.static_netmask.assign("255.255.255.0");
    cfg.static_gateway.assign("192.168.1.2");
    cfg.dns_primary.assign("223.5.5.5");
    cfg.tg_enabled = true;
    cfg.qq_enabled = true;
    cfg.sms_debounce_sec = 5;
    cfg.sms_debounce_max_sec = 20;
    cfg.sms_fallback_poll_sec = 15;
    cfg.sms_fetch_count = 10;
    cfg.auto_delete_margin = 10;
    cfg.retry_slow_after_sec = 1800;
    cfg.retry_slow_interval_sec = 600;
    cfg.send_min_interval_ms = 1500;
    cfg.notify_on_boot = false;
    cfg.notify_on_recovery = true;
    return cfg;
}

// 1. Long SMS debounce (memory key strictly `id`), db-stat change trigger, & max-wait cap
void test_long_sms_debounce() {
    auto cfg = make_test_cfg();
    MockModem modem;
    MockNotifier tg("Telegram"), qq("QQ");

    smsfwd::DbStat mock_db{100, 112640, true};
    smsfwd::PipelineHooks hooks{};
    hooks.stat_db = [](void* ctx) -> smsfwd::DbStat {
        return *static_cast<smsfwd::DbStat*>(ctx);
    };
    hooks.ctx = &mock_db;

    smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr, hooks);

    modem.inbox.push_back({"522", "10010", "2026-12-21 13:00:00", "1", "part3", 268});
    pipe.init_modem(1000);
    pipe.tick(1000, true);  // discovered at t=1000ms
    CHECK(tg.sent_texts.empty() && qq.sent_texts.empty());
    CHECK(pipe.pending_count() == 1);

    // 2.8s later: fragments 1 & 2 arrive and grow SAME id=522
    modem.inbox[0].content = "part1+part2+part3";
    modem.inbox[0].raw_len = 804;
    mock_db.mtime += 1;
    pipe.tick(3800, true);
    CHECK(tg.sent_texts.empty());

    // At t=8700 (4.9s since last change): still debouncing
    pipe.tick(8700, true);
    CHECK(tg.sent_texts.empty());
    CHECK(modem.marked_read_ids.empty());

    // At t=8800 (5.0s since last change): delivers COMPLETE 3-part body to both & marks read!
    pipe.tick(8800, true);
    CHECK(tg.sent_texts.size() == 1);
    CHECK(qq.sent_texts.size() == 1);
    CHECK(tg.sent_texts[0].find("part1+part2+part3") != std::string::npos);
    CHECK(modem.marked_read_ids.size() == 1 && modem.marked_read_ids[0] == "522");
    CHECK(pipe.pending_count() == 0);

    // Also test sms_debounce_max_sec (20s) cap when content keeps growing every 3s
    // Bump mock_db.mtime to verify immediate 1s sms.db stat change detection!
    modem.inbox.push_back({"523", "10010", "2026-12-21 13:01:00", "1", "A", 10});
    mock_db.mtime += 1;
    pipe.tick(20000, true);
    CHECK(pipe.pending_count() == 1);
    for (int step = 1; step <= 6; ++step) {
        modem.inbox.back().content += "B";
        modem.inbox.back().raw_len += 10;
        mock_db.mtime += 1;
        pipe.tick(20000ULL + static_cast<uint64_t>(step) * 3000ULL, true);
    }
    CHECK(tg.sent_texts.size() == 1);  // At t=38000 (18s elapsed), still debouncing
    pipe.tick(40000, true);            // At t=40000 (20s >= max), forced delivery!
    CHECK(tg.sent_texts.size() == 2);
    CHECK(qq.sent_texts.size() == 2);
    CHECK(pipe.pending_count() == 0);
}

// 2. Decoupled single-channel retry, backoff, slow retry (30m -> 10m), and 429 pause
void test_decoupled_retry_and_backoff() {
    auto cfg = make_test_cfg();
    MockModem modem;
    MockNotifier tg("Telegram"), qq("QQ");
    qq.default_outcome = {smsfwd::SendStatus::Retryable, 502, 0, smsfwd::FixedStr<128>("502")};

    smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr);
    modem.inbox.push_back({"600", "10086", "2026-12-21 13:05:00", "1", "Hello", 20});
    pipe.init_modem(1000);
    pipe.tick(1000, true);
    pipe.tick(6000, true);  // Debounce done: TG succeeds, QQ fails (retry #1 -> +5s = 11000)

    CHECK(tg.sent_texts.size() == 1);
    CHECK(qq.sent_texts.size() == 1);
    CHECK(modem.marked_read_ids.empty());  // MUST NOT mark read while QQ still PENDING!

    // Advance before +5s -> QQ must NOT retry yet; TG must NEVER re-send!
    pipe.tick(10900, true);
    CHECK(tg.sent_texts.size() == 1);
    CHECK(qq.sent_texts.size() == 1);

    // At t=11000 -> QQ retry #2 (+15s -> 26000)
    pipe.tick(11000, true);
    CHECK(tg.sent_texts.size() == 1);
    CHECK(qq.sent_texts.size() == 2);

    // Jump past 30 min (first_fail=6000 -> +1800s = 1806000) -> enters 600s slow retry
    pipe.tick(1806000, true);
    CHECK(qq.sent_texts.size() == 3);
    pipe.tick(1806000 + 599000, true);
    CHECK(qq.sent_texts.size() == 3);  // Still waiting for 600s slow interval

    // QQ recovers at +600s -> delivers ONLY to QQ, then marks SMS read!
    qq.default_outcome = {smsfwd::SendStatus::Ok, 200, 0, {}};
    pipe.tick(1806000 + 600000, true);
    CHECK(tg.sent_texts.size() == 1);
    CHECK(qq.sent_texts.size() == 4);
    CHECK(modem.marked_read_ids.size() == 1 && modem.marked_read_ids[0] == "600");
    CHECK(pipe.pending_count() == 0);
}

// 3. Failure classification: TG permanent 401 -> [渠道故障] via QQ; both FAILED -> stalled unread
void test_failure_classification_and_stalled() {
    auto cfg = make_test_cfg();
    MockModem modem;
    MockNotifier tg("Telegram"), qq("QQ");
    tg.default_outcome = {smsfwd::SendStatus::PermanentFail, 401, 0, smsfwd::FixedStr<128>("HTTP 401 Unauthorized")};

    smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr);
    modem.inbox.push_back({"700", "10010", "2026-12-21 13:10:00", "1", "msg1", 16});
    pipe.init_modem(1000);
    pipe.tick(1000, true);
    pipe.tick(6000, true);

    CHECK(pipe.tg_faulted());
    CHECK(tg.sent_texts.size() == 1);
    // QQ should have received [渠道故障] alert AND the SMS itself (at least 1 alert + 1 SMS; pacing may deliver SMS on next tick)
    pipe.tick(8000, true);
    bool got_fault_alert = false, got_sms = false;
    for (const auto& t : qq.sent_texts) {
        if (t.find("[渠道故障]") != std::string::npos) got_fault_alert = true;
        if (t.find("msg1") != std::string::npos) got_sms = true;
    }
    CHECK(got_fault_alert);
    CHECK(got_sms);
    CHECK(modem.marked_read_ids.size() == 1 && modem.marked_read_ids[0] == "700");

    // Now QQ also permanently fails (404) on msg2 -> ALL channels FAILED -> stays unread, NOT deleted
    qq.default_outcome = {smsfwd::SendStatus::PermanentFail, 404, 0, smsfwd::FixedStr<128>("HTTP 404")};
    modem.inbox.push_back({"701", "10010", "2026-12-21 13:11:00", "1", "msg2", 16});
    pipe.tick(30000, true);
    pipe.tick(36000, true);
    CHECK(pipe.qq_faulted());
    CHECK(modem.marked_read_ids.size() == 1);  // id=701 NOT marked read!
    CHECK(modem.deleted_ids.empty());
    CHECK(pipe.pending_count() == 1);
}

// 4. WebUI AUTH_FAILED (result=3) stops retries & sends [认证故障]; LOCKED (result=1) waits 330s
void test_auth_error_and_lockout() {
    auto cfg = make_test_cfg();
    {
        MockModem modem;
        modem.next_login_result = smsfwd::LoginResult::AuthError;
        modem.next_login_code = "3";
        MockNotifier tg("Telegram"), qq("QQ");
        smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr);

        pipe.init_modem(1000);
        CHECK(pipe.auth_state() == smsfwd::AuthState::AuthFailed);
        CHECK(modem.login_calls == 1);

        // Multiple ticks must NEVER call login() again (prevents 5-strike firmware lockout!)
        pipe.send_boot_notification(2000);
        pipe.tick(60000, true);
        pipe.tick(120000, true);
        CHECK(modem.login_calls == 1);
        CHECK(tg.sent_texts.size() == 1);
        CHECK(tg.sent_texts[0].find("[认证故障]") != std::string::npos);
        CHECK(tg.sent_texts[0].find("result=3") != std::string::npos);
    }

    {
        MockModem modem;
        modem.next_login_result = smsfwd::LoginResult::Locked;
        modem.next_login_code = "1";
        MockNotifier tg("Telegram"), qq("QQ");
        smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr);

        pipe.init_modem(1000);
        CHECK(pipe.auth_state() == smsfwd::AuthState::LockedWaiting);
        CHECK(modem.login_calls == 1);

        pipe.tick(330000, true);  // 329s elapsed -> still waiting
        CHECK(modem.login_calls == 1);

        modem.next_login_result = smsfwd::LoginResult::AuthError;
        modem.next_login_code = "3";
        pipe.tick(331000, true);  // 330s elapsed -> retries once, hits AuthError -> AuthFailed
        CHECK(modem.login_calls == 2);
        CHECK(pipe.auth_state() == smsfwd::AuthState::AuthFailed);
        pipe.tick(332000, true);
        CHECK(modem.login_calls == 2);
        CHECK(tg.sent_texts.size() == 1);
        CHECK(tg.sent_texts[0].find("[认证故障]") != std::string::npos);
    }
}

// 5. SET_MSG_READ failure retries ONLY mark-read (NEVER re-sends to DONE channels)
void test_mark_read_failure_retry() {
    auto cfg = make_test_cfg();
    MockModem modem;
    modem.mark_read_fail_remaining = 2;
    MockNotifier tg("Telegram"), qq("QQ");
    smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr);

    modem.inbox.push_back({"800", "10010", "2026-12-21 13:20:00", "1", "once-only", 36});
    pipe.init_modem(1000);
    pipe.tick(1000, true);
    pipe.tick(6000, true);   // Delivered to TG & QQ, mark_read attempt #1 FAILS (+5s)
    CHECK(tg.sent_texts.size() == 1);
    CHECK(qq.sent_texts.size() == 1);
    CHECK(modem.mark_read_calls == 1);
    CHECK(pipe.pending_count() == 1);

    pipe.tick(11000, true);  // mark_read attempt #2 FAILS (+15s)
    CHECK(modem.mark_read_calls == 2);
    CHECK(tg.sent_texts.size() == 1);  // ZERO re-sends!
    CHECK(qq.sent_texts.size() == 1);

    pipe.tick(26000, true);  // mark_read attempt #3 SUCCEEDS!
    CHECK(modem.mark_read_calls == 3);
    CHECK(tg.sent_texts.size() == 1);
    CHECK(qq.sent_texts.size() == 1);
    CHECK(pipe.pending_count() == 0);
}

// 6. Capacity cleanup safety (only tag="0") + Storage Pressure Valve (keeps forced-read item in retry queue!)
void test_cleanup_and_storage_pressure_valve() {
    auto cfg = make_test_cfg();
    cfg.auto_delete_margin = 10;

    // Part A: Normal cleanup deletes ONLY read SMS (ignores erroneously returned tag="1")
    {
        MockModem modem;
        modem.nv_total = 15;  // threshold: used + 10 >= 15 => used >= 5
        modem.inject_unread_in_read_query = true;
        modem.inbox.push_back({"1", "10010", "2026-12-21 10:00:00", "1", "unread-first", 10});
        modem.inbox.push_back({"2", "10010", "2026-12-21 10:01:00", "0", "read-oldest", 10});
        modem.inbox.push_back({"3", "10010", "2026-12-21 10:02:00", "0", "read-2", 10});
        modem.inbox.push_back({"4", "10010", "2026-12-21 10:03:00", "0", "read-3", 10});
        modem.inbox.push_back({"5", "10010", "2026-12-21 10:04:00", "0", "read-4", 10});
        modem.inbox.push_back({"6", "10010", "2026-12-21 10:05:00", "0", "read-5", 10});
        // used = 6 -> must delete id=2 and id=3 (bringing used to 4 < 5), NEVER id=1!
        MockNotifier tg("Telegram"), qq("QQ");
        smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr);
        pipe.init_modem(1000);

        CHECK(modem.deleted_ids.size() == 2);
        CHECK(modem.deleted_ids[0] == "2");
        CHECK(modem.deleted_ids[1] == "3");
        CHECK(modem.inbox[0].id == "1" && modem.inbox[0].tag == "1");
    }

    // Part B: Storage Pressure Valve when ZERO read SMS exist, TG=DONE, QQ=PENDING
    {
        MockModem modem;
        modem.nv_total = 12;  // threshold: used + 10 >= 12 => used >= 2
        modem.inbox.push_back({"10", "10010", "2026-12-21 11:00:00", "1", "pressure-sms-1", 40});
        modem.inbox.push_back({"11", "10010", "2026-12-21 11:01:00", "1", "pressure-sms-2", 40});

        MockNotifier tg("Telegram"), qq("QQ");
        qq.default_outcome = {smsfwd::SendStatus::Retryable, 503, 0, smsfwd::FixedStr<128>("503")};
        smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr);

        pipe.init_modem(1000);
        pipe.tick(1000, true);
        pipe.tick(6000, true);   // id=10 delivered to TG (DONE), QQ fails (PENDING)
        pipe.tick(8000, true);   // id=11 delivered to TG (DONE), QQ fails (PENDING)

        // Trigger 60s patrol -> storage pressure valve fires!
        // Must force-mark-read & delete earliest partially-delivered SMS (id=10), emit [存储告警] on TG,
        // AND keep id=10 in memory queue so QQ receives it upon recovery!
        pipe.tick(62000, true);
        CHECK(modem.deleted_ids.size() == 1 && modem.deleted_ids[0] == "10");
        bool got_storage_alert = false;
        for (const auto& t : tg.sent_texts) {
            if (t.find("[存储告警]") != std::string::npos &&
                t.find("已强制标已读并清理 1 条") != std::string::npos) {
                got_storage_alert = true;
            }
        }
        CHECK(got_storage_alert);
        CHECK(pipe.find_pending_by_id("10") != nullptr);
        CHECK(pipe.find_pending_by_id("10")->marked_read == true);

        // Now QQ recovers! Both id=10 (still in memory queue!) and id=11 MUST be delivered to QQ!
        qq.default_outcome = {smsfwd::SendStatus::Ok, 200, 0, {}};
        size_t qq_before = qq.sent_texts.size();
        pipe.on_network_recovered(70000, 30);
        pipe.tick(72000, true);
        pipe.tick(74000, true);
        bool qq_got_10 = false, qq_got_11 = false;
        for (size_t i = qq_before; i < qq.sent_texts.size(); ++i) {
            if (qq.sent_texts[i].find("pressure-sms-1") != std::string::npos) qq_got_10 = true;
            if (qq.sent_texts[i].find("pressure-sms-2") != std::string::npos) qq_got_11 = true;
        }
        CHECK(qq_got_10);
        CHECK(qq_got_11);
        CHECK(pipe.pending_count() == 0);
    }
}

// 7. Cross-restart snapshot 4-tuple dedup (matches same length, re-delivers if late fragment grew!)
void test_snapshot_4tuple_cross_restart() {
    auto cfg = make_test_cfg();
    const char* snap_path = "test_smsfwd_state.tmp";
    std::remove(snap_path);

    // Run #1: TG succeeds, QQ fails -> snapshot persisted
    {
        MockModem modem;
        modem.inbox.push_back({"900", "10010", "2026-12-21 14:00:00", "1", "part1", 100});
        MockNotifier tg("Telegram"), qq("QQ");
        qq.default_outcome = {smsfwd::SendStatus::Retryable, 500, 0, {}};
        smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, snap_path);
        pipe.init_modem(1000);
        pipe.tick(1000, true);
        pipe.tick(6000, true);
        CHECK(tg.sent_texts.size() == 1);
        CHECK(qq.sent_texts.size() == 1);
    }

    // Run #2 (same 4-tuple): TG must NOT re-send; ONLY QQ sends & marks read!
    {
        MockModem modem;
        modem.inbox.push_back({"900", "10010", "2026-12-21 14:00:00", "1", "part1", 100});
        MockNotifier tg("Telegram"), qq("QQ");
        smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, snap_path);
        pipe.init_modem(1000);
        pipe.load_state_snapshot();
        pipe.tick(1000, true);
        CHECK(tg.sent_texts.empty());
        CHECK(qq.sent_texts.size() == 1);
        CHECK(modem.marked_read_ids.size() == 1 && modem.marked_read_ids[0] == "900");
    }

    // Run #3: Re-create partial snapshot, then simulate late fragment growing content_len (100 -> 200) across restart
    {
        smsfwd::StateSnapshot snap;
        snap.count = 1;
        snap.entries[0].id.assign("901");
        snap.entries[0].number.assign("10010");
        snap.entries[0].date.assign("2026-12-21 14:05:00");
        snap.entries[0].content_len = 100;
        snap.entries[0].tg_state = smsfwd::ChannelState::Done;
        snap.entries[0].qq_state = smsfwd::ChannelState::Pending;
        smsfwd::save_state_file(snap_path, snap);

        MockModem modem;
        modem.inbox.push_back({"901", "10010", "2026-12-21 14:05:00", "1", "part1+latepart2", 200});
        MockNotifier tg("Telegram"), qq("QQ");
        smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, snap_path);
        pipe.init_modem(1000);
        pipe.load_state_snapshot();
        pipe.tick(1000, true);
        pipe.tick(6000, true);
        // Because content_len changed (100 != 200), BOTH TG and QQ MUST receive complete text!
        CHECK(tg.sent_texts.size() == 1);
        CHECK(qq.sent_texts.size() == 1);
    }

    std::remove(snap_path);
}

// 8. Outbox counter alert ([发件箱告警])
void test_outbox_alert() {
    auto cfg = make_test_cfg();
    MockModem modem;
    modem.nv_send_total = 0;
    MockNotifier tg("Telegram"), qq("QQ");
    smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr);

    pipe.init_modem(1000);
    modem.nv_send_total = 1;
    pipe.tick(62000, true);  // 60s patrol detects 0 -> 1
    CHECK(tg.sent_texts.size() == 1);
    CHECK(tg.sent_texts[0].find("[发件箱告警]") != std::string::npos);
    CHECK(tg.sent_texts[0].find("0 -> 1") != std::string::npos);
}

// 9. HTTP 429 retry_after pauses ALL sends on that channel, AND late fragment during retry resets delivery
void test_rate_limit_and_late_fragment() {
    auto cfg = make_test_cfg();
    MockModem modem;
    MockNotifier tg("Telegram"), qq("QQ");
    tg.scripted.push_back({smsfwd::SendStatus::RateLimited, 429, 30, smsfwd::FixedStr<128>("429")});

    smsfwd::DbStat mock_db{1, 1000, true};
    smsfwd::PipelineHooks hooks{};
    hooks.stat_db = [](void* ctx) -> smsfwd::DbStat {
        return *static_cast<smsfwd::DbStat*>(ctx);
    };
    hooks.ctx = &mock_db;

    smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr, hooks);
    modem.inbox.push_back({"950", "10010", "2026-12-21 15:00:00", "1", "first", 20});
    modem.inbox.push_back({"951", "10010", "2026-12-21 15:00:01", "1", "second", 24});
    pipe.init_modem(1000);
    pipe.tick(1000, true);
    pipe.tick(6000, true);   // 950 hits TG 429 (pause 30s -> until 36000), QQ succeeds on 950
    CHECK(tg.sent_texts.size() == 1);
    CHECK(qq.sent_texts.size() == 1);

    // At t=8000: TG is paused so 951 MUST NOT hit TG; QQ sends 951!
    pipe.tick(8000, true);
    CHECK(tg.sent_texts.size() == 1);
    CHECK(qq.sent_texts.size() == 2);

    // Late fragment arrives for 950 while TG is still paused -> resets BOTH channels to Pending & re-debounces!
    modem.inbox[0].content = "first+late-fragment";
    modem.inbox[0].raw_len = 80;
    mock_db.mtime += 1;
    pipe.tick(10000, true);
    const auto* item950 = pipe.find_pending_by_id("950");
    CHECK(item950 != nullptr);
    CHECK(item950->tg_state == smsfwd::ChannelState::Pending);
    CHECK(item950->qq_state == smsfwd::ChannelState::Pending);
    CHECK(!item950->debounce_done);

    // At t=16000 (debounce done for 950): QQ re-receives full text; TG still paused until 36000
    pipe.tick(16000, true);
    CHECK(qq.sent_texts.size() == 3);
    CHECK(qq.sent_texts.back().find("first+late-fragment") != std::string::npos);
    CHECK(tg.sent_texts.size() == 1);

    // At t=36000 and t=38000 (after 429 pause expires + pacing): TG delivers 950 & 951 -> both marked read!
    pipe.tick(36000, true);
    pipe.tick(38000, true);
    CHECK(tg.sent_texts.size() == 3);
    CHECK(pipe.pending_count() == 0);
}

// 10. Pipeline health queries used by LedController (no activity flash during normal debounce!)
void test_health_queries_for_led() {
    auto cfg = make_test_cfg();
    MockModem modem;
    MockNotifier tg("Telegram"), qq("QQ");
    smsfwd::SmsPipeline pipe(cfg, modem, &tg, &qq, nullptr);

    pipe.init_modem(1000);
    CHECK(!pipe.all_enabled_channels_faulted());
    CHECK(!pipe.has_channel_degradation(1000));

    // Normal incoming SMS in 3s debounce MUST NOT report degradation (no green activity flash)
    modem.inbox.push_back({"960", "10010", "2026-12-21 16:00:00", "1", "normal", 24});
    pipe.tick(1000, true);
    CHECK(pipe.pending_count() == 1);
    CHECK(!pipe.has_channel_degradation(2000));

    // Once delivered normally (after 5s debounce), remains completely healthy
    pipe.tick(6000, true);
    CHECK(pipe.pending_count() == 0);
    CHECK(!pipe.has_channel_degradation(6000));

    // Retryable failure on QQ -> has_channel_degradation() becomes true, all_faulted stays false
    qq.default_outcome = {smsfwd::SendStatus::Retryable, 503, 0, smsfwd::FixedStr<128>("503")};
    modem.inbox.push_back({"961", "10010", "2026-12-21 16:01:00", "1", "retry-me", 32});
    pipe.tick(25000, true);
    pipe.tick(30000, true);  // TG succeeds, QQ retries
    CHECK(pipe.has_channel_degradation(30000));
    CHECK(!pipe.all_enabled_channels_faulted());

    // QQ recovers -> degradation clears
    qq.default_outcome = {smsfwd::SendStatus::Ok, 200, 0, {}};
    pipe.tick(40000, true);
    CHECK(pipe.pending_count() == 0);
    CHECK(!pipe.has_channel_degradation(40000));

    // Single-channel permanent failure -> partial degradation (SolidOn), NOT all_faulted
    tg.default_outcome = {smsfwd::SendStatus::PermanentFail, 401, 0, smsfwd::FixedStr<128>("401")};
    modem.inbox.push_back({"962", "10010", "2026-12-21 16:02:00", "1", "partial", 28});
    pipe.tick(60000, true);
    pipe.tick(65000, true);
    CHECK(pipe.tg_faulted());
    CHECK(!pipe.qq_faulted());
    CHECK(pipe.has_channel_degradation(65000));
    CHECK(!pipe.all_enabled_channels_faulted());

    // Second channel also permanently fails -> all_enabled_channels_faulted (FastBlink!)
    qq.default_outcome = {smsfwd::SendStatus::PermanentFail, 403, 0, smsfwd::FixedStr<128>("403")};
    modem.inbox.push_back({"963", "10010", "2026-12-21 16:03:00", "1", "both-bad", 32});
    pipe.tick(85000, true);
    pipe.tick(90000, true);
    CHECK(pipe.all_enabled_channels_faulted());
}

}  // namespace

int main() {
    smsfwd::Logger::instance().init(nullptr, false, smsfwd::kLogMaxBytes, smsfwd::LogLevel::Error);

    test_long_sms_debounce();
    test_decoupled_retry_and_backoff();
    test_failure_classification_and_stalled();
    test_auth_error_and_lockout();
    test_mark_read_failure_retry();
    test_cleanup_and_storage_pressure_valve();
    test_snapshot_4tuple_cross_restart();
    test_outbox_alert();
    test_rate_limit_and_late_fragment();
    test_health_queries_for_led();

    if (g_fails == 0) {
        std::printf("test_pipeline: ALL PASSED\n");
        return 0;
    }
    std::fprintf(stderr, "test_pipeline: %d FAILURE(S)\n", g_fails);
    return 1;
}
