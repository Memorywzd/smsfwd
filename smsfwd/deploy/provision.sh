#!/bin/sh
# One-time idempotent system NV provisioning & security baseline audit for ZX297520V3.
# Run once via ADB before first smsfwd deployment:
#   adb push deploy/provision.sh /tmp/provision.sh
#   adb shell sh /tmp/provision.sh
#
# BusyBox ash compatibility: NO $((...)) arithmetic expansion; use `expr` only.

NV_BIN="/bin/nv"
NV_CFG="/etc_rw/nv/main/cfg"
FAIL_COUNT=0
CHANGED_COUNT=0

if [ ! -x "$NV_BIN" ]; then
    echo "[ERROR] $NV_BIN not found or not executable"
    exit 1
fi

set_and_track() {
    key="$1"
    want="$2"
    cur=`$NV_BIN get "$key" 2>/dev/null | tr -d '\r\n'`
    if [ "$cur" = "$want" ]; then
        echo "[OK]     $key = $cur (already provisioned)"
    else
        echo "[CHANGE] $key : '$cur' -> '$want'"
        $NV_BIN set "$key=$want"
        if [ $? -ne 0 ]; then
            echo "[ERROR]  nv set $key=$want failed"
            FAIL_COUNT=`expr "$FAIL_COUNT" + 1`
        else
            CHANGED_COUNT=`expr "$CHANGED_COUNT" + 1`
        fi
    fi
}

verify_persisted() {
    key="$1"
    want="$2"
    ram_val=`$NV_BIN get "$key" 2>/dev/null | tr -d '\r\n'`
    disk_line=`grep "^${key}=" "$NV_CFG" 2>/dev/null | head -n 1 | tr -d '\r\n'`
    if [ "$ram_val" != "$want" ]; then
        echo "[FAIL]   RAM verify $key: got '$ram_val', want '$want'"
        FAIL_COUNT=`expr "$FAIL_COUNT" + 1`
        return
    fi
    if [ "$disk_line" != "${key}=${want}" ]; then
        echo "[FAIL]   JFFS2 verify $NV_CFG for $key: got '$disk_line', want '${key}=${want}'"
        FAIL_COUNT=`expr "$FAIL_COUNT" + 1`
        return
    fi
    echo "[PASS]   persisted $key=$want"
}

verify_ram_optional_disk() {
    key="$1"
    want="$2"
    ram_val=`$NV_BIN get "$key" 2>/dev/null | tr -d '\r\n'`
    if [ "$ram_val" != "$want" ]; then
        echo "[FAIL]   RAM verify $key: got '$ram_val', want '$want'"
        FAIL_COUNT=`expr "$FAIL_COUNT" + 1`
        return
    fi
    disk_line=`grep "^${key}=" "$NV_CFG" 2>/dev/null | head -n 1 | tr -d '\r\n'`
    if [ -n "$disk_line" ] && [ "$disk_line" != "${key}=${want}" ]; then
        echo "[FAIL]   JFFS2 verify $NV_CFG for $key: got '$disk_line', want '${key}=${want}'"
        FAIL_COUNT=`expr "$FAIL_COUNT" + 1`
        return
    fi
    echo "[PASS]   verified $key=$want (RAM ok)"
}

assert_baseline() {
    key="$1"
    want="$2"
    cur=`$NV_BIN get "$key" 2>/dev/null | tr -d '\r\n'`
    if [ "$cur" = "$want" ]; then
        echo "[BASE]   $key = $cur [OK]"
    else
        echo "[WARN]   baseline mismatch: $key = '$cur' (expected '$want')"
        FAIL_COUNT=`expr "$FAIL_COUNT" + 1`
    fi
}

echo "=== 1. Provisioning Persistent System NV Parameters ==="
# Disable Wi-Fi sleep timers (check_to_presleep & wlan_reset_sleep_timer)
set_and_track "Sleep_interval" "-1"
# Keep SSV6020C Wi-Fi chip powered on cold boot (sms_wifi_switch=0 cuts GPIO85 & removes wlan0-vxd!)
# smsfwd disables AP broadcast via hostapd control socket while keeping wlan0-vxd alive.
set_and_track "sms_wifi_switch" "1"
# Disable Adups FOTA boot check (prevents 300s timer contacting mg.adups.cn / filling /cache)
set_and_track "pwron_auto_check" "0"
set_and_track "fota_updateMode" "0"
set_and_track "fota_allowRoamingUpdate" "0"
# Layer-0 zero-cellular-cost guarantees (effective from second 0 of cold boot)
set_and_track "dial_mode" "manual_dial"
set_and_track "roam_setting_option" "off"
set_and_track "auto_reconnect" "0"
set_and_track "auto_connect_when_limited" "no"

echo ""
echo "=== 2. Saving NV to JFFS2 ($NV_CFG) ==="
if [ "$CHANGED_COUNT" -gt 0 ]; then
    $NV_BIN save
    if [ $? -ne 0 ]; then
        echo "[ERROR] nv save failed!"
        exit 1
    fi
    sync
    echo "[INFO]  nv save completed ($CHANGED_COUNT parameter(s) updated)"
else
    echo "[INFO]  no changes needed; verifying existing persisted NV"
fi

echo ""
echo "=== 3. Verifying Persisted Values in RAM & $NV_CFG ==="
verify_persisted "Sleep_interval" "-1"
verify_persisted "sms_wifi_switch" "1"
verify_persisted "pwron_auto_check" "0"
verify_persisted "fota_updateMode" "0"
verify_persisted "fota_allowRoamingUpdate" "0"
verify_persisted "dial_mode" "manual_dial"
verify_persisted "roam_setting_option" "off"
verify_ram_optional_disk "auto_reconnect" "0"
verify_persisted "auto_connect_when_limited" "no"

echo ""
echo "=== 4. Read-Only Security & Stability Baseline Audit ==="
assert_baseline "openEnable" "0"
assert_baseline "closeEnable" "0"
assert_baseline "wifi_sta_connection" "0"
assert_baseline "WscModeOption" "0"
assert_baseline "m_ssid_enable" "0"
assert_baseline "network_detect_switch" "0"
assert_baseline "midnight_reboot_switch" "0"
assert_baseline "sntp_time_set_mode" "manual"
assert_baseline "is_traffic_aline_on" "no"
assert_baseline "traffic_sms_number" "0"
assert_baseline "registerFlag" "0"
assert_baseline "registerDmType" "0"
assert_baseline "zdmreg" "0"
assert_baseline "zisms" "0"
assert_baseline "safecare_enbale" "0"
assert_baseline "LanEnable" "1"
assert_baseline "dhcpEnabled" "1"

echo ""
if [ "$FAIL_COUNT" -eq 0 ]; then
    echo "=== PROVISIONING COMPLETE: ALL CHECKS PASSED ==="
    echo "Note: reboot the dongle so sms_wifi_switch=0 and pwron_auto_check=0 take full effect."
    exit 0
else
    echo "=== PROVISIONING FINISHED WITH $FAIL_COUNT FAILURE(S) ==="
    exit 1
fi
