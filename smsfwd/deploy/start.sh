#!/bin/sh
# Boot watchdog wrapper for smsfwd on ZX297520V3.
# Invoked asynchronously from the tail of /etc/rc:
#   [ -x /mnt/userdata/smsfwd/start.sh ] && /mnt/userdata/smsfwd/start.sh >/dev/null 2>&1 &
#
# BusyBox ash constraints:
# - NO $((...)) arithmetic expansion; use `expr` strictly.
# - /tmp is unswappable ramfs (CONFIG_TINY_SHMEM): NEVER append unbounded logs.

trap '' HUP

BASE_DIR="/mnt/userdata/smsfwd"
BIN="$BASE_DIR/smsfwd"
CONF="$BASE_DIR/smsfwd.conf"
DISABLE_FLAG="$BASE_DIR/disable"
BOOT_STATUS="/tmp/smsfwd_boot.log"

BOOT_DELAY_SEC=45
STABLE_RESET_SEC=600
BACKOFF_SEC=5

uptime_sec() {
    awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0
}

write_status() {
    # Single-line overwrite ONLY (zero unbounded growth on ramfs)
    echo "$1" > "$BOOT_STATUS"
}

set_led_fault() {
    # Fast-blink green wifi_led (100ms/100ms = 5Hz) on crash-loop or missing binary/conf.
    # Pure RAM sysfs write; NEVER touches factory cellular LEDs (modem_b_led / modem_r_led).
    if [ -d /sys/class/leds/wifi_led ]; then
        echo none > /sys/class/leds/wifi_led/trigger 2>/dev/null
        echo 1 > /sys/class/leds/wifi_led/brightness 2>/dev/null
        echo timer > /sys/class/leds/wifi_led/trigger 2>/dev/null
        echo 100 > /sys/class/leds/wifi_led/delay_on 2>/dev/null
        echo 100 > /sys/class/leds/wifi_led/delay_off 2>/dev/null
    fi
}

# Prevent duplicate watchdog wrapper instances
WRAP_PID_FILE="/tmp/smsfwd_start.pid"
if [ -f "$WRAP_PID_FILE" ]; then
    OLD_PID=`cat "$WRAP_PID_FILE" 2>/dev/null`
    if [ -n "$OLD_PID" ] && [ -d "/proc/$OLD_PID" ]; then
        if grep -q "start.sh" "/proc/$OLD_PID/cmdline" 2>/dev/null; then
            exit 0
        fi
    fi
fi
echo "$$" > "$WRAP_PID_FILE"

# 1. Rescue window before first launch (adbd ready at ~13.4-14.0s, leaving ~39s margin)
write_status "boot_delay_${BOOT_DELAY_SEC}s pid=$$"
sleep "$BOOT_DELAY_SEC"

while true; do
    # 2. Check disable switch before every launch
    if [ -f "$DISABLE_FLAG" ]; then
        write_status "disabled_by_flag"
        rm -f "$WRAP_PID_FILE"
        exit 0
    fi

    if [ ! -x "$BIN" ] || [ ! -f "$CONF" ]; then
        write_status "missing_bin_or_conf"
        set_led_fault
        sleep 30
        continue
    fi

    T_START=`uptime_sec`
    write_status "running start_uptime=$T_START backoff=$BACKOFF_SEC"

    # 3. Redirect stdout/stderr to /dev/null; smsfwd writes bounded <=64KB /tmp/smsfwd.log internally
    "$BIN" -c "$CONF" >/dev/null 2>&1
    RC=$?

    T_END=`uptime_sec`
    DUR=`expr "$T_END" - "$T_START"`
    if [ "$DUR" -lt 0 ]; then
        DUR=0
    fi

    # Check disable switch immediately after exit
    if [ -f "$DISABLE_FLAG" ]; then
        write_status "stopped_disabled rc=$RC dur=$DUR"
        rm -f "$WRAP_PID_FILE"
        exit 0
    fi

    # 4. Backoff restart: 5s -> 30s -> 300s; reset to 5s after 10 min (600s) stable run
    if [ "$DUR" -ge "$STABLE_RESET_SEC" ]; then
        BACKOFF_SEC=5
    fi

    write_status "exited rc=$RC dur=${DUR}s retry_in=${BACKOFF_SEC}s"
    set_led_fault
    sleep "$BACKOFF_SEC"

    if [ "$BACKOFF_SEC" -eq 5 ]; then
        BACKOFF_SEC=30
    elif [ "$BACKOFF_SEC" -eq 30 ]; then
        BACKOFF_SEC=300
    fi
done
