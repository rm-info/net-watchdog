#!/usr/bin/env bash
# net-watchdog : surveille la qualité de la connexion réseau.
# Logue le lien (wifi ou ethernet, auto-détecté), LAN gateway, internet, DNS,
# et Tailscale (daemon + peer) à intervalle fixe.
# Format logfmt-like : "ISO_TS key=val key=val ..."
#
# Usage:
#   TS_PEER=100.x.y.z net-watchdog.sh    # required: Tailscale peer to ping
#   INTERVAL=10 TS_PEER=... net-watchdog.sh   # custom interval (default 5s)

set -u

INTERVAL="${INTERVAL:-5}"
LOGDIR="${LOGDIR:-$HOME/.local/share/net-watchdog/logs}"
LOG="$LOGDIR/watchdog.log"

# Tailscale peer to ping. Set via env var (cf. README).
# Pick an always-up peer (ideally a VPS) for meaningful peer latency.
TS_PEER="${TS_PEER:-}"
if [ -z "$TS_PEER" ]; then
    echo "ERROR: TS_PEER must be set to a Tailscale peer IP (see README)." >&2
    exit 1
fi

mkdir -p "$LOGDIR"

ts() { date +%Y-%m-%dT%H:%M:%S%z; }

# Extract a single value with a fallback. Always prints something parseable.
val_or() { local v="$1" fb="${2:-NA}"; [ -n "$v" ] && printf '%s' "$v" || printf '%s' "$fb"; }

# Returns milliseconds as a bare number, or TIMEOUT.
ping_ms() {
    local host="$1" to="${2:-2}" ms
    ms="$(ping -W "$to" -c 1 -n "$host" 2>/dev/null | sed -n 's/.*time=\([0-9.]\+\).*/\1/p')"
    val_or "$ms" TIMEOUT
}

probe_link() {
    # Auto-detect the interface used for default route, then probe it
    # appropriately depending on whether it's wireless or wired.
    local iface
    iface="$(ip route show default 2>/dev/null | awk '{print $5; exit}')"
    if [ -z "$iface" ]; then
        printf 'iface=- link_type=- link=NO_ROUTE'
        return
    fi

    if [ -d "/sys/class/net/$iface/wireless" ]; then
        local out ssid bssid signal rate
        out="$(iwconfig "$iface" 2>/dev/null)"
        ssid="$(sed -n 's/.*ESSID:"\([^"]*\)".*/\1/p' <<<"$out")"
        bssid="$(sed -n 's/.*Access Point: \([0-9A-F:]\{17\}\).*/\1/p' <<<"$out")"
        signal="$(sed -n 's/.*Signal level=\(-\{0,1\}[0-9]\+\).*/\1/p' <<<"$out")"
        rate="$(sed -n 's/.*Bit Rate=\([0-9.]\+\).*/\1/p' <<<"$out")"
        printf 'iface=%s link_type=wifi ssid=%q bssid=%s sig=%s rate=%s' \
            "$iface" \
            "$(val_or "$ssid" -)" "$(val_or "$bssid" -)" \
            "$(val_or "$signal" -)" "$(val_or "$rate" -)"
    else
        local state speed
        state="$(cat "/sys/class/net/$iface/operstate" 2>/dev/null)"
        speed="$(cat "/sys/class/net/$iface/speed" 2>/dev/null)"
        printf 'iface=%s link_type=eth link=%s speed=%s' \
            "$iface" "$(val_or "$state" -)" "$(val_or "$speed" -)"
    fi
}

probe_gateway() {
    local gw
    gw="$(ip route show default 2>/dev/null | awk '/default/ {print $3; exit}')"
    [ -z "$gw" ] && { printf 'gw=- gw_ms=NO_ROUTE'; return; }
    printf 'gw=%s gw_ms=%s' "$gw" "$(ping_ms "$gw" 1)"
}

probe_internet() {
    # 1.1.1.1 (Cloudflare) — answers ICMP, low latency globally.
    printf 'inet_ms=%s' "$(ping_ms 1.1.1.1 2)"
}

probe_dns() {
    local t0 t1 ms
    t0="$(date +%s%N)"
    if getent hosts controlplane.tailscale.com >/dev/null 2>&1; then
        t1="$(date +%s%N)"
        ms=$(( (t1 - t0) / 1000000 ))
        printf 'dns_ms=%s' "$ms"
    else
        printf 'dns_ms=FAIL'
    fi
}

probe_tailscale() {
    local state peer_ms out first
    if ! out="$(timeout 3 tailscale status --self=true --peers=false 2>/dev/null)"; then
        printf 'ts=TIMEOUT ts_peer_ms=NA'
        return
    fi
    first="${out%%$'\n'*}"
    case "$first" in
        [0-9]*) state=UP ;;
        '')     state=NO_SELF ;;
        *)      state=DOWN ;;
    esac
    peer_ms="$(timeout 3 tailscale ping --c 1 --timeout 2s "$TS_PEER" 2>/dev/null \
        | sed -n 's/.*in \([0-9]\+\)ms.*/\1/p' | head -1)"
    printf 'ts=%s ts_peer_ms=%s' "$state" "${peer_ms:-TIMEOUT}"
}

echo "Logging to: $LOG (interval ${INTERVAL}s). Ctrl-C to stop." >&2

# Rotation : au changement de date, on gzippe la journée écoulée puis on
# truncate le log vivant (préserve l'inode pour tee -a, purge > 7 jours).
LAST_DATE="$(date +%Y-%m-%d)"

while :; do
    CUR_DATE="$(date +%Y-%m-%d)"
    if [ "$CUR_DATE" != "$LAST_DATE" ]; then
        if [ -s "$LOG" ]; then
            gzip -c "$LOG" > "$LOG.${LAST_DATE}.gz" && : > "$LOG"
        fi
        find "$LOGDIR" -maxdepth 1 -name 'watchdog.log.*.gz' -mtime +7 -delete 2>/dev/null
        LAST_DATE="$CUR_DATE"
    fi
    line="$(ts) $(probe_link) $(probe_gateway) $(probe_internet) $(probe_dns) $(probe_tailscale)"
    printf '%s\n' "$line" | tee -a "$LOG"
    sleep "$INTERVAL"
done
