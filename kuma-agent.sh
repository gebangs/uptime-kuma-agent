#!/usr/bin/env bash
# =====================================================================
#  kuma-agent.sh — kirim status VM ke Uptime Kuma (Push monitor)
#  Check: CPU, RAM, SWAP, DISK(+inode), LOAD, TIME(NTP), PM2, PHP-FPM, NGINX, MYSQL, REDIS, SECURITY
#
#  Disesuaikan dengan kontrol ISO/IEC 27001:2022 Annex A:
#   A.8.15 Logging        audit log JSON (ISO 8601), hash-chain anti manipulasi
#   A.8.16 Monitoring     status, severity, perubahan status (event)
#   A.8.17 Clock sync     check sinkronisasi NTP & offset waktu
#   A.8.6  Capacity       ambang batas + laporan min/rata-rata/maks
#   A.8.9  Config mgmt    deteksi perubahan config (SHA-256) & izin file
#   A.8.24 Cryptography   push wajib HTTPS + verifikasi sertifikat
#   A.5.25 Incident       klasifikasi severity info/warning/critical
#
#  Pemakaian:
#    kuma-agent.sh                 # jalankan semua check & push
#    kuma-agent.sh cpu ram         # hanya check tertentu
#    DRY_RUN=1 kuma-agent.sh       # tampilkan hasil tanpa push & tanpa log
#    kuma-agent.sh report [hari]   # laporan ketersediaan & kapasitas (default 30)
#    kuma-agent.sh report 30 csv   # laporan format CSV
#    kuma-agent.sh verify          # verifikasi integritas audit log
#    kuma-agent.sh security        # lihat event keamanan yang belum ditinjau
#    sudo kuma-agent.sh ack "..."  # tandai sudah ditinjau (wajib catatan)
#    sudo kuma-agent.sh quarantine "..."  # amankan audit log yang rusak, mulai log baru
#    sudo kuma-agent.sh check-config [--online]  # validasi config (+ uji koneksi ke Kuma)
#    sudo kuma-agent.sh status     # kesehatan agent: run terakhir, durasi, check macet
# =====================================================================
set -uo pipefail
export LC_ALL=C PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
umask 027

AGENT_VERSION="2.8.0"
CONF="${KUMA_AGENT_CONF:-/etc/kuma-agent/kuma-agent.conf}"
STATE_DIR="${KUMA_AGENT_STATE:-/var/lib/kuma-agent}"
[[ -r "$CONF" ]] || { echo "Config tidak ditemukan: $CONF" >&2; exit 1; }
# config dengan kesalahan sintaks tidak dibaca sama sekali (lebih aman daripada dibaca setengah)
if ! _cfg_err=$(bash -n "$CONF" 2>&1); then
  echo "Config rusak (kesalahan sintaks), agent tidak dijalankan: $CONF" >&2
  printf '%s\n' "$_cfg_err" >&2
  logger -t kuma-agent -p user.crit "event=config_invalid severity=critical $CONF: ${_cfg_err//$'\n'/ }" 2>/dev/null || true
  exit 3
fi
# shellcheck source=/dev/null
. "$CONF"

DRY_RUN="${DRY_RUN:-0}"
HOST="$(hostname -s 2>/dev/null || hostname)"
LOG_DIR="${LOG_DIR:-/var/log/kuma-agent}"
AUDIT_LOG="$LOG_DIR/audit.log"
LOG_SYSLOG="${LOG_SYSLOG:-events}"          # off | events | all
ALLOW_INSECURE_HTTP="${ALLOW_INSECURE_HTTP:-0}"
KUMA_CA_FILE="${KUMA_CA_FILE:-}"
TIME_MAX_OFFSET_MS="${TIME_MAX_OFFSET_MS:-1000}"
TOKEN_TIME="${TOKEN_TIME:-}"
TOKEN_SECURITY="${TOKEN_SECURITY:-}"
TOKEN_MYSQL="${TOKEN_MYSQL:-}"; TOKEN_REDIS="${TOKEN_REDIS:-}"
MYSQL_UNIT="${MYSQL_UNIT:-}"; MYSQL_DEFAULTS_FILE="${MYSQL_DEFAULTS_FILE:-/etc/kuma-agent/mysql.cnf}"
MYSQL_CONN_WARN="${MYSQL_CONN_WARN:-80}"; MYSQL_CONN_CRIT="${MYSQL_CONN_CRIT:-95}"
MYSQL_REPL_LAG_WARN="${MYSQL_REPL_LAG_WARN:-60}"; MYSQL_REPL_LAG_CRIT="${MYSQL_REPL_LAG_CRIT:-300}"
MYSQL_ABORTED_WARN="${MYSQL_ABORTED_WARN:-10}"
REDIS_UNIT="${REDIS_UNIT:-}"; REDIS_HOST="${REDIS_HOST:-127.0.0.1}"; REDIS_PORT="${REDIS_PORT:-6379}"
REDIS_USER="${REDIS_USER:-}"; REDIS_PASSWORD_FILE="${REDIS_PASSWORD_FILE:-/etc/kuma-agent/redis.pass}"; REDIS_TLS="${REDIS_TLS:-0}"
REDIS_MEM_WARN="${REDIS_MEM_WARN:-80}"; REDIS_MEM_CRIT="${REDIS_MEM_CRIT:-95}"
SECURITY_EVENTS="${SECURITY_EVENTS:-security config_changed log_integrity}"
DISABLED_CHECKS="${DISABLED_CHECKS:-}"
DISABLED_PUSH="${DISABLED_PUSH:-0}"
MONITOR_MODE="${MONITOR_MODE:-detail}"     # detail | compact
TOKEN_RESOURCE="${TOKEN_RESOURCE:-}"; TOKEN_SERVICE="${TOKEN_SERVICE:-}"
GROUP_RESOURCE="${GROUP_RESOURCE:-cpu ram swap disk load}"
GROUP_SERVICE="${GROUP_SERVICE:-pm2 php nginx}"
GROUP_SECURITY="${GROUP_SECURITY:-security time}"
PM2_USER="${PM2_USER:-root}"; PM2_BIN="${PM2_BIN:-pm2}"; PM2_HOME_DIR="${PM2_HOME_DIR:-}"
PM2_APPS="${PM2_APPS:-}"; PM2_IGNORE="${PM2_IGNORE:-}"; PM2_APP_TOKENS="${PM2_APP_TOKENS:-}"; TOKEN_PM2="${TOKEN_PM2:-}"
PM2_INSTANCES="${PM2_INSTANCES:-}"; PM2_TARGETS="${PM2_TARGETS:-}"
PM2_RESTART_WINDOW_MIN="${PM2_RESTART_WINDOW_MIN:-15}"; PM2_RESTART_WARN="${PM2_RESTART_WARN:-2}"; PM2_RESTART_CRIT="${PM2_RESTART_CRIT:-5}"
PM2_MEM_MMR_WARN="${PM2_MEM_MMR_WARN:-85}"; PM2_MEM_WARN_MB="${PM2_MEM_WARN_MB:-0}"; PM2_MEM_CRIT_MB="${PM2_MEM_CRIT_MB:-0}"
PM2_CPU_WARN="${PM2_CPU_WARN:-90}"; PM2_CPU_RUNS="${PM2_CPU_RUNS:-3}"
PM2_EL_WARN_MS="${PM2_EL_WARN_MS:-100}"; PM2_EL_CRIT_MS="${PM2_EL_CRIT_MS:-1000}"
PM2_CHECK_STARTUP="${PM2_CHECK_STARTUP:-1}"
CHECK_TIMEOUT="${CHECK_TIMEOUT:-25}"        # batas waktu tiap check (detik); lewat -> dihentikan & DOWN
PUSH_SPREAD_SEC="${PUSH_SPREAD_SEC:-10}"    # sebar waktu kirim antar-VM 0..N detik (tetap per host)
CMD_TIMEOUT="${CMD_TIMEOUT:-10}"            # batas waktu systemctl / timedatectl
RUNTIME_DIR="/run/kuma-agent"; mkdir -p "$RUNTIME_DIR" 2>/dev/null || RUNTIME_DIR="${STATE_DIR}"
AUDIT_FAIL_FLAG="$RUNTIME_DIR/audit_write_failed"
mkdir -p "$STATE_DIR" 2>/dev/null || STATE_DIR="/tmp/kuma-agent"; mkdir -p "$STATE_DIR"
RUN_ID="$(date +%s)-$$"
RUN_DIR="$STATE_DIR/run.$RUN_ID"; mkdir -p "$RUN_DIR"; trap 'rm -rf "$RUN_DIR"' EXIT

# ---------------------------------------------------------------------
# AUDIT LOG (A.8.15) — JSON per baris, timestamp ISO 8601 + zona waktu,
# setiap baris memuat hash baris sebelumnya (hash chain) sehingga
# penghapusan / perubahan baris dapat dideteksi dengan `verify`.
# ---------------------------------------------------------------------
now_iso() { date +%Y-%m-%dT%H:%M:%S%:z; }

audit() { # audit '<json object>'   (tidak menulis saat DRY_RUN)
  [[ "$DRY_RUN" == 1 ]] && return 0
  local json="$1"
  if ! mkdir -p "$LOG_DIR" 2>/dev/null; then
    now_iso > "$AUDIT_FAIL_FLAG" 2>/dev/null || true
    return 0
  fi
  (
    flock -w 15 9 || exit 0
    local prev line hash
    prev=$(cat "$STATE_DIR/audit_last_hash" 2>/dev/null || echo GENESIS)
    line=$(jq -c --arg ts "$(now_iso)" --argjson ep "$(date +%s)" --arg host "$HOST" \
                 --arg run "$RUN_ID" --arg ver "$AGENT_VERSION" --arg prev "$prev" \
           '{ts:$ts, epoch:$ep, host:$host, run_id:$run, agent:$ver} + . + {prev_hash:$prev}' <<<"$json") || exit 0
    hash=$(printf '%s' "$line" | sha256sum | cut -d' ' -f1)
    line="${line%\}},\"hash\":\"$hash\"}"
    if printf '%s\n' "$line" 2>/dev/null >> "$AUDIT_LOG"; then
      printf '%s\n' "$hash" > "$STATE_DIR/audit_last_hash"
      [[ -e "$AUDIT_FAIL_FLAG" ]] && rm -f "$AUDIT_FAIL_FLAG"
    else
      # disk penuh / izin: JANGAN majukan hash (kalau dimajukan, verify melapor manipulasi palsu)
      [[ -e "$AUDIT_FAIL_FLAG" ]] || now_iso > "$AUDIT_FAIL_FLAG" 2>/dev/null || true
      logger -t kuma-agent -p user.crit "event=audit_write_failed severity=critical gagal menulis $AUDIT_LOG (disk penuh / izin?)" 2>/dev/null || true
    fi
  ) 9>"$STATE_DIR/audit.lock"
}

# event penting (perubahan status, keamanan, config) -> audit + syslog
event() { # event TYPE SEVERITY "pesan" [json-tambahan]
  local type="$1" sev="$2" msg="$3" extra="${4:-}"
  [[ -z "$extra" ]] && extra='{}'
  audit "$(jq -nc --arg t "$type" --arg s "$sev" --arg m "$msg" --argjson x "$extra" \
           '{type:"event", event:$t, severity:$s, message:$m} + $x')"
  if [[ "$LOG_SYSLOG" != off && "$DRY_RUN" != 1 ]]; then
    local prio=info; [[ $sev == warning ]] && prio=warning; [[ $sev == critical ]] && prio=crit
    logger -t kuma-agent -p "user.$prio" "event=$type severity=$sev $msg" 2>/dev/null || true
  fi
  [[ "$DRY_RUN" == 1 ]] && printf 'EVENT %-14s %-8s %s\n' "$type" "$sev" "$msg"
  # event keamanan masuk antrean review -> monitor SECURITY DOWN sampai di-ack
  if [[ "$DRY_RUN" != 1 && " $SECURITY_EVENTS " == *" $type "* ]]; then
    (
      flock -w 15 8 || exit 0
      jq -nc --arg ts "$(now_iso)" --arg t "$type" --arg s "$sev" --arg m "$msg" \
        '{ts:$ts, event:$t, severity:$s, message:$m}' >> "$STATE_DIR/security_pending"
    ) 8>"$STATE_DIR/security.lock"
  fi
  return 0
}

# ---------------------------------------------------------------------
# KONTROL KEAMANAN SAAT START (A.8.9, A.8.24, A.5.33)
# ---------------------------------------------------------------------
config_perm_insecure() { # true bila config bisa dibaca/ditulis selain root
  local perm owner
  read -r perm owner < <(stat -c '%a %U' "$CONF" 2>/dev/null)
  [[ "$owner" != root || "${perm: -1}" != 0 || "${perm: -2:1}" =~ [2367] ]]
}

preflight() {
  # 1. Koneksi ke Kuma wajib HTTPS
  if [[ "$KUMA_URL" != https://* && "$ALLOW_INSECURE_HTTP" != 1 ]]; then
    event security critical "KUMA_URL bukan HTTPS ($KUMA_URL). Push dibatalkan. Set ALLOW_INSECURE_HTTP=1 hanya untuk jaringan internal tertutup."
    echo "KUMA_URL harus HTTPS" >&2; exit 2
  fi
  # 2. File config berisi token (rahasia): wajib milik root & tidak bisa dibaca user lain
  local perm owner
  read -r perm owner < <(stat -c '%a %U' "$CONF" 2>/dev/null)
  local pstate=ok last_pstate
  config_perm_insecure && pstate="$perm:$owner"
  last_pstate=$(cat "$STATE_DIR/config_perm_state" 2>/dev/null || echo ok)
  if [[ "$pstate" != ok && "$pstate" != "$last_pstate" ]]; then
    event security warning "Izin file config tidak aman ($CONF mode=$perm owner=$owner). Disarankan: chown root:root, chmod 600." \
      "$(jq -nc --arg p "$perm" --arg o "$owner" '{file_mode:$p, file_owner:$o}')"
  elif [[ "$pstate" == ok && "$last_pstate" != ok ]]; then
    event security_fixed info "Izin file config sudah aman kembali ($CONF mode=$perm owner=$owner)"
  fi
  [[ "$DRY_RUN" != 1 ]] && printf '%s\n' "$pstate" > "$STATE_DIR/config_perm_state"
  # 3. Deteksi perubahan config (SHA-256)
  local cur old
  cur=$(sha256sum "$CONF" | cut -d' ' -f1); old=$(cat "$STATE_DIR/config_hash" 2>/dev/null || true)
  if [[ "$cur" != "$old" ]]; then
    if [[ -z "$old" ]]; then event config_baseline info "Baseline config dicatat" "$(jq -nc --arg h "$cur" '{config_sha256:$h}')"
    else event config_changed warning "Config berubah sejak run sebelumnya" "$(jq -nc --arg o "$old" --arg n "$cur" '{old_sha256:$o, new_sha256:$n}')"; fi
    [[ "$DRY_RUN" != 1 ]] && printf '%s\n' "$cur" > "$STATE_DIR/config_hash"
  fi
}

# ---------------------------------------------------------------------
# PUSH + catat hasil check (A.8.16)
# Variabel CHECK di-set oleh masing-masing fungsi check.
# ---------------------------------------------------------------------
push() { # push TOKEN up|down "OK|WARNING|CRITICAL pesan" [nilai]
  local token="$1" status="$2" raw="$3" ping="${4:-}" msg sev=info
  local check="${CHECK:-unknown}"
  case "$raw" in WARNING\ *) sev=warning;; CRITICAL\ *) sev=critical;; esac
  local audit_status="$status"; [[ "${PUSH_DISABLED:-0}" == 1 ]] && audit_status=disabled
  [[ "$status" == down ]] && sev=critical
  msg="$raw"
  if [[ "${MSG_EMOJI:-1}" == 1 ]]; then
    case "$msg" in
      OK\ *)       msg="✅ ${msg#OK }";;
      WARNING\ *)  msg="⚠️ ${msg#WARNING }";;
      CRITICAL\ *) msg="🔴 ${msg#CRITICAL }";;
      DISABLED\ *) msg="⏸️ ${msg#DISABLED }";;
    esac
  else msg="${msg/#DISABLED /NONAKTIF }"
  fi
  [[ "${MSG_HOST:-1}" == 1 ]] && msg="[$HOST] $msg"

  # deteksi perubahan status -> event insiden / pemulihan (A.5.25)
  local sf="$STATE_DIR/last_${check//[^a-zA-Z0-9_-]/_}" prev change=""
  prev=$(cat "$sf" 2>/dev/null || true)
  if [[ "$audit_status" == disabled ]]; then
    [[ "$prev" != disabled && -n "$prev" ]] && change="$prev->disabled"
  elif [[ -n "$prev" && "$prev" != disabled && "$prev" != "$status" ]]; then
    change="$prev->$status"
    if [[ $status == down ]]; then event incident_open critical "$check DOWN: $raw" "$(jq -nc --arg c "$check" '{check:$c}')"
    else event incident_close info "$check pulih: $raw" "$(jq -nc --arg c "$check" '{check:$c}')"; fi
  fi
  [[ "$DRY_RUN" != 1 ]] && printf '%s\n' "$audit_status" > "$sf"

  # hasil untuk mode compact (check nonaktif tidak ikut dihitung di group)
  [[ "$audit_status" != disabled ]] && printf '%s\x1f%s\x1f%s\x1f%s\n' "$status" "$sev" "$ping" "$raw" > "$RUN_DIR/$check"

  local result=skipped
  if [[ "$DRY_RUN" == 1 && "${QUIET_DETAIL:-0}" == 1 ]]; then
    return 0
  elif [[ "$DRY_RUN" == 1 ]]; then
    printf '%-4s %-8s ping=%-6s %s\n' "${audit_status/disabled/off}" "$sev" "${ping:--}" "$msg"; return 0
  elif [[ -n "$token" ]]; then
    local args=(--data-urlencode "status=$status" --data-urlencode "msg=${msg:0:250}")
    [[ -n "$ping" ]] && args+=(--data-urlencode "ping=$ping")
    local tls=(); [[ "$ALLOW_INSECURE_HTTP" != 1 ]] && tls+=(--proto "=https" --tlsv1.2)
    [[ -n "$KUMA_CA_FILE" ]] && tls+=(--cacert "$KUMA_CA_FILE")
    if curl -fsS --connect-timeout 5 -m 8 --retry 1 --retry-delay 1 -o /dev/null "${tls[@]}" -G \
         "${KUMA_URL%/}/api/push/$token" "${args[@]}" 2>"$STATE_DIR/curl_err.$check"; then
      result=ok
    else
      result=failed
      event push_failed warning "Push $check ke Kuma gagal: $(tr -d '\n' < "$STATE_DIR/curl_err.$check")" "$(jq -nc --arg c "$check" '{check:$c}')"
    fi
    rm -f "$STATE_DIR/curl_err.$check"
  fi

  if [[ "$LOG_SYSLOG" == all ]]; then logger -t kuma-agent "check=$check status=$status severity=$sev $raw" 2>/dev/null || true; fi
  audit "$(jq -nc --arg c "$check" --arg st "$audit_status" --arg sv "$sev" --arg v "$ping" \
           --arg m "$raw" --arg ch "$change" --arg r "$result" \
    '{type:"check", check:$c, status:$st, severity:$sv,
      value:(if $v=="" then null else ($v|tonumber? // $v) end),
      message:$m, state_change:(if $ch=="" then null else $ch end), push:$r}')"
}

# level NILAI WARN CRIT -> echo "up|OK", "up|WARNING", "down|CRITICAL"
level() {
  awk -v v="$1" -v w="$2" -v c="$3" 'BEGIN{
    if (v+0>=c+0) print "down|CRITICAL"; else if (v+0>=w+0) print "up|WARNING"; else print "up|OK"}'
}

pct() { awk -v a="$1" -v b="$2" 'BEGIN{ if (b>0) printf "%.1f", a*100/b; else print 0 }'; }
int() { printf '%.0f' "$1"; }
human_kb() { awk -v k="$1" 'BEGIN{ if (k>=1048576) printf "%.1fG",k/1048576; else printf "%.0fM",k/1024 }'; }
meminfo() { awk -v k="$1:" '$1==k{print $2}' /proc/meminfo; }
sc() { timeout "$CMD_TIMEOUT" systemctl "$@"; }   # systemctl dengan batas waktu (D-Bus bisa macet)
unit_exists() { sc list-unit-files --no-legend "$1.service" 2>/dev/null | grep -q .; }

# ---------------------------------------------------------------------
# CPU — sampling /proc/stat selama 1 detik
# ---------------------------------------------------------------------
check_cpu() {
  local CHECK=cpu
  local a b
  read -r -a a < <(head -1 /proc/stat); sleep 1
  read -r -a b < <(head -1 /proc/stat)
  local t1=0 t2=0 i
  for i in 1 2 3 4 5 6 7 8; do t1=$((t1 + a[i])); t2=$((t2 + b[i])); done
  local dt=$((t2 - t1)) didle=$(( (b[4]+b[5]) - (a[4]+a[5]) )) dio=$((b[5]-a[5])) dst=$((b[8]-a[8]))
  local used io steal
  used=$(pct $((dt - didle)) "$dt"); io=$(pct "$dio" "$dt"); steal=$(pct "$dst" "$dt")
  IFS='|' read -r st lv < <(level "$used" "$CPU_WARN" "$CPU_CRIT")
  push "$TOKEN_CPU" "$st" "$lv CPU ${used}% (iowait ${io}%, steal ${steal}%, $(nproc) core)" "$(int "$used")"
}

# ---------------------------------------------------------------------
# RAM
# ---------------------------------------------------------------------
check_ram() {
  local CHECK=ram
  local total avail used p
  total=$(meminfo MemTotal); avail=$(meminfo MemAvailable)
  used=$((total - avail)); p=$(pct "$used" "$total")
  IFS='|' read -r st lv < <(level "$p" "$RAM_WARN" "$RAM_CRIT")
  push "$TOKEN_RAM" "$st" "$lv RAM ${p}% ($(human_kb "$used")/$(human_kb "$total"), free $(human_kb "$avail"))" "$(int "$p")"
}

# ---------------------------------------------------------------------
# SWAP
# ---------------------------------------------------------------------
check_swap() {
  local CHECK=swap
  local total free used p
  total=$(meminfo SwapTotal); free=$(meminfo SwapFree)
  if [[ "${total:-0}" -eq 0 ]]; then push "$TOKEN_SWAP" up "OK swap tidak aktif" 0; return; fi
  used=$((total - free)); p=$(pct "$used" "$total")
  IFS='|' read -r st lv < <(level "$p" "$SWAP_WARN" "$SWAP_CRIT")
  push "$TOKEN_SWAP" "$st" "$lv SWAP ${p}% ($(human_kb "$used")/$(human_kb "$total"))" "$(int "$p")"
}

# ---------------------------------------------------------------------
# DISK — semua filesystem fisik, pemakaian space & inode
# ---------------------------------------------------------------------
check_disk() {
  local CHECK=disk
  local fstypes="-x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x ramfs -x fuse.lxcfs -x nsfs"
  local worst=0 worst_mp="" parts=() status=up label=OK mp p ip lv
  # shellcheck disable=SC2086
  while read -r mp p; do
    [[ -n "$DISK_EXCLUDE" && "$mp" =~ $DISK_EXCLUDE ]] && continue
    (( p > worst )) && { worst=$p; worst_mp=$mp; }
    lv=$(level "$p" "$DISK_WARN" "$DISK_CRIT")
    case "$lv" in down*) status=down; label=CRITICAL; parts+=("$mp ${p}%!!");;
                  up\|WARN*) [[ $label == OK ]] && label=WARNING; parts+=("$mp ${p}%!");;
                  *) parts+=("$mp ${p}%");; esac
  done < <(timeout 10 df -P $fstypes 2>/dev/null | awk 'NR>1{gsub("%","",$5); print $6, $5}')
  # inode
  # shellcheck disable=SC2086
  while read -r mp ip; do
    [[ "$ip" == "-" || -z "$ip" ]] && continue
    [[ -n "$DISK_EXCLUDE" && "$mp" =~ $DISK_EXCLUDE ]] && continue
    lv=$(level "$ip" "$INODE_WARN" "$INODE_CRIT")
    case "$lv" in down*) status=down; label=CRITICAL; parts+=("inode $mp ${ip}%!!");;
                  up\|WARN*) [[ $label == OK ]] && label=WARNING; parts+=("inode $mp ${ip}%!");; esac
  done < <(timeout 10 df -Pi $fstypes 2>/dev/null | awk 'NR>1{gsub("%","",$5); print $6, $5}')
  if [[ ${#parts[@]} -eq 0 ]]; then push "$TOKEN_DISK" down "CRITICAL df gagal / tidak ada disk"; return; fi
  push "$TOKEN_DISK" "$status" "$label DISK max ${worst}% ($worst_mp) | ${parts[*]}" "$worst"
}

# ---------------------------------------------------------------------
# LOAD AVERAGE (dinormalisasi per core)
# ---------------------------------------------------------------------
check_load() {
  local CHECK=load
  local l1 l5 l15 cores p
  read -r l1 l5 l15 _ < /proc/loadavg; cores=$(nproc)
  p=$(awk -v l="$l1" -v c="$cores" 'BEGIN{printf "%.0f", l*100/c}')
  IFS='|' read -r st lv < <(level "$p" "$LOAD_WARN" "$LOAD_CRIT")
  push "$TOKEN_LOAD" "$st" "$lv LOAD $l1 $l5 $l15 ($cores core, ${p}%/core) up $(uptime -p 2>/dev/null | sed 's/^up //')" "$p"
}

# ---------------------------------------------------------------------
# PM2
# ---------------------------------------------------------------------
pm2_query() { # pm2_query USER PM2_HOME(opsional) PM2_BIN -> PM2_RAW, PM2_JSON, PM2_HOME_USED
  local user="$1" phome="$2" bin="$3" home envs=() bindir=""
  home=$(getent passwd "$user" | cut -d: -f6)
  PM2_HOME_USED="${phome:-$home/.pm2}"
  envs=(HOME="$home")
  [[ -n "$phome" ]] && envs+=(PM2_HOME="$phome")
  [[ "$bin" == */* ]] && bindir="$(dirname "$bin"):"     # jangan pernah menaruh "." di PATH
  PM2_RAW=""; PM2_JSON=""
  [[ -z "$home" ]] && return 1
  if [[ "$user" != "$(id -un)" ]]; then
    PM2_RAW=$(timeout 20 runuser -u "$user" -- env "${envs[@]}" PATH="$bindir$PATH" "$bin" jlist 2>/dev/null)
  else
    PM2_RAW=$(timeout 20 env "${envs[@]}" PATH="$bindir$PATH" "$bin" jlist 2>/dev/null)
  fi
  PM2_JSON=$(sed -n '/^\[/,$p' <<<"$PM2_RAW")   # buang baris peringatan pm2 sebelum '['
}

pm2_targets() { # cetak "label US user US home US bin" per PM2 (US = \x1f: kolom kosong tidak tergabung seperti tab)
  local t label rest user home bin
  if [[ -z "$PM2_TARGETS" ]]; then
    printf '%s\x1f%s\x1f%s\x1f%s\n' "" "$PM2_USER" "$PM2_HOME_DIR" "$PM2_BIN"; return
  fi
  for t in $PM2_TARGETS; do
    if [[ "$t" == *=* ]]; then label="${t%%=*}"; rest="${t#*=}"; else label=""; rest="$t"; fi
    IFS=: read -r user home bin <<<"$rest"
    printf '%s\x1f%s\x1f%s\x1f%s\n' "${label:-$user}" "$user" "$home" "${bin:-$PM2_BIN}"
  done
}

pm2_in_list() { # pm2_in_list "DAFTAR" KEY NAMA -> cocok dengan "label/app" atau "app"
  [[ " $1 " == *" $2 "* || " $1 " == *" $3 "* ]]
}

# Ringkasan per app (instance cluster digabung), aman untuk jq 1.5:
# name total online bad restarts mem_sum_MB mem_max_MB cpu_max uptime_min_s mmr_pct el_p95_ms mode
PM2_JQ='
def num: if type=="number" then . elif type=="string" then (tonumber? // null) else null end;
def axm($k): ((.pm2_env.axm_monitor // {})[$k].value // null) | num;
(now*1000) as $now
| group_by(.name)[]
| { name: .[0].name, total: length,
    online: (map(select(.pm2_env.status=="online")) | length),
    bad: (map(select(.pm2_env.status!="online") | .pm2_env.status) | group_by(.) | map("\(.[0]):\(length)") | join(",")),
    restarts: (map(.pm2_env.restart_time // 0) | add),
    msum: ((map(.monit.memory // 0) | add) / 1048576 | floor),
    mmax: ((map(.monit.memory // 0) | max) / 1048576 | floor),
    cpu: (map(.monit.cpu // 0) | max | floor),
    up: (map(select(.pm2_env.status=="online") | (($now - (.pm2_env.pm_uptime // $now)) / 1000 | floor))
         | if length > 0 then min else -1 end),
    mmr: (map(select(((.pm2_env.max_memory_restart // 0) | num // 0) > 0)
              | ((.monit.memory // 0) * 100 / (.pm2_env.max_memory_restart | num)) | floor)
          | if length > 0 then max else -1 end),
    el: (map(axm("Event Loop Latency p95") // axm("Event Loop Latency") // empty)
         | if length > 0 then (max * 10 | floor) / 10 else -1 end),
    mode: ((.[0].pm2_env.exec_mode // "fork_mode") | sub("_mode$"; "")) }
| [.name, .total, .online, (if .bad == "" then "-" else .bad end), .restarts, .msum, .mmax, .cpu, .up, .mmr, .el, .mode]
| @tsv'

pm2_expected() { # pm2_expected KEY NAMA -> jumlah instance minimal dari PM2_INSTANCES
  local p; for p in $PM2_INSTANCES; do [[ "${p%:*}" == "$1" ]] && { echo "${p##*:}"; return; }; done
  for p in $PM2_INSTANCES; do [[ "${p%:*}" == "$2" ]] && { echo "${p##*:}"; return; }; done
}

fmt_dur() { local s="$1"; ((s < 0)) && { echo "-"; return; }
  if ((s < 120)); then echo "${s}s"; elif ((s < 7200)); then echo "$((s/60))m"; elif ((s < 172800)); then echo "$((s/3600))j"; else echo "$((s/86400))h"; fi; }

pm2_restarts_window() { # jumlah restart app dalam PM2_RESTART_WINDOW_MIN menit terakhir (tahan reset counter)
  local now win; now=$(date +%s); win=$(( PM2_RESTART_WINDOW_MIN * 60 ))
  { cat "$STATE_DIR/pm2_hist" 2>/dev/null; } | awk -F'\t' -v a="$1" -v now="$now" -v win="$win" -v cur="$2" '
    $2 == a && $1 >= now - win { v[++n] = $3 }
    END { v[++n] = cur; d = 0; for (i = 2; i <= n; i++) { x = v[i] - v[i-1]; if (x > 0) d += x }; print d }'
}

# Nilai satu app -> P_LVL[app] (ok|warning|critical), P_WHY[app] (alasan), P_SUM[app] (ringkasan), P_MEM[app]
declare -A P_LVL=() P_WHY=() P_SUM=() P_MEM=() P_RW=()
pm2_eval() {
  local name=$1 total=$2 online=$3 bad=$4 rs=$5 msum=$6 mmax=$7 cpu=$8 up=$9 mmr=${10} el=${11} mode=${12}
  local pcrit=() pwarn=() want rw per n cf
  [[ "$bad" != "-" ]] && pcrit+=("${bad//,/ }")
  want=$(pm2_expected "$name" "${name##*/}")
  [[ -n "$want" ]] && (( online < want )) && pcrit+=("instance online $online dari minimal $want")
  # restart: dihitung per instance supaya `pm2 reload` saat deploy (1x per instance) tidak dianggap masalah
  rw=$(pm2_restarts_window "$name" "$rs"); per=$(( (rw + total - 1) / total ))
  if (( rw > 0 )); then
    if (( per >= PM2_RESTART_CRIT )); then pcrit+=("crash loop ${rw}x restart/${PM2_RESTART_WINDOW_MIN}m")
    elif (( per >= PM2_RESTART_WARN )); then pwarn+=("${rw}x restart/${PM2_RESTART_WINDOW_MIN}m")
    fi
  fi
  # memori: mendekati max_memory_restart (PM2 akan me-restart paksa) atau melewati batas MB
  (( mmr >= 0 && mmr >= PM2_MEM_MMR_WARN )) && pwarn+=("mem ${mmr}% dari max_memory_restart")
  if (( PM2_MEM_CRIT_MB > 0 && mmax >= PM2_MEM_CRIT_MB )); then pcrit+=("mem ${mmax}MB/instance >= ${PM2_MEM_CRIT_MB}MB")
  elif (( PM2_MEM_WARN_MB > 0 && mmax >= PM2_MEM_WARN_MB )); then pwarn+=("mem ${mmax}MB/instance >= ${PM2_MEM_WARN_MB}MB"); fi
  # CPU tinggi terus-menerus (bukan lonjakan sesaat)
  cf="$STATE_DIR/pm2_cpu.${name//[^a-zA-Z0-9_-]/_}"
  n=0; (( cpu >= PM2_CPU_WARN )) && n=$(( $(cat "$cf" 2>/dev/null || echo 0) + 1 ))
  [[ "$DRY_RUN" != 1 ]] && echo "$n" > "$cf"
  (( n >= PM2_CPU_RUNS )) && pwarn+=("cpu ${cpu}% selama ${n} menit")
  # event loop lag (dari metrik PM2/pm2-io bila tersedia)
  if [[ "$el" != "-1" ]]; then
    if awk -v e="$el" -v c="$PM2_EL_CRIT_MS" 'BEGIN{exit !(e >= c)}'; then pcrit+=("event loop p95 ${el}ms")
    elif awk -v e="$el" -v w="$PM2_EL_WARN_MS" 'BEGIN{exit !(e >= w)}'; then pwarn+=("event loop p95 ${el}ms"); fi
  fi
  local sum="$name $online/$total"; [[ "$mode" == cluster ]] && sum+=" cluster"
  sum+=", mem ${msum}MB, cpu ${cpu}%"; [[ "$el" != "-1" ]] && sum+=", el ${el}ms"
  sum+=", up $(fmt_dur "$up"), restart ${rw}x/${PM2_RESTART_WINDOW_MIN}m"
  P_SUM[$name]="$sum"; P_MEM[$name]="$msum"; P_RW[$name]="$rw"
  if (( ${#pcrit[@]} )); then P_LVL[$name]=critical; P_WHY[$name]=$(IFS=';'; echo "${pcrit[*]}${pwarn[*]:+;${pwarn[*]}}" | sed 's/;/; /g')
  elif (( ${#pwarn[@]} )); then P_LVL[$name]=warning; P_WHY[$name]=$(IFS=';'; echo "${pwarn[*]}" | sed 's/;/; /g')
  else P_LVL[$name]=ok; P_WHY[$name]=""; fi
}

check_pm2() {
  local CHECK=pm2
  [[ -z "$TOKEN_PM2" && -z "$PM2_APP_TOKENS" && "$DRY_RUN" != 1 && "${COMPACT_CHECKS:-}" != *" pm2 "* ]] && return
  local targets ntarget label user phome bin
  targets=$(pm2_targets); ntarget=$(grep -c . <<<"$targets")
  local apps=() name key total online bad rs msum mmax cpu up mmr el mode
  local tot=0 on=0 mem=0 rwt=0 ok_targets=0 pcrit=() pwarn=() glob=()
  declare -A seen=() failed=()

  while IFS=$'\x1f' read -r label user phome bin; do
    local tag=""; (( ntarget > 1 )) && tag="$label: "
    pm2_query "$user" "$phome" "$bin"
    if ! jq -e 'type=="array"' <<<"$PM2_JSON" >/dev/null 2>&1; then
      pcrit+=("${tag}pm2 tidak merespon (daemon mati / user $user salah / path pm2 salah)"); failed[$label]=1; continue
    fi
    ok_targets=$((ok_targets + 1))
    local rows tapps=()
    rows=$(jq -r "$PM2_JQ" <<<"$PM2_JSON")
    while IFS=$'\t' read -r name total online bad rs msum mmax cpu up mmr el mode; do
      [[ -z "$name" ]] && continue
      key="$name"; (( ntarget > 1 )) && key="$label/$name"
      pm2_in_list "$PM2_IGNORE" "$key" "$name" && continue
      [[ -n "$PM2_APPS" ]] && ! pm2_in_list "$PM2_APPS" "$key" "$name" && continue
      seen[$key]=1; seen[$name]=1; apps+=("$key"); tapps+=("$name")
      tot=$((tot + total)); on=$((on + online)); mem=$((mem + msum))
      pm2_eval "$key" "$total" "$online" "$bad" "$rs" "$msum" "$mmax" "$cpu" "$up" "$mmr" "$el" "$mode"
      rwt=$((rwt + P_RW[$key]))
      case "${P_LVL[$key]}" in
        critical) pcrit+=("$key: ${P_WHY[$key]}") ;;
        warning)  pwarn+=("$key: ${P_WHY[$key]}") ;;
      esac
      printf '%s\t%s\t%s\n' "$(date +%s)" "$key" "$rs" >> "$RUN_DIR/.pm2_hist_new"
    done <<<"$rows"

    # PM2 ini harus hidup lagi otomatis setelah reboot, dengan daftar app yang benar
    if [[ "$PM2_CHECK_STARTUP" == 1 && ${#tapps[@]} -gt 0 ]]; then
      if command -v systemctl >/dev/null && [[ "$(sc is-enabled "pm2-$user" 2>/dev/null)" != enabled ]]; then
        glob+=("${tag}PM2 tidak otomatis jalan setelah reboot (pm2-$user.service belum enabled: jalankan 'pm2 startup')")
      fi
      local dump="$PM2_HOME_USED/dump.pm2" unsaved
      if [[ ! -s "$dump" ]]; then glob+=("${tag}belum pernah 'pm2 save': app tidak kembali setelah reboot")
      else
        unsaved=$(comm -23 <(printf '%s\n' "${tapps[@]}" | sort -u) <(jq -r '.[].name' "$dump" 2>/dev/null | sort -u) | tr '\n' ' ')
        [[ -n "${unsaved// /}" ]] && glob+=("${tag}belum di-'pm2 save': ${unsaved% }")
      fi
    fi
    grep -q 'out-of-date' <<<"$PM2_RAW" && glob+=("${tag}PM2 di memori beda versi dengan yang terpasang ('pm2 update' saat maintenance)")
  done <<<"$targets"

  local a; for a in $PM2_APPS; do [[ -z "${seen[$a]:-}" ]] && pcrit+=("$a: tidak ada di PM2 (missing)"); done

  # riwayat restart untuk jendela waktu berikutnya
  if [[ "$DRY_RUN" != 1 && -s "$RUN_DIR/.pm2_hist_new" ]]; then
    local keep=$(( $(date +%s) - PM2_RESTART_WINDOW_MIN * 60 - 300 ))
    { awk -F'\t' -v k="$keep" '$1 >= k' "$STATE_DIR/pm2_hist" 2>/dev/null; cat "$RUN_DIR/.pm2_hist_new"; } > "$STATE_DIR/pm2_hist.tmp" \
      && mv -f "$STATE_DIR/pm2_hist.tmp" "$STATE_DIR/pm2_hist"
  fi

  local tail=""; (( ${#glob[@]} )) && tail=" | $(IFS='|'; echo "${glob[*]}" | sed 's/|/ | /g')"
  local scope="PM2"; (( ntarget > 1 )) && scope="PM2 ($ok_targets/$ntarget daemon)"
  if (( ok_targets == 0 )); then
    push "$TOKEN_PM2" down "CRITICAL $(IFS='|'; echo "${pcrit[*]}" | sed 's/|/ | /g')"
  elif (( ${#pcrit[@]} )); then
    push "$TOKEN_PM2" down "CRITICAL $scope $on/$tot online | $(IFS='|'; echo "${pcrit[*]}" | sed 's/|/ | /g')${pwarn[*]:+ | $(IFS='|'; echo "${pwarn[*]}" | sed 's/|/ | /g')}$tail" "$on"
  elif (( tot == 0 )); then
    push "$TOKEN_PM2" down "CRITICAL $scope tidak ada proses" 0
  elif (( ${#pwarn[@]} || ${#glob[@]} )); then
    push "$TOKEN_PM2" up "WARNING $scope $on/$tot online${pwarn[*]:+ | $(IFS='|'; echo "${pwarn[*]}" | sed 's/|/ | /g')}$tail" "$on"
  else
    push "$TOKEN_PM2" up "OK $scope ${#apps[@]} app, $on/$tot instance online, mem ${mem}MB, restart ${rwt}x/${PM2_RESTART_WINDOW_MIN}m$( (( rwt > 0 )) && echo ' (wajar, mis. deploy)')" "$on"
  fi

  # monitor per app (opsional): "app:TOKEN" atau "label/app:TOKEN"
  local pair app tok k cand
  for pair in $PM2_APP_TOKENS; do
    app="${pair%%:*}"; tok="${pair#*:}"; CHECK="pm2_${app//\//_}"
    k=""
    if (( ntarget > 1 )) && [[ "$app" != */* ]]; then
      # beberapa PM2: label wajib, supaya monitor tidak "pindah" ke app lain bernama sama saat satu PM2 mati
      push "$tok" down "CRITICAL ada $ntarget PM2 di server ini: tulis '$app' sebagai label/$app di PM2_APP_TOKENS"; continue
    elif [[ "$app" == */* && -n "${failed[${app%%/*}]:-}" ]]; then
      push "$tok" down "CRITICAL PM2 '${app%%/*}' tidak merespon (daemon mati?), app $app tidak bisa dicek"; continue
    elif [[ -n "${P_LVL[$app]:-}" ]]; then k="$app"
    else
      for cand in "${!P_LVL[@]}"; do [[ "${cand##*/}" == "$app" ]] && { [[ -z "$k" ]] && k="$cand" || k="AMBIGU"; }; done
    fi
    if (( ok_targets == 0 )); then push "$tok" down "CRITICAL pm2 tidak merespon"
    elif [[ "$k" == AMBIGU ]]; then push "$tok" down "CRITICAL app '$app' ada di beberapa PM2: tulis sebagai label/$app di PM2_APP_TOKENS"
    elif [[ -z "$k" ]]; then push "$tok" down "CRITICAL pm2 app '$app' tidak ditemukan"
    elif [[ "${P_LVL[$k]}" == critical ]]; then push "$tok" down "CRITICAL ${P_SUM[$k]} | ${P_WHY[$k]}" "${P_MEM[$k]}"
    elif [[ "${P_LVL[$k]}" == warning ]]; then push "$tok" up "WARNING ${P_SUM[$k]} | ${P_WHY[$k]}" "${P_MEM[$k]}"
    else push "$tok" up "OK ${P_SUM[$k]}" "${P_MEM[$k]}"; fi
  done
}

# ---------------------------------------------------------------------
# PHP-FPM
# ---------------------------------------------------------------------
check_php() {
  local CHECK=php
  local units=() u bad=() ok=()
  if [[ -n "$PHP_FPM_UNITS" ]]; then read -r -a units <<<"$PHP_FPM_UNITS"
  else
    mapfile -t units < <(sc list-unit-files --no-legend --type=service 'php*-fpm*' 2>/dev/null \
                          | awk '{sub(/\.service$/,"",$1); print $1}' | grep -v '@')
  fi
  if [[ ${#units[@]} -eq 0 ]]; then push "$TOKEN_PHP" down "CRITICAL service php-fpm tidak ditemukan"; return; fi

  for u in "${units[@]}"; do
    # lewati versi yang terinstall tapi memang disabled
    if [[ -z "$PHP_FPM_UNITS" ]] && ! sc is-enabled --quiet "$u" 2>/dev/null; then continue; fi
    if sc is-active --quiet "$u"; then ok+=("$u"); else bad+=("$u($(sc is-active "$u" 2>/dev/null))"); fi
  done
  local workers; workers=$(pgrep -c -f 'php-fpm: pool' 2>/dev/null); workers=${workers:-0}

  local http="" ping="$workers"
  if [[ -n "$PHP_HEALTH_URL" ]]; then
    local body code t
    body=$(curl -sS -m 10 -k -w $'\n%{http_code} %{time_total}' "$PHP_HEALTH_URL" 2>/dev/null) || true
    read -r code t <<<"$(tail -1 <<<"$body")"; body=$(sed '$d' <<<"$body")
    ping=$(awk -v t="${t:-0}" 'BEGIN{printf "%.0f", t*1000}')
    if [[ ! "$code" =~ ^2 ]]; then bad+=("health HTTP ${code:-timeout}")
    elif [[ -n "$PHP_HEALTH_EXPECT" && "$body" != *"$PHP_HEALTH_EXPECT"* ]]; then bad+=("health: teks '$PHP_HEALTH_EXPECT' tidak ada")
    else http=", health ${code} ${ping}ms"; fi
  fi

  if [[ ${#bad[@]} -gt 0 ]]; then push "$TOKEN_PHP" down "CRITICAL PHP-FPM: ${bad[*]}" "$ping"
  elif [[ ${#ok[@]} -eq 0 ]]; then push "$TOKEN_PHP" down "CRITICAL tidak ada php-fpm yang enabled"
  else push "$TOKEN_PHP" up "OK ${ok[*]} active, $workers worker$http" "$ping"; fi
}

# ---------------------------------------------------------------------
# NGINX
# ---------------------------------------------------------------------
check_nginx() {
  local CHECK=nginx
  local bad=() info=() ping=""
  if ! unit_exists "$NGINX_UNIT"; then push "$TOKEN_NGINX" down "CRITICAL service $NGINX_UNIT tidak ditemukan"; return; fi
  if sc is-active --quiet "$NGINX_UNIT"; then info+=("active")
  else bad+=("service $(sc is-active "$NGINX_UNIT" 2>/dev/null)"); fi

  local workers; workers=$(pgrep -c -f 'nginx: worker process' 2>/dev/null); workers=${workers:-0}
  info+=("$workers worker")

  if [[ "$NGINX_CONFIG_TEST" == 1 ]]; then
    local out
    if out=$(timeout 15 nginx -t 2>&1); then info+=("config OK")
    else bad+=("nginx -t GAGAL: $(grep -m1 -E 'emerg|error' <<<"$out" | sed 's/^nginx: //')"); fi
  fi

  if [[ -n "$NGINX_URL" ]]; then
    local code t
    read -r code t <<<"$(curl -s -o /dev/null -m 10 -k -w '%{http_code} %{time_total}' "$NGINX_URL" 2>/dev/null)"
    ping=$(awk -v t="${t:-0}" 'BEGIN{printf "%.0f", t*1000}')
    if [[ -z "$code" || "$code" == 000 || "$code" -ge "$NGINX_FAIL_CODE" ]]; then bad+=("HTTP ${code:-timeout} $NGINX_URL")
    else info+=("HTTP $code ${ping}ms"); fi
  fi

  if [[ ${#bad[@]} -gt 0 ]]; then push "$TOKEN_NGINX" down "CRITICAL NGINX: ${bad[*]}" "$ping"
  else push "$TOKEN_NGINX" up "OK NGINX $(IFS=,; echo "${info[*]}" | sed 's/,/, /g')" "$ping"; fi
}

# ---------------------------------------------------------------------
# MYSQL / MARIADB
# Kredensial di file terpisah (MYSQL_DEFAULTS_FILE, mode 600) dengan user
# monitoring berhak minimum (PROCESS, REPLICATION CLIENT) — A.8.2 / A.5.17
# ---------------------------------------------------------------------
ms_now() { date +%s%N | cut -c1-13; }
join_list() { local IFS='|'; local out="$*"; printf '%s' "${out//|/, }"; }

check_mysql() {
  local CHECK=mysql
  local unit="$MYSQL_UNIT" u client bad=() info=() warn=0
  if [[ -z "$unit" ]]; then for u in mysql mariadb mysqld; do unit_exists "$u" && { unit=$u; break; }; done; fi
  if [[ -z "$unit" ]]; then push "$TOKEN_MYSQL" down "CRITICAL service mysql/mariadb tidak ditemukan (isi MYSQL_UNIT, atau \"none\" untuk MySQL di Docker/remote)"; return; fi
  if [[ "$unit" != none ]] && ! sc is-active --quiet "$unit"; then
    push "$TOKEN_MYSQL" down "CRITICAL service $unit $(sc is-active "$unit" 2>/dev/null)"; return
  fi
  client=$(command -v mysql || command -v mariadb)
  [[ -z "$client" ]] && { push "$TOKEN_MYSQL" down "CRITICAL client mysql/mariadb tidak terinstall"; return; }

  local opts=()
  [[ -r "$MYSQL_DEFAULTS_FILE" ]] && opts=(--defaults-extra-file="$MYSQL_DEFAULTS_FILE")
  opts+=(--connect-timeout=5 -N -B)
  local t0 out rc ms
  t0=$(ms_now)
  out=$(timeout 15 "$client" "${opts[@]}" -e "SHOW GLOBAL STATUS WHERE Variable_name IN
          ('Threads_connected','Threads_running','Uptime','Slow_queries','Aborted_connects');
        SHOW GLOBAL VARIABLES WHERE Variable_name IN ('max_connections','read_only','version');" 2>&1)
  rc=$?; ms=$(( $(ms_now) - t0 ))
  if [[ $rc -ne 0 ]]; then
    push "$TOKEN_MYSQL" down "CRITICAL MySQL tidak bisa konek/query: $(head -1 <<<"$out" | cut -c1-150)"; return
  fi
  declare -A v=(); local k val
  while IFS=$'\t' read -r k val; do [[ -n "$k" ]] && v[$k]="$val"; done <<<"$out"

  # pemakaian koneksi
  local conn="${v[Threads_connected]:-0}" maxc="${v[max_connections]:-0}" cp lv
  cp=$(pct "$conn" "$maxc")
  lv=$(level "$cp" "$MYSQL_CONN_WARN" "$MYSQL_CONN_CRIT")
  case "$lv" in down*) bad+=("koneksi ${conn}/${maxc} (${cp}%)");;
                up\|WARN*) warn=1; info+=("koneksi ${conn}/${maxc} (${cp}%)!");;
                *) info+=("koneksi ${conn}/${maxc}");; esac
  info+=("running ${v[Threads_running]:-?}")

  # slow query & gagal login sejak run sebelumnya
  local sf="$STATE_DIR/mysql_counters" ps pa ds da
  [[ -f "$sf" ]] && read -r ps pa < "$sf"
  ds=$(( ${v[Slow_queries]:-0} - ${ps:-${v[Slow_queries]:-0}} )); da=$(( ${v[Aborted_connects]:-0} - ${pa:-${v[Aborted_connects]:-0}} ))
  (( ds < 0 )) && ds=0; (( da < 0 )) && da=0
  [[ "$DRY_RUN" != 1 ]] && echo "${v[Slow_queries]:-0} ${v[Aborted_connects]:-0}" > "$sf"
  (( ds > 0 )) && info+=("+$ds slow query")
  if (( da >= MYSQL_ABORTED_WARN )); then warn=1; info+=("+$da koneksi gagal/ditolak!"); fi

  # replikasi (hanya bila server ini replica)
  local repl
  repl=$(timeout 10 "$client" "${opts[@]}" -e 'SHOW REPLICA STATUS\G' 2>/dev/null) \
    || repl=$(timeout 10 "$client" "${opts[@]}" -e 'SHOW SLAVE STATUS\G' 2>/dev/null)
  if grep -qE '(Slave|Replica)_IO_Running' <<<"$repl"; then
    local io sq lag
    io=$(awk -F': ' '/(Slave|Replica)_IO_Running:/{print $2; exit}' <<<"$repl")
    sq=$(awk -F': ' '/(Slave|Replica)_SQL_Running:/{print $2; exit}' <<<"$repl")
    lag=$(awk -F': ' '/Seconds_Behind_(Master|Source):/{print $2; exit}' <<<"$repl")
    if [[ "$io" != Yes || "$sq" != Yes ]]; then bad+=("replikasi berhenti (IO=$io SQL=$sq)")
    elif [[ "$lag" == NULL || -z "$lag" ]]; then bad+=("lag replikasi tidak diketahui")
    elif (( lag >= MYSQL_REPL_LAG_CRIT )); then bad+=("lag replikasi ${lag}s")
    elif (( lag >= MYSQL_REPL_LAG_WARN )); then warn=1; info+=("lag ${lag}s!")
    else info+=("replica lag ${lag}s"); fi
  fi

  local up_d=$(( ${v[Uptime]:-0} / 86400 )) label="$unit active"
  [[ "$unit" == none ]] && label="(docker/remote) terhubung"
  info+=("query ${ms}ms" "up ${up_d}d" "${v[version]:-}")
  [[ "${v[read_only]:-OFF}" == ON ]] && info+=("read_only")
  if [[ ${#bad[@]} -gt 0 ]]; then push "$TOKEN_MYSQL" down "CRITICAL MySQL: $(join_list "${bad[@]}") | $(join_list "${info[@]}")" "$ms"
  elif [[ $warn == 1 ]]; then push "$TOKEN_MYSQL" up "WARNING MySQL $label, $(join_list "${info[@]}")" "$ms"
  else push "$TOKEN_MYSQL" up "OK MySQL $label, $(join_list "${info[@]}")" "$ms"; fi
}

# ---------------------------------------------------------------------
# REDIS
# Password dibaca dari file (REDIS_PASSWORD_FILE, mode 600) dan dikirim lewat
# env REDISCLI_AUTH, tidak terlihat di daftar proses (A.5.17)
# ---------------------------------------------------------------------
check_redis() {
  local CHECK=redis
  local unit="$REDIS_UNIT" u bad=() info=() warn=0
  if [[ -z "$unit" ]]; then for u in redis-server redis valkey-server valkey; do unit_exists "$u" && { unit=$u; break; }; done; fi
  if [[ -z "$unit" ]]; then push "$TOKEN_REDIS" down "CRITICAL service redis tidak ditemukan (isi REDIS_UNIT, atau \"none\" untuk Redis di Docker/remote)"; return; fi
  if [[ "$unit" != none ]] && ! sc is-active --quiet "$unit"; then
    push "$TOKEN_REDIS" down "CRITICAL service $unit $(sc is-active "$unit" 2>/dev/null)"; return
  fi
  command -v redis-cli >/dev/null || { push "$TOKEN_REDIS" down "CRITICAL redis-cli tidak terinstall"; return; }

  local args=(-h "$REDIS_HOST" -p "$REDIS_PORT" --no-auth-warning)
  [[ -n "$REDIS_USER" ]] && args+=(--user "$REDIS_USER")
  [[ "$REDIS_TLS" == 1 ]] && args+=(--tls)
  local auth=""; [[ -r "$REDIS_PASSWORD_FILE" ]] && auth=$(head -1 "$REDIS_PASSWORD_FILE")
  local t0 pong ms inf
  t0=$(ms_now)
  pong=$(REDISCLI_AUTH="$auth" timeout 5 redis-cli "${args[@]}" PING 2>&1 | tr -d '\r')
  ms=$(( $(ms_now) - t0 ))
  if [[ "$pong" != PONG ]]; then push "$TOKEN_REDIS" down "CRITICAL Redis PING gagal ($REDIS_HOST:$REDIS_PORT): $(head -1 <<<"$pong" | cut -c1-150)"; return; fi
  inf=$(REDISCLI_AUTH="$auth" timeout 5 redis-cli "${args[@]}" INFO 2>/dev/null | tr -d '\r')
  ri() { awk -F: -v k="$1" '$1==k{print $2; exit}' <<<"$inf"; }

  # memori: terhadap maxmemory, atau terhadap RAM server bila maxmemory tidak diset
  local used max mp basis
  used=$(ri used_memory); max=$(ri maxmemory)
  if [[ "${max:-0}" -gt 0 ]]; then basis="maxmemory $(human_kb $((max/1024)))"
  else max=$(( $(meminfo MemTotal) * 1024 )); basis="RAM server (maxmemory tidak diset)"; fi
  mp=$(pct "${used:-0}" "$max")
  case "$(level "$mp" "$REDIS_MEM_WARN" "$REDIS_MEM_CRIT")" in
    down*) bad+=("memori ${mp}% dari $basis");;
    up\|WARN*) warn=1; info+=("mem $(ri used_memory_human) (${mp}% $basis)!");;
    *) info+=("mem $(ri used_memory_human) (${mp}%)");;
  esac

  # persistence: kegagalan simpan = risiko kehilangan data
  local rdb aof_on aof
  rdb=$(ri rdb_last_bgsave_status); aof_on=$(ri aof_enabled); aof=$(ri aof_last_write_status)
  [[ -n "$rdb" && "$rdb" != ok ]] && bad+=("RDB save gagal ($rdb)")
  [[ "$aof_on" == 1 && "$aof" != ok ]] && bad+=("AOF write gagal ($aof)")

  # replikasi
  if [[ "$(ri role)" == slave ]]; then
    [[ "$(ri master_link_status)" != up ]] && bad+=("link ke master $(ri master_link_status)") || info+=("replica link up")
  fi

  # key terbuang (eviction) & koneksi ditolak sejak run sebelumnya
  local sf="$STATE_DIR/redis_counters" pe pr de dr ev rj
  ev=$(ri evicted_keys); rj=$(ri rejected_connections)
  [[ -f "$sf" ]] && read -r pe pr < "$sf"
  de=$(( ${ev:-0} - ${pe:-${ev:-0}} )); dr=$(( ${rj:-0} - ${pr:-${rj:-0}} ))
  (( de < 0 )) && de=0; (( dr < 0 )) && dr=0
  [[ "$DRY_RUN" != 1 ]] && echo "${ev:-0} ${rj:-0}" > "$sf"
  (( de > 0 )) && { warn=1; info+=("+$de key di-evict!"); }
  (( dr > 0 )) && { warn=1; info+=("+$dr koneksi ditolak!"); }

  info+=("$(ri connected_clients) client" "ping ${ms}ms" "v$(ri redis_version)")
  local label="$unit active"; [[ "$unit" == none ]] && label="$REDIS_HOST:$REDIS_PORT terhubung"
  if [[ ${#bad[@]} -gt 0 ]]; then push "$TOKEN_REDIS" down "CRITICAL Redis: $(join_list "${bad[@]}") | $(join_list "${info[@]}")" "$ms"
  elif [[ $warn == 1 ]]; then push "$TOKEN_REDIS" up "WARNING Redis $label, $(join_list "${info[@]}")" "$ms"
  else push "$TOKEN_REDIS" up "OK Redis $label, $(join_list "${info[@]}")" "$ms"; fi
}

# ---------------------------------------------------------------------
# SINKRONISASI WAKTU (A.8.17) — timestamp log hanya sah bila jam akurat
# ---------------------------------------------------------------------
check_time() {
  local CHECK=time
  local synced="" ntp="" off_ms="" src="" tz o st tr peer
  tz="$(date +%Z) $(date +%:z)"
  local tdc=0 rc
  command -v timedatectl >/dev/null && tdc=1
  if (( tdc )); then
    synced=$(timeout "$CMD_TIMEOUT" timedatectl show -p NTPSynchronized --value 2>/dev/null); rc=$?
    (( rc == 124 )) && tdc=0          # timedatectl macet: jangan dipanggil lagi di run ini
    (( tdc )) && ntp=$(timeout "$CMD_TIMEOUT" timedatectl show -p NTP --value 2>/dev/null)
    if (( tdc )) && [[ -z "$synced" ]]; then
      # systemd < 239 (Ubuntu 18.04 dan lebih lama) belum punya `timedatectl show`
      st=$(timeout "$CMD_TIMEOUT" timedatectl status 2>/dev/null)
      synced=$(awk -F': *' '/(System clock|NTP) synchronized/{print $2; exit}' <<<"$st")
      ntp=$(awk -F': *' '/NTP service|Network time on|systemd-timesyncd.service active/{print $2; exit}' <<<"$st")
      case "$ntp" in active) ntp=yes ;; inactive) ntp=no ;; esac
    fi
  fi
  if command -v chronyc >/dev/null && tr=$(timeout 5 chronyc -n tracking 2>/dev/null) && [[ -n "$tr" ]]; then
    off_ms=$(awk -F': *' '/^System time/{split($2,a," "); v=a[1]*1000; if (a[3]=="slow") v=-v; printf "%.0f", v}' <<<"$tr")
    src=$(awk -F': *' '/^Reference ID/{print $2}' <<<"$tr" | sed 's/.*(\(.*\))/\1/')
    if [[ -z "$synced" ]]; then
      if grep -q '^Leap status *: Normal' <<<"$tr"; then synced=yes; else synced=no; fi
      ntp=chrony
    fi
  elif (( tdc )) && o=$(timeout "$CMD_TIMEOUT" timedatectl timesync-status 2>/dev/null) && [[ -n "$o" ]]; then
    off_ms=$(awk -F': *' '/Offset/{v=$2; sub(/^\+/,"",v); m=1000;
      if (v ~ /us$/) m=0.001; else if (v ~ /ms$/) m=1; else if (v ~ /min$/) m=60000;
      sub(/[a-z]+$/,"",v); printf "%.0f", v*m; exit}' <<<"$o")
    src=$(awk -F': *' '/Server/{print $2; exit}' <<<"$o")
  elif command -v ntpq >/dev/null && o=$(timeout 5 ntpq -pn 2>/dev/null); then
    peer=$(awk '/^\*/{print; exit}' <<<"$o")              # '*' = peer yang dipakai ntpd
    if [[ -n "$peer" ]]; then
      off_ms=$(awk '{printf "%.0f", $9}' <<<"$peer"); src=$(awk '{print substr($1,2)}' <<<"$peer")
      [[ -z "$synced" ]] && { synced=yes; ntp=ntpd; }
    elif [[ -z "$synced" ]]; then synced=no; ntp=ntpd
    fi
  fi
  if [[ -z "$synced" ]]; then
    push "$TOKEN_TIME" down "CRITICAL sinkronisasi waktu tidak dapat diverifikasi (timedatectl/chronyc/ntpq tidak tersedia atau macet)"; return
  fi
  local abs="${off_ms#-}"
  if [[ "$synced" != yes ]]; then
    push "$TOKEN_TIME" down "CRITICAL waktu TIDAK tersinkron NTP (NTP service=${ntp:-?}), zona $tz" "${abs:-}"
  elif [[ -n "$abs" && "$abs" -gt "$TIME_MAX_OFFSET_MS" ]]; then
    push "$TOKEN_TIME" down "CRITICAL offset waktu ${off_ms}ms melebihi batas ${TIME_MAX_OFFSET_MS}ms (sumber ${src:-?})" "$abs"
  else
    push "$TOKEN_TIME" up "OK waktu tersinkron NTP, offset ${off_ms:-?}ms, sumber ${src:-?}, zona $tz" "${abs:-0}"
  fi
}

# ---------------------------------------------------------------------
# LAPORAN (klausul 9.1 / A.8.6) & VERIFIKASI LOG (A.8.15)
# ---------------------------------------------------------------------
log_files() { # urut dari paling lama ke terbaru
  ls -1 "$LOG_DIR"/audit.log.* 2>/dev/null | sort -V -r
  [[ -f "$AUDIT_LOG" ]] && echo "$AUDIT_LOG"
}

cmd_report() {
  local days="${1:-30}" fmt="${2:-text}" since now files
  [[ "$days" =~ ^[0-9]+$ ]] || { echo "Pemakaian: kuma-agent.sh report [hari] [text|csv]" >&2; exit 1; }
  now=$(date +%s); since=$(( now - days*86400 ))
  mapfile -t files < <(log_files)
  [[ ${#files[@]} -eq 0 ]] && { echo "Belum ada audit log di $LOG_DIR" >&2; exit 1; }

  if [[ "$fmt" != csv ]]; then
    echo "LAPORAN MONITORING — host: $HOST"
    echo "Periode : $(date -d "@$since" +%Y-%m-%dT%H:%M:%S%:z) s/d $(now_iso)  ($days hari)"
    echo "Dibuat  : $(now_iso) oleh kuma-agent $AGENT_VERSION"
    echo
  fi
  zcat -f "${files[@]}" 2>/dev/null | jq -r --argjson s "$since" '
      select(.epoch >= $s and .type=="check" and .status!="disabled")
      | [.check, .status, .severity, (.value // "" | tostring), (.state_change // ""), (.epoch|tostring)] | @tsv' |
  awk -F'\t' -v now="$now" -v since="$since" -v fmt="$fmt" '
    { c=$1; n[c]++; if ($2=="up") up[c]++; if ($3=="warning") w[c]++;
      if ($5 ~ /->down$/) inc[c]++;
      if (!(c in first) || $6<first[c]) first[c]=$6;
      if ($4 ~ /^-?[0-9.]+$/) { v=$4+0; cnt[c]++; sum[c]+=v;
        if (!(c in mn) || v<mn[c]) mn[c]=v; if (!(c in mx) || v>mx[c]) mx[c]=v } }
    END {
      if (fmt=="csv") print "check,sampel,cakupan_pct,ketersediaan_pct,warning,insiden,nilai_min,nilai_rata2,nilai_maks";
      else { printf "%-14s %7s %8s %9s %7s %8s %8s %8s %8s\n","CHECK","SAMPEL","CAKUPAN","TERSEDIA","WARNING","INSIDEN","MIN","RATA2","MAKS";
             printf "%-14s %7s %8s %9s %7s %8s %8s %8s %8s\n","-----","------","-------","--------","-------","-------","---","-----","----" }
      for (c in n) {
        start = (first[c] > since) ? first[c] : since; expct=(now-start)/60; if (expct<1) expct=1;
        cov = n[c]*100/expct; if (cov>100) cov=100;
        av = up[c]*100/n[c];
        a = (c in cnt) ? sprintf("%.1f", sum[c]/cnt[c]) : "-";
        lo = (c in mn) ? mn[c] : "-"; hi = (c in mx) ? mx[c] : "-";
        if (fmt=="csv") printf "%s,%d,%.2f,%.3f,%d,%d,%s,%s,%s\n", c,n[c],cov,av,w[c],inc[c],lo,a,hi;
        else printf "%-14s %7d %7.1f%% %8.3f%% %7d %8d %8s %8s %8s\n", c,n[c],cov,av,w[c],inc[c],lo,a,hi
      } }' | { if [[ "$fmt" == csv ]]; then cat; else { read -r h1; read -r h2; echo "$h1"; echo "$h2"; sort; }; fi; }

  if [[ "$fmt" != csv ]]; then
    echo
    echo "Keterangan: CAKUPAN = sampel diterima vs seharusnya (1/menit); <100% berarti agent/VM tidak berjalan."
    echo "            TERSEDIA = persentase sampel berstatus UP. INSIDEN = jumlah perubahan status ke DOWN."
    echo
    echo "EVENT KEAMANAN & PERUBAHAN (periode ini):"
    zcat -f "${files[@]}" 2>/dev/null | jq -r --argjson s "$since" '
        select(.epoch >= $s and .type=="event" and ((.event=="incident_open" or .event=="incident_close")|not))
        | "  \(.ts)  \(.severity|ascii_upcase)  \(.event)  \(.message)"' | tail -n 50
    echo
    echo "INSIDEN (50 terakhir):"
    zcat -f "${files[@]}" 2>/dev/null | jq -r --argjson s "$since" '
        select(.epoch >= $s and .type=="event" and (.event=="incident_open" or .event=="incident_close"))
        | "  \(.ts)  \(if .event=="incident_open" then "DOWN" else "UP  " end)  \(.message)"' | tail -n 50
  fi
}

verify_stream() { # stdin = baris audit log; LAST_HASH di env (opsional)
  perl -MDigest::SHA=sha256_hex -ne '
    BEGIN { $n=0; $bad=0; $prev=undef }
    chomp; $n++;
    if (!/^(.*),"hash":"([0-9a-f]{64})"\}$/) { print "  baris $n: format rusak\n"; $bad++; $prev=undef; next }
    my ($body,$h)=($1."}",$2);
    if (sha256_hex($body) ne $h) { print "  baris $n: hash tidak cocok -> isi baris diubah\n"; $bad++ }
    my ($p)=$body=~/"prev_hash":"([^"]+)"\}$/;
    if (defined $prev && $p ne $prev) { print "  baris $n: rantai hash putus -> ada baris dihapus/disisipkan\n"; $bad++ }
    $prev=$h;
    END { if (($ENV{LAST_HASH}//"") ne "" && defined $prev && $prev ne $ENV{LAST_HASH}) {
            print "  akhir log: hash terakhir tidak sama dengan catatan agent -> baris terakhir dihapus/log dipotong\n"; $bad++ }
          if ($n==0 && ($ENV{LAST_HASH}//"") ne "" && $ENV{EXPECT_LINES}) { print "  audit log kosong padahal agent punya catatan -> log dihapus\n"; $bad++ }
          print "$n baris diperiksa, $bad masalah ditemukan.\n"; print $bad ? "HASIL: TIDAK VALID\n" : "HASIL: VALID, log utuh\n"; exit($bad?1:0) }'
}

cmd_verify() {
  local files; mapfile -t files < <(log_files)
  [[ ${#files[@]} -eq 0 ]] && { echo "Belum ada audit log di $LOG_DIR" >&2; exit 1; }
  command -v perl >/dev/null || { echo "perl diperlukan untuk verifikasi" >&2; exit 1; }
  echo "Memeriksa ${#files[@]} file audit log..."
  zcat -f "${files[@]}" | LAST_HASH="$(cat "$STATE_DIR/audit_last_hash" 2>/dev/null || true)" verify_stream
}

# ---------------------------------------------------------------------
# SECURITY (A.8.15, A.8.9, A.5.25) — event keamanan yang belum ditinjau,
# integritas audit log, dan izin file config, dalam satu monitor Kuma.
# ---------------------------------------------------------------------
check_security() {
  local CHECK=security
  local problems=() info=() pending=0 out lines=0

  # a. integritas audit log aktif (dikunci supaya tidak bentrok dengan penulisan)
  if [[ -f "$AUDIT_LOG" ]] && command -v perl >/dev/null; then
    out=$( (
      flock -w 15 9 || exit 3
      LAST_HASH="$(cat "$STATE_DIR/audit_last_hash" 2>/dev/null || true)" verify_stream < "$AUDIT_LOG"
    ) 9>"$STATE_DIR/audit.lock" )
    local rc=$?
    lines=$(grep -oE '^[0-9]+ baris' <<<"$out" | grep -oE '^[0-9]+')
    local last_int; last_int=$(cat "$STATE_DIR/log_integrity_state" 2>/dev/null || echo ok)
    if [[ $rc -eq 1 ]]; then
      problems+=("audit log TIDAK UTUH ($(grep -m1 '^  ' <<<"$out" | sed 's/^ *//'))")
      [[ "$last_int" == ok ]] && event log_integrity critical "Verifikasi audit log gagal: $(grep '^  ' <<<"$out" | head -3 | sed 's/^ *//' | paste -sd';')"
      [[ "$DRY_RUN" != 1 ]] && echo bad > "$STATE_DIR/log_integrity_state"
    else
      info+=("audit log utuh (${lines:-0} baris)")
      [[ "$DRY_RUN" != 1 ]] && echo ok > "$STATE_DIR/log_integrity_state"
    fi
  elif [[ -s "$STATE_DIR/audit_last_hash" && ! -f "$AUDIT_LOG" ]] && ! ls "$LOG_DIR"/audit.log.* >/dev/null 2>&1; then
    problems+=("audit log HILANG ($AUDIT_LOG)")
  fi

  # a2. audit log gagal ditulis (disk penuh / izin)
  if [[ -e "$AUDIT_FAIL_FLAG" ]]; then
    problems+=("audit log GAGAL ditulis sejak $(cat "$AUDIT_FAIL_FLAG" 2>/dev/null) (disk penuh / izin $LOG_DIR?)")
  fi

  # b. kondisi yang masih berlangsung
  config_perm_insecure && problems+=("izin config tidak aman")
  local sec_f sp so
  for sec_f in "$MYSQL_DEFAULTS_FILE" "$REDIS_PASSWORD_FILE"; do
    [[ -f "$sec_f" ]] || continue
    read -r sp so < <(stat -c '%a %U' "$sec_f")
    [[ "$so" != root || "${sp: -1}" != 0 || "${sp: -2:1}" != 0 ]] && problems+=("izin $(basename "$sec_f") tidak aman (mode $sp, owner $so; harus 600 root)")
  done
  [[ "$ALLOW_INSECURE_HTTP" == 1 ]] && info+=("PERINGATAN ALLOW_INSECURE_HTTP=1")

  # c. event keamanan yang belum ditinjau
  if [[ -s "$STATE_DIR/security_pending" ]]; then
    pending=$(wc -l < "$STATE_DIR/security_pending")
    local summary
    summary=$(jq -r '"\(.event) \(.ts[11:16])"' "$STATE_DIR/security_pending" | sort | uniq -c | awk '{c=$1; $1=""; sub(/^ /,""); printf "%s%s", (NR>1?", ":""), (c>1? $0" x"c : $0)}')
    problems+=("$pending event belum ditinjau: $summary → jalankan: kuma-agent.sh ack \"catatan\"")
  fi

  local cfg; cfg=$(cut -c1-12 "$STATE_DIR/config_hash" 2>/dev/null)
  info+=("config sha256 ${cfg:-?}")
  if [[ ${#problems[@]} -gt 0 ]]; then
    push "$TOKEN_SECURITY" down "CRITICAL $(IFS='|'; echo "${problems[*]}" | sed 's/|/ | /g')" "$pending"
  elif [[ "$ALLOW_INSECURE_HTTP" == 1 ]]; then
    push "$TOKEN_SECURITY" up "WARNING tidak ada event terbuka | $(IFS='|'; echo "${info[*]}" | sed 's/|/ | /g')" 0
  else
    push "$TOKEN_SECURITY" up "OK tidak ada event keamanan terbuka | $(IFS='|'; echo "${info[*]}" | sed 's/|/ | /g')" 0
  fi
}

# ---------------------------------------------------------------------
# MODE RINGKAS — gabungkan beberapa check jadi 1 monitor Kuma
# ---------------------------------------------------------------------
push_group() { # push_group NAMA TOKEN "daftar check" tampilkan_nilai(0/1)
  local name="$1" token="$2" list="$3" showval="$4"
  local CHECK="group_$name"
  local bad=() warn=() ok=() missing=() worst=0 c f st sev val raw body
  local eC="🔴" eW="⚠️" eO="✅"
  [[ "${MSG_EMOJI:-1}" != 1 ]] && { eC="[CRIT]"; eW="[WARN]"; eO="[OK]"; }
  for c in $list; do
    f="$RUN_DIR/$c"
    [[ -f "$f" ]] || { missing+=("$c"); continue; }
    IFS=$'\x1f' read -r st sev val raw < "$f"
    body="${raw#OK }"; body="${body#WARNING }"; body="${body#CRITICAL }"
    (( ${#body} > 90 )) && body="${body:0:87}..."
    case "$sev" in
      critical) bad+=("$eC $body");;
      warning)  warn+=("$eW $body");;
      *) if [[ "$showval" == 1 && -n "$val" ]]; then ok+=("$c $val%"); else ok+=("$c"); fi;;
    esac
    [[ "$val" =~ ^[0-9]+$ ]] && (( val > worst )) && worst=$val
  done
  local okpart="" n=$(( ${#bad[@]} + ${#warn[@]} ))
  [[ ${#ok[@]} -gt 0 ]] && okpart="$eO $(IFS='|'; echo "${ok[*]}" | sed 's/|/ · /g')"
  local parts=("${bad[@]}" "${warn[@]}"); [[ -n "$okpart" ]] && parts+=("$okpart")
  local joined; joined=$(IFS=$'\x1f'; echo "${parts[*]}" | sed $'s/\x1f/ | /g')
  local ping="$n"; [[ "$showval" == 1 ]] && ping="$worst"

  if [[ ${#bad[@]} -eq 0 && ${#warn[@]} -eq 0 && ${#ok[@]} -eq 0 ]]; then
    push "$token" down "CRITICAL tidak ada hasil check ($list)" 0
  elif [[ ${#bad[@]} -gt 0 ]]; then
    push "$token" down "CRITICAL $n masalah | $joined" "$ping"
  elif [[ ${#warn[@]} -gt 0 ]]; then
    push "$token" up "WARNING $n peringatan | $joined" "$ping"
  else
    push "$token" up "OK semua normal | $(IFS='|'; echo "${ok[*]}" | sed 's/|/ · /g')" "$ping"
  fi
}

cmd_security() { # tampilkan event yang menunggu review
  if [[ ! -s "$STATE_DIR/security_pending" ]]; then echo "Tidak ada event keamanan yang menunggu review."; return 0; fi
  echo "Event keamanan menunggu review ($(wc -l < "$STATE_DIR/security_pending")):"
  jq -r '"  \(.ts)  \(.severity|ascii_upcase)  \(.event)\n      \(.message)"' "$STATE_DIR/security_pending"
  echo
  echo "Setelah ditindaklanjuti, tandai sudah ditinjau:"
  echo "  sudo kuma-agent.sh ack \"<apa yang dicek / dilakukan, nomor tiket>\""
}

cmd_quarantine() { # pindahkan audit log yang rusak ke karantina sebagai barang bukti
  local note="${1:-}" reviewer dest ts
  [[ $EUID -eq 0 ]] || { echo "quarantine harus dijalankan sebagai root (sudo)" >&2; exit 1; }
  [[ ${#note} -ge 10 ]] || { echo "Wajib isi catatan investigasi (min. 10 karakter). Contoh: sudo kuma-agent.sh quarantine \"Investigasi INC-0042\"" >&2; exit 1; }
  [[ -f "$AUDIT_LOG" ]] || { echo "Tidak ada $AUDIT_LOG" >&2; exit 1; }
  reviewer="${SUDO_USER:-$(id -un)}"; ts=$(date +%Y%m%dT%H%M%S)
  mkdir -p "$LOG_DIR/quarantine"; chmod 0750 "$LOG_DIR/quarantine"
  dest="$LOG_DIR/quarantine/audit.log.$ts.tampered"
  (
    flock -w 15 9 || exit 1
    local sha; sha=$(sha256sum "$AUDIT_LOG" | cut -d' ' -f1)
    mv "$AUDIT_LOG" "$dest"; chmod 0440 "$dest"
    printf '%s  %s\n' "$sha" "$(basename "$dest")" > "$dest.sha256"; chmod 0440 "$dest.sha256"
    echo ok > "$STATE_DIR/log_integrity_state"
    echo "$sha" > "$STATE_DIR/quarantine_last_sha"
  ) 9>"$STATE_DIR/audit.lock" || exit 1
  event log_quarantine warning "Audit log dikarantina oleh $reviewer ke $dest: $note" \
    "$(jq -nc --arg r "$reviewer" --arg nt "$note" --arg f "$dest" --arg h "$(cat "$STATE_DIR/quarantine_last_sha")" '{reviewer:$r, note:$nt, file:$f, file_sha256:$h}')"
  echo "OK: log rusak dipindah ke $dest (read-only, sha256 dicatat). Log baru dimulai."
  echo "Lanjutkan: sudo kuma-agent.sh ack \"<hasil investigasi>\" untuk menutup event log_integrity."
}

cmd_ack() { # ack "catatan review"
  local note="${1:-}" reviewer
  [[ $EUID -eq 0 ]] || { echo "ack harus dijalankan sebagai root (sudo)" >&2; exit 1; }
  [[ -n "$note" ]] || { echo "Wajib isi catatan. Contoh: sudo kuma-agent.sh ack \"Perubahan config TOKEN_TIME, tiket CHG-1023\"" >&2; exit 1; }
  [[ ${#note} -ge 10 ]] || { echo "Catatan terlalu singkat (minimal 10 karakter), jelaskan apa yang ditinjau." >&2; exit 1; }
  if [[ ! -s "$STATE_DIR/security_pending" ]]; then echo "Tidak ada event yang perlu di-ack."; return 0; fi
  reviewer="${SUDO_USER:-$(id -un)}"
  local items n
  (
    flock -w 15 8 || exit 1
    items=$(jq -sc '.' "$STATE_DIR/security_pending"); n=$(jq 'length' <<<"$items")
    event security_ack info "$n event keamanan ditinjau oleh $reviewer: $note" \
      "$(jq -nc --arg r "$reviewer" --arg nt "$note" --argjson it "$items" '{reviewer:$r, note:$nt, reviewed_events:$it}')"
    : > "$STATE_DIR/security_pending"
    echo "OK: $n event ditandai sudah ditinjau oleh $reviewer. Monitor Security kembali UP pada run berikutnya (≤ 1 menit)."
  ) 8>"$STATE_DIR/security.lock"
}

# ---------------------------------------------------------------------
# CHECK DINONAKTIFKAN (mis. server tanpa nginx) — lihat DISABLED_CHECKS
# ---------------------------------------------------------------------
is_disabled() { [[ " $DISABLED_CHECKS " == *" $1 "* ]]; }

push_disabled() { # push_disabled CHECK
  local CHECK="$1" PUSH_DISABLED=1 var="${TOK[$1]}"
  local name; name=$(tr '[:lower:]' '[:upper:]' <<<"$1")
  if [[ "$DISABLED_PUSH" == 1 ]]; then
    push "${!var}" up "DISABLED $name dinonaktifkan di server ini (DISABLED_CHECKS), tidak dimonitor"
  elif [[ "$DRY_RUN" == 1 && "${QUIET_DETAIL:-0}" != 1 ]]; then
    printf '%-4s %-8s ping=%-6s %s\n' off info - "[$HOST] $name dinonaktifkan, tidak ada push (Pause monitor ini di Kuma)"
  fi
}

# ---------------------------------------------------------------------
# KEANDALAN: watchdog per check, isolasi error, ringkasan run
# Setiap check jalan di proses sendiri. Kalau crash, tetap dikirim DOWN
# dengan pesan error-nya. Kalau macet lebih dari CHECK_TIMEOUT detik,
# prosesnya (beserta anak-anaknya) dihentikan dan monitornya dikirim DOWN.
# Check lain tidak ikut terganggu.
# ---------------------------------------------------------------------
declare -A RUNNING=()     # pid -> nama check
TIMED_OUT=()

tree_pids() { local p="$1" c; echo "$p"; for c in $(pgrep -P "$p" 2>/dev/null); do tree_pids "$c"; done; }

kill_tree() { # hentikan proses & semua turunannya: TERM, lalu KILL setelah 1 detik
  local pids; pids=$(tree_pids "$1" | tr '\n' ' ')
  # shellcheck disable=SC2086
  kill -TERM $pids 2>/dev/null; sleep 1
  # shellcheck disable=SC2086
  kill -KILL $pids 2>/dev/null
  return 0
}

fallback_push() { # fallback_push CHECK "pesan" -> kirim DOWN ke monitor check tsb
  local CHECK="$1" var="${TOK[$1]:-}" tok=""
  [[ -n "$var" ]] && tok="${!var:-}"
  push "$tok" down "CRITICAL $2"
}

run_one() { # dijalankan di subshell latar belakang
  local c="$1" errf="$RUN_DIR/.$1.err" rc var tok="" last
  ( "check_$c" ) 2>"$errf"
  rc=$?
  var="${TOK[$c]:-}"; [[ -n "$var" ]] && tok="${!var:-}"
  if [[ ! -e "$RUN_DIR/$c" ]] && [[ $rc -ne 0 || -n "$tok" ]]; then
    last=$(grep -v '^[[:space:]]*$' "$errf" 2>/dev/null | tail -1 | cut -c1-160)
    fallback_push "$c" "check $c gagal dijalankan (exit $rc)${last:+: $last}"
    [[ "$DRY_RUN" != 1 ]] && event check_error warning "Check $c gagal (exit $rc): ${last:-tanpa pesan}" "$(jq -nc --arg c "$c" '{check:$c}')"
  fi
  [[ -s "$errf" ]] && sed "s/^/[$c] /" "$errf" >&2   # tetap terlihat di journalctl
  return 0
}

start_check() {
  ( exec 7>&-; run_one "$1" ) &     # fd 7 = run lock, jangan diwariskan ke proses check
  RUNNING[$!]="$1"
}

wait_checks() { # tunggu semua check yang berjalan, maksimal CHECK_TIMEOUT detik
  local deadline=$(( SECONDS + CHECK_TIMEOUT )) pid c
  while (( ${#RUNNING[@]} > 0 )); do
    for pid in "${!RUNNING[@]}"; do
      if ! kill -0 "$pid" 2>/dev/null; then wait "$pid" 2>/dev/null; unset "RUNNING[$pid]"; fi
    done
    (( ${#RUNNING[@]} == 0 )) && break
    if (( SECONDS >= deadline )); then
      for pid in "${!RUNNING[@]}"; do
        c="${RUNNING[$pid]}"
        kill_tree "$pid"; wait "$pid" 2>/dev/null; unset "RUNNING[$pid]"
        TIMED_OUT+=("$c")
        [[ -e "$RUN_DIR/$c" ]] || fallback_push "$c" "check $c tidak selesai dalam ${CHECK_TIMEOUT} detik dan dihentikan (proses macet?)"
        [[ "$DRY_RUN" != 1 ]] && event check_timeout warning "Check $c dihentikan setelah ${CHECK_TIMEOUT} detik" "$(jq -nc --arg c "$c" '{check:$c}')"
      done
      break
    fi
    sleep 0.2
  done
}

write_run_summary() { # ringkasan run terakhir untuk `kuma-agent.sh status`
  [[ "$DRY_RUN" == 1 ]] && return 0
  local f c st sev val raw checks='{}' to
  for f in "$RUN_DIR"/*; do
    [[ -f "$f" ]] || continue
    c="${f##*/}"
    IFS=$'\x1f' read -r st sev val raw < "$f"
    checks=$(jq -c --arg c "$c" --arg st "$st" --arg sv "$sev" --arg v "$val" --arg m "$raw" \
             '. + {($c): {status:$st, severity:$sv, value:$v, message:$m}}' <<<"$checks")
  done
  to=$(printf '%s\n' "${TIMED_OUT[@]:+${TIMED_OUT[@]}}" | jq -R . | jq -sc 'map(select(. != ""))')
  jq -n --arg ts "$(now_iso)" --argjson ep "$(date +%s)" --argjson d "$SECONDS" --argjson sp "${SPREAD_SLEPT:-0}" \
        --arg v "$AGENT_VERSION" --arg mode "$MONITOR_MODE" --argjson c "$checks" --argjson to "$to" \
     '{ts:$ts, epoch:$ep, duration_s:$d, spread_s:$sp, agent:$v, mode:$mode, checks:$c, timed_out:$to}' \
     > "$STATE_DIR/last_run.json.tmp" 2>/dev/null && mv -f "$STATE_DIR/last_run.json.tmp" "$STATE_DIR/last_run.json"
}

# ---------------------------------------------------------------------
# kuma-agent.sh status — kesehatan agent sendiri
# ---------------------------------------------------------------------
cmd_status() {
  local f="$STATE_DIR/last_run.json" rc=0 age now
  echo "kuma-agent $AGENT_VERSION — host $HOST — mode $MONITOR_MODE"
  if command -v systemctl >/dev/null; then
    local ta tn
    ta=$(sc is-active kuma-agent.timer 2>/dev/null); tn=$(sc show kuma-agent.timer -p NextElapseUSecRealtime --value 2>/dev/null)
    printf 'Timer      : %s, run berikutnya %s\n' "${ta:-?}" "${tn:-?}"
  fi
  if [[ ! -s "$f" ]]; then echo "Run terakhir: belum ada (agent belum pernah jalan)"; return 1; fi
  now=$(date +%s); age=$(( now - $(jq -r '.epoch' "$f") ))
  printf 'Run terakhir: %s (%s detik lalu), durasi %s detik (termasuk jeda sebar %s detik)\n' \
    "$(jq -r '.ts' "$f")" "$age" "$(jq -r '.duration_s' "$f")" "$(jq -r '.spread_s' "$f")"
  echo
  jq -r '.checks | to_entries | sort_by(.key)[] |
         [.key, .value.status, .value.severity, .value.message[0:90]] | @tsv' "$f" \
    | awk -F'\t' '{printf "  %-10s %-5s %-9s %s\n", $1, $2, $3, $4}'
  echo
  if (( age > 180 )); then echo "MASALAH  run terakhir lebih dari 3 menit lalu: cek 'systemctl status kuma-agent.timer' & 'journalctl -u kuma-agent'"; rc=1; fi
  if [[ "$(jq '.timed_out|length' "$f")" != 0 ]]; then echo "MASALAH  check dihentikan karena macet: $(jq -r '.timed_out|join(", ")' "$f")"; rc=1; fi
  if [[ -s "$STATE_DIR/overlap_count" ]]; then echo "MASALAH  run bertumpuk $(cat "$STATE_DIR/overlap_count")x berturut-turut"; rc=1; fi
  if [[ -e "$AUDIT_FAIL_FLAG" ]]; then echo "MASALAH  audit log gagal ditulis sejak $(cat "$AUDIT_FAIL_FLAG")"; rc=1; fi
  if [[ -s "$STATE_DIR/security_pending" ]]; then echo "PERHATIAN $(wc -l < "$STATE_DIR/security_pending") event keamanan menunggu review (kuma-agent.sh security)"; fi
  (( rc == 0 )) && echo "Agent sehat. (Status layanan yang dimonitor: lihat tabel di atas / dashboard Kuma.)"
  return $rc
}

# ---------------------------------------------------------------------
# kuma-agent.sh check-config [--online] — validasi config sebelum dipakai
# ---------------------------------------------------------------------
cmd_check_config() {
  local online=0 E=0 W=0 v w c t n
  [[ "${1:-}" == --online ]] && online=1
  ok()   { printf '  OK     %s\n' "$*"; }
  warn() { printf '  WARN   %s\n' "$*"; W=$((W+1)); }
  err()  { printf '  ERROR  %s\n' "$*"; E=$((E+1)); }
  isnum() { [[ "$1" =~ ^[0-9]+$ ]]; }
  echo "Memeriksa $CONF (kuma-agent $AGENT_VERSION)"

  # 1. dependensi
  local miss=()
  for c in curl jq perl flock timeout sha256sum logger awk sed pgrep; do command -v "$c" >/dev/null || miss+=("$c"); done
  if [[ ${#miss[@]} -gt 0 ]]; then err "program belum terpasang: ${miss[*]}"; else ok "program pendukung lengkap"; fi

  # 2. izin file config
  local perm owner; read -r perm owner < <(stat -c '%a %U' "$CONF" 2>/dev/null)
  if config_perm_insecure; then warn "izin config $perm milik $owner (harus 600 milik root): chown root:root $CONF && chmod 600 $CONF"
  else ok "izin config $perm milik $owner"; fi

  # 3. nama variabel tidak dikenal (salah ketik)
  local known used unknown
  known=$(grep -oE '\b[A-Z][A-Z0-9_]{2,}\b' "$0" | sort -u)
  [[ -r "${CONF}.example" ]] && known=$(printf '%s\n%s\n' "$known" "$(grep -oE '^[[:space:]]*[A-Z][A-Z0-9_]*=' "${CONF}.example" | tr -d ' =')" | sort -u)
  used=$(awk '/^[[:space:]]*#/{next} { n=split($0,p,";"); for(i=1;i<=n;i++) if (match(p[i], /^[[:space:]]*[A-Z][A-Z0-9_]*=/)) { v=substr(p[i],RSTART,RLENGTH); gsub(/[[:space:]=]/,"",v); print v } }' "$CONF" | sort -u)
  unknown=$(comm -13 <(echo "$known") <(echo "$used") | tr '\n' ' ')
  if [[ -n "${unknown// /}" ]]; then warn "setting tidak dikenal (salah ketik?): $unknown"; else ok "semua nama setting dikenal"; fi

  # 4. URL Kuma
  if [[ -z "$KUMA_URL" ]]; then err "KUMA_URL kosong"
  elif [[ "$KUMA_URL" == *"/api/push"* ]]; then err "KUMA_URL cukup alamat server (mis. https://kuma.domain.com), bukan Push URL"
  elif [[ "$KUMA_URL" != https://* ]]; then
    if [[ "$ALLOW_INSECURE_HTTP" == 1 ]]; then warn "KUMA_URL memakai http:// (ALLOW_INSECURE_HTTP=1): catat sebagai risiko ISO"
    else err "KUMA_URL harus https:// (atau set ALLOW_INSECURE_HTTP=1 untuk jaringan internal tertutup)"; fi
  elif [[ "$KUMA_URL" == *example.com* ]]; then err "KUMA_URL masih contoh ($KUMA_URL)"
  else ok "KUMA_URL $KUMA_URL"; fi
  if [[ -n "$KUMA_CA_FILE" && ! -r "$KUMA_CA_FILE" ]]; then err "KUMA_CA_FILE tidak bisa dibaca: $KUMA_CA_FILE"; fi

  # 5. token: format & duplikat (duplikat = monitor berkedip / salah tempat)
  declare -A seen=()
  local filled=0 pair app e0=$E
  for v in TOKEN_CPU TOKEN_RAM TOKEN_SWAP TOKEN_DISK TOKEN_LOAD TOKEN_TIME TOKEN_PM2 TOKEN_PHP TOKEN_NGINX \
           TOKEN_MYSQL TOKEN_REDIS TOKEN_SECURITY TOKEN_RESOURCE TOKEN_SERVICE; do
    t="${!v:-}"; [[ -z "$t" ]] && continue
    filled=$((filled+1))
    [[ "$t" =~ ^[A-Za-z0-9_-]{4,64}$ ]] || err "$v format tidak valid (salin hanya bagian setelah /api/push/)"
    if [[ -n "${seen[$t]:-}" ]]; then err "$v sama dengan ${seen[$t]}: dua check akan mengirim ke monitor yang sama"; else seen[$t]="$v"; fi
  done
  for pair in $PM2_APP_TOKENS; do
    app="${pair%%:*}"; t="${pair#*:}"
    [[ "$pair" == *:* && -n "$t" ]] || { err "PM2_APP_TOKENS '$pair' harus berformat namaapp:TOKEN"; continue; }
    filled=$((filled+1))
    if [[ -n "${seen[$t]:-}" ]]; then err "token pm2 app '$app' sama dengan ${seen[$t]}"; else seen[$t]="PM2:$app"; fi
  done
  if (( filled == 0 )); then err "belum ada token yang diisi"; elif (( E == e0 )); then ok "$filled token terisi, format benar, tidak ada duplikat"; fi
  if [[ "$MONITOR_MODE" == compact ]]; then
    for v in TOKEN_RESOURCE TOKEN_SERVICE TOKEN_SECURITY; do [[ -n "${!v:-}" ]] || warn "mode compact: $v kosong"; done
  elif [[ "$MONITOR_MODE" != detail ]]; then err "MONITOR_MODE harus detail atau compact"; fi

  # 6. ambang batas
  e0=$E
  for w in CPU RAM SWAP DISK INODE LOAD MYSQL_CONN REDIS_MEM MYSQL_REPL_LAG; do
    v="${w}_WARN"; c="${w}_CRIT"
    [[ -z "${!v:-}" && -z "${!c:-}" ]] && continue
    if ! isnum "${!v:-x}" || ! isnum "${!c:-x}"; then err "$v/$c harus angka bulat (sekarang '${!v:-}'/'${!c:-}')"; continue; fi
    (( ${!v} < ${!c} )) || err "$v (${!v}) harus lebih kecil dari $c (${!c})"
    case "$w" in LOAD|MYSQL_REPL_LAG) ;; *) (( ${!c} <= 100 )) || err "$c lebih dari 100%";; esac
  done
  isnum "$TIME_MAX_OFFSET_MS" || err "TIME_MAX_OFFSET_MS harus angka"
  if ! isnum "$CHECK_TIMEOUT" || (( CHECK_TIMEOUT < 5 || CHECK_TIMEOUT > 35 )); then err "CHECK_TIMEOUT harus 5-35 detik"; fi
  if ! isnum "$PUSH_SPREAD_SEC" || (( PUSH_SPREAD_SEC > 15 )); then err "PUSH_SPREAD_SEC harus 0-15 detik"; fi
  if isnum "$CHECK_TIMEOUT" && isnum "$PUSH_SPREAD_SEC" && (( CHECK_TIMEOUT + PUSH_SPREAD_SEC > 40 )); then
    err "CHECK_TIMEOUT + PUSH_SPREAD_SEC maksimal 40 detik (run harus selesai sebelum menit berikutnya)"; fi
  (( E == e0 )) && ok "ambang batas dan batas waktu valid"

  # 7. pilihan lain
  for c in $DISABLED_CHECKS; do
    [[ " cpu ram swap disk load time pm2 php nginx mysql redis " == *" $c "* ]] || err "DISABLED_CHECKS: '$c' bukan nama check"
  done
  [[ "$LOG_SYSLOG" =~ ^(off|events|all)$ ]] || err "LOG_SYSLOG harus off, events, atau all"
  for v in MSG_EMOJI MSG_HOST ALLOW_INSECURE_HTTP DISABLED_PUSH; do [[ "${!v:-0}" =~ ^[01]$ ]] || err "$v harus 0 atau 1"; done

  # 8. layanan yang dimonitor
  if [[ -n "${TOKEN_PM2:-}${PM2_APP_TOKENS:-}" ]] && ! is_disabled pm2 && [[ -z "$PM2_TARGETS" ]]; then
    if ! getent passwd "$PM2_USER" >/dev/null; then err "PM2_USER '$PM2_USER' tidak ada di server ini"
    elif [[ "$PM2_BIN" == */* && ! -x "$PM2_BIN" ]]; then err "PM2_BIN '$PM2_BIN' tidak ada / tidak bisa dijalankan"
    elif [[ "$PM2_BIN" != */* ]] && ! command -v "$PM2_BIN" >/dev/null; then warn "pm2 tidak ada di PATH root: isi PM2_BIN dengan path lengkap (sudo -u $PM2_USER -i which pm2)"
    else ok "PM2: user $PM2_USER, $PM2_BIN"; fi
  fi
  if [[ -n "${TOKEN_PM2:-}${PM2_APP_TOKENS:-}" ]] && ! is_disabled pm2; then
    for v in PM2_RESTART_WINDOW_MIN PM2_RESTART_WARN PM2_RESTART_CRIT PM2_MEM_MMR_WARN PM2_MEM_WARN_MB PM2_MEM_CRIT_MB \
             PM2_CPU_WARN PM2_CPU_RUNS PM2_EL_WARN_MS PM2_EL_CRIT_MS; do isnum "${!v}" || err "$v harus angka bulat"; done
    (( PM2_RESTART_WARN < PM2_RESTART_CRIT )) 2>/dev/null || err "PM2_RESTART_WARN harus lebih kecil dari PM2_RESTART_CRIT"
    for t in $PM2_INSTANCES; do [[ "$t" =~ ^[^:]+:[0-9]+$ ]] || err "PM2_INSTANCES '$t' harus berformat namaapp:jumlah atau label/app:jumlah"; done
    local tl tu th tb
    while IFS=$'\x1f' read -r tl tu th tb; do
      [[ -n "$PM2_TARGETS" ]] || break
      [[ "$tl" =~ ^[A-Za-z0-9_.-]+$ ]] || err "PM2_TARGETS: label '$tl' hanya boleh huruf, angka, - _ ."
      getent passwd "$tu" >/dev/null || { err "PM2_TARGETS $tl: user '$tu' tidak ada"; continue; }
      [[ -n "$th" && ! -d "$th" ]] && err "PM2_TARGETS $tl: PM2_HOME '$th' tidak ada"
      [[ "$tb" == */* && ! -x "$tb" ]] && err "PM2_TARGETS $tl: pm2 '$tb' tidak ada / tidak bisa dijalankan"
      ok "PM2 target $tl: user $tu${th:+, home $th}, $tb"
    done < <(pm2_targets)
    if [[ "$PM2_TARGETS" == *" "* ]]; then
      for t in $PM2_APP_TOKENS; do [[ "${t%%:*}" == */* ]] || err "PM2_APP_TOKENS '${t%%:*}': ada beberapa PM2, tulis sebagai label/${t%%:*}"; done
    fi
    [[ -n "$PM2_HOME_DIR" && ! -d "$PM2_HOME_DIR" ]] && err "PM2_HOME_DIR '$PM2_HOME_DIR' tidak ada"
  fi
  if [[ -n "${TOKEN_MYSQL:-}" ]] && ! is_disabled mysql; then
    if ! command -v mysql >/dev/null && ! command -v mariadb >/dev/null; then err "client mysql/mariadb belum terpasang"; fi
    if [[ -e "$MYSQL_DEFAULTS_FILE" ]]; then
      read -r perm owner < <(stat -c '%a %U' "$MYSQL_DEFAULTS_FILE")
      [[ "$owner" == root && "$perm" =~ ^[46]00$ ]] && ok "MySQL: $MYSQL_DEFAULTS_FILE ($perm $owner)" || err "$MYSQL_DEFAULTS_FILE harus 600 milik root (sekarang $perm $owner)"
    else warn "MySQL: $MYSQL_DEFAULTS_FILE belum ada, agent akan login sebagai root lewat socket (tidak disarankan)"; fi
  fi
  if [[ -n "${TOKEN_REDIS:-}" ]] && ! is_disabled redis; then
    command -v redis-cli >/dev/null || err "redis-cli belum terpasang (apt install redis-tools)"
    if [[ -e "$REDIS_PASSWORD_FILE" ]]; then
      read -r perm owner < <(stat -c '%a %U' "$REDIS_PASSWORD_FILE")
      [[ "$owner" == root && "$perm" =~ ^[46]00$ ]] || err "$REDIS_PASSWORD_FILE harus 600 milik root (sekarang $perm $owner)"
    fi
  fi
  if [[ -n "${TOKEN_TIME:-}" ]] && ! command -v timedatectl >/dev/null && ! command -v chronyc >/dev/null && ! command -v ntpq >/dev/null; then
    err "check Time: tidak ada timedatectl/chronyc/ntpq"
  fi
  for v in PHP_HEALTH_URL NGINX_URL; do
    [[ -z "${!v:-}" || "${!v}" =~ ^https?:// ]] || err "$v harus diawali http:// atau https://"
  done

  # 9. timer systemd
  if command -v systemctl >/dev/null && [[ -e /etc/systemd/system/kuma-agent.timer ]]; then
    grep -q '^OnCalendar=' /etc/systemd/system/kuma-agent.timer || warn "timer masih model lama (OnUnitActiveSec): monitor bisa berkedip, pasang ulang dengan install.sh"
    [[ "$(sc is-enabled kuma-agent.timer 2>/dev/null)" == enabled ]] || warn "kuma-agent.timer belum aktif: systemctl enable --now kuma-agent.timer"
  fi

  # 10. koneksi ke Kuma (opsional, tidak mengirim heartbeat)
  if (( online )) && [[ -n "$KUMA_URL" ]]; then
    local tls=() code cerr
    [[ -n "$KUMA_CA_FILE" ]] && tls+=(--cacert "$KUMA_CA_FILE")
    cerr=$(mktemp)
    code=$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 5 -m 10 "${tls[@]}" "${KUMA_URL%/}/" 2>"$cerr")
    if [[ "$code" =~ ^[23] ]]; then ok "Kuma bisa dihubungi (HTTP $code$([[ "$KUMA_URL" == https://* ]] && echo ', sertifikat valid'))"
    else err "Kuma tidak bisa dihubungi: HTTP ${code:-000} $(tr -d '\n' < "$cerr")"; fi
    rm -f "$cerr"
  fi

  echo
  echo "Hasil: $E error, $W peringatan"
  (( E == 0 ))
}

# ---------------------------------------------------------------------
# main
# ---------------------------------------------------------------------
command -v jq >/dev/null || { echo "jq wajib terinstall" >&2; exit 1; }
case "${1:-}" in
  report)        shift; cmd_report "$@"; exit $? ;;
  verify)        cmd_verify; exit $? ;;
  security)      cmd_security; exit $? ;;
  ack)           shift; cmd_ack "$*"; exit $? ;;
  quarantine)    shift; cmd_quarantine "$*"; exit $? ;;
  check-config|validate) shift; cmd_check_config "$@"; exit $? ;;
  status)        cmd_status; exit $? ;;
  -V|--version)  echo "kuma-agent $AGENT_VERSION"; exit 0 ;;
esac

: "${KUMA_URL:?KUMA_URL belum diisi di $CONF}"

# satu run pada satu waktu: run manual dan run timer tidak boleh bertabrakan
if [[ "$DRY_RUN" != 1 ]]; then
  exec 7>"$STATE_DIR/run.lock"
  if ! flock -n 7; then
    n=$(( $(cat "$STATE_DIR/overlap_count" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$STATE_DIR/overlap_count"
    echo "Run sebelumnya masih berjalan, run ini dilewati (${n}x berturut-turut)" >&2
    (( n == 3 )) && event agent_overlap warning "Run kuma-agent bertumpuk 3x berturut-turut: ada proses yang macet"
    exit 0
  fi
  rm -f "$STATE_DIR/overlap_count"
  # sisa folder run yang tertinggal (mis. agent dibunuh paksa)
  find "$STATE_DIR" -maxdepth 1 -type d -name 'run.*' ! -name "run.$RUN_ID" -mmin +10 -exec rm -rf {} + 2>/dev/null
fi

# sebar waktu kirim antar-VM supaya Kuma tidak menerima semua push di detik yang sama.
# Jeda tetap per host (dari hostname), jadi jarak antar-push tetap 60 detik.
SPREAD_SLEPT=0
if [[ "$DRY_RUN" != 1 && -n "${INVOCATION_ID:-}" && "$PUSH_SPREAD_SEC" =~ ^[0-9]+$ && "$PUSH_SPREAD_SEC" -gt 0 ]]; then
  SPREAD_SLEPT=$(( $(printf '%s' "$HOST" | cksum | cut -d' ' -f1) % (PUSH_SPREAD_SEC + 1) ))
  sleep "$SPREAD_SLEPT"
fi

preflight

declare -A TOK=([cpu]=TOKEN_CPU [ram]=TOKEN_RAM [swap]=TOKEN_SWAP [disk]=TOKEN_DISK [load]=TOKEN_LOAD
                [time]=TOKEN_TIME [pm2]=TOKEN_PM2 [php]=TOKEN_PHP [nginx]=TOKEN_NGINX
                [mysql]=TOKEN_MYSQL [redis]=TOKEN_REDIS [security]=TOKEN_SECURITY)
checks=("$@"); explicit=1
[[ ${#checks[@]} -eq 0 ]] && { checks=(cpu ram swap disk load time pm2 php nginx mysql redis security); explicit=0; }

# mode ringkas: semua check anggota group dijalankan walau token per-check kosong;
# token Security dipakai untuk monitor gabungan "security", bukan check security tunggal
COMPACT_CHECKS=""
if [[ "$MONITOR_MODE" == compact ]]; then
  COMPACT_CHECKS=" $GROUP_RESOURCE $GROUP_SERVICE $GROUP_SECURITY "
  TOKEN_SECURITY_GROUP="$TOKEN_SECURITY"; TOKEN_SECURITY=""
  [[ "$DRY_RUN" == 1 ]] && QUIET_DETAIL=1
fi

run_security=0
for c in "${checks[@]}"; do
  [[ -z "${TOK[$c]:-}" ]] && { echo "check tidak dikenal: $c" >&2; continue; }
  var="${TOK[$c]}"
  # check yang sengaja dinonaktifkan di server ini (DISABLED_CHECKS)
  if [[ $c != security ]] && is_disabled "$c"; then push_disabled "$c"; continue; fi
  # check dengan token kosong = tidak dipakai di server ini -> dilewati
  # (kecuali anggota group mode compact, pm2 dengan token per-app,
  #  atau disebut langsung saat DRY_RUN, mis. `DRY_RUN=1 kuma-agent.sh nginx`)
  if [[ -z "${!var}" && "$COMPACT_CHECKS" != *" $c "* ]] && ! [[ $c == pm2 && -n "$PM2_APP_TOKENS" ]]; then
    if ! [[ "$DRY_RUN" == 1 && $explicit == 1 ]]; then
      [[ "$DRY_RUN" == 1 ]] && printf '%-4s %-8s %s\n' "-" "skip" "$c (token kosong, tidak dimonitor)"
      continue
    fi
  fi
  [[ $c == security ]] && { run_security=1; continue; }
  start_check "$c"
  [[ "$DRY_RUN" == 1 ]] && wait_checks     # DRY_RUN: berurutan supaya output rapi
done
wait_checks
# security terakhir: memverifikasi log setelah semua check selesai menulis
if [[ "${run_security:-0}" == 1 ]]; then start_check security; wait_checks; fi

if [[ "$MONITOR_MODE" == compact ]]; then
  QUIET_DETAIL=0
  push_group resource "$TOKEN_RESOURCE"       "$GROUP_RESOURCE" 1
  push_group service  "$TOKEN_SERVICE"        "$GROUP_SERVICE"  0
  push_group security "$TOKEN_SECURITY_GROUP" "$GROUP_SECURITY" 0
fi
write_run_summary
exit 0
