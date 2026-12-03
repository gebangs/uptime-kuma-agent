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
#    sudo kuma-agent.sh tags       # tag Kuma dari KUMA_TAGS (dipakai fleet/tag-sync.py)
# =====================================================================
set -uo pipefail
export LC_ALL=C PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
umask 027

AGENT_VERSION="2.4.0"
CONF="${KUMA_AGENT_CONF:-/etc/kuma-agent/kuma-agent.conf}"
STATE_DIR="${KUMA_AGENT_STATE:-/var/lib/kuma-agent}"
[[ -r "$CONF" ]] || { echo "Config tidak ditemukan: $CONF" >&2; exit 1; }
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
KUMA_TAGS="${KUMA_TAGS:-}"; KUMA_TAG_JENIS="${KUMA_TAG_JENIS:-1}"
DISABLED_PUSH="${DISABLED_PUSH:-0}"
MONITOR_MODE="${MONITOR_MODE:-detail}"     # detail | compact
TOKEN_RESOURCE="${TOKEN_RESOURCE:-}"; TOKEN_SERVICE="${TOKEN_SERVICE:-}"
GROUP_RESOURCE="${GROUP_RESOURCE:-cpu ram swap disk load}"
GROUP_SERVICE="${GROUP_SERVICE:-pm2 php nginx}"
GROUP_SECURITY="${GROUP_SECURITY:-security time}"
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
  mkdir -p "$LOG_DIR" 2>/dev/null || return 0
  (
    flock -w 15 9 || exit 0
    local prev line hash
    prev=$(cat "$STATE_DIR/audit_last_hash" 2>/dev/null || echo GENESIS)
    line=$(jq -c --arg ts "$(now_iso)" --argjson ep "$(date +%s)" --arg host "$HOST" \
                 --arg run "$RUN_ID" --arg ver "$AGENT_VERSION" --arg prev "$prev" \
           '{ts:$ts, epoch:$ep, host:$host, run_id:$run, agent:$ver} + . + {prev_hash:$prev}' <<<"$json") || exit 0
    hash=$(printf '%s' "$line" | sha256sum | cut -d' ' -f1)
    line="${line%\}},\"hash\":\"$hash\"}"
    printf '%s\n' "$line" >> "$AUDIT_LOG"
    printf '%s\n' "$hash" > "$STATE_DIR/audit_last_hash"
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
    if curl -fsS -m 10 --retry 2 --retry-delay 2 -o /dev/null "${tls[@]}" -G \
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
unit_exists() { systemctl list-unit-files --no-legend "$1.service" 2>/dev/null | grep -q .; }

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
pm2_jlist() {
  local cmd=("$PM2_BIN" jlist)
  if [[ "$PM2_USER" != "$(id -un)" ]]; then
    local home; home=$(getent passwd "$PM2_USER" | cut -d: -f6)
    cmd=(runuser -u "$PM2_USER" -- env HOME="$home" PATH="$(dirname "$PM2_BIN"):$PATH" "$PM2_BIN" jlist)
  fi
  # buang baris non-JSON (warning pm2) sebelum '['
  timeout 20 "${cmd[@]}" 2>/dev/null | sed -n '/^\[/,$p'
}

check_pm2() {
  local CHECK=pm2
  [[ -z "$TOKEN_PM2" && -z "$PM2_APP_TOKENS" && "$DRY_RUN" != 1 && "${COMPACT_CHECKS:-}" != *" pm2 "* ]] && return
  command -v jq >/dev/null || { push "$TOKEN_PM2" down "jq belum terinstall"; return; }
  local json; json=$(pm2_jlist)
  if ! jq -e 'type=="array"' <<<"$json" >/dev/null 2>&1; then
    push "$TOKEN_PM2" down "CRITICAL pm2 tidak merespon (daemon mati / user $PM2_USER salah / path pm2 salah)"; return
  fi

  # name status restart mem(MB) cpu
  local rows; rows=$(jq -r '.[] | [.name, .pm2_env.status, (.pm2_env.restart_time // 0),
                  ((.monit.memory // 0)/1048576|floor), (.monit.cpu // 0)] | @tsv' <<<"$json")

  local total=0 online=0 mem=0 bad=() restarted=() name st rs m c prev
  local sf="$STATE_DIR/pm2_restarts"; touch "$sf"
  declare -A seen=()
  while IFS=$'\t' read -r name st rs m c; do
    [[ -z "$name" ]] && continue
    [[ " $PM2_IGNORE " == *" $name "* ]] && continue
    [[ -n "$PM2_APPS" && " $PM2_APPS " != *" $name "* ]] && continue
    seen[$name]=1; total=$((total+1)); mem=$((mem+m))
    if [[ "$st" == online ]]; then online=$((online+1)); else bad+=("$name($st)"); fi
    prev=$(awk -v n="$name" '$1==n{print $2}' "$sf" | tail -1)
    [[ -n "$prev" && "$rs" -gt "$prev" ]] && restarted+=("$name+$((rs-prev))")
  done <<<"$rows"
  # simpan jumlah restart untuk run berikutnya
  awk -F'\t' '{print $1, $3}' <<<"$rows" > "$sf"

  # app wajib yang hilang dari pm2
  local a; for a in $PM2_APPS; do [[ -z "${seen[$a]:-}" ]] && bad+=("$a(missing)"); done

  local extra=""; [[ ${#restarted[@]} -gt 0 ]] && extra=" | restart: ${restarted[*]}"
  if [[ ${#bad[@]} -gt 0 ]]; then
    push "$TOKEN_PM2" down "CRITICAL PM2 $online/$total online | bermasalah: ${bad[*]}$extra" "$online"
  elif [[ $total -eq 0 ]]; then
    push "$TOKEN_PM2" down "CRITICAL PM2 tidak ada proses" 0
  else
    push "$TOKEN_PM2" up "OK PM2 $online/$total online, mem ${mem}MB$extra" "$online"
  fi

  # monitor per app (opsional)
  local pair app tok
  for pair in $PM2_APP_TOKENS; do
    app="${pair%%:*}"; tok="${pair#*:}"; CHECK="pm2_$app"
    IFS=$'\t' read -r name st rs m c < <(awk -F'\t' -v n="$app" '$1==n' <<<"$rows" | head -1)
    if [[ -z "${name:-}" ]]; then push "$tok" down "CRITICAL pm2 app '$app' tidak ditemukan"
    elif [[ "$st" == online ]]; then push "$tok" up "OK $app online, mem ${m}MB, cpu ${c}%, restart $rs" "$m"
    else push "$tok" down "CRITICAL $app status $st (restart $rs)"; fi
    name=""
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
    mapfile -t units < <(systemctl list-unit-files --no-legend --type=service 'php*-fpm*' 2>/dev/null \
                          | awk '{sub(/\.service$/,"",$1); print $1}' | grep -v '@')
  fi
  if [[ ${#units[@]} -eq 0 ]]; then push "$TOKEN_PHP" down "CRITICAL service php-fpm tidak ditemukan"; return; fi

  for u in "${units[@]}"; do
    # lewati versi yang terinstall tapi memang disabled
    if [[ -z "$PHP_FPM_UNITS" ]] && ! systemctl is-enabled --quiet "$u" 2>/dev/null; then continue; fi
    if systemctl is-active --quiet "$u"; then ok+=("$u"); else bad+=("$u($(systemctl is-active "$u" 2>/dev/null))"); fi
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
  if systemctl is-active --quiet "$NGINX_UNIT"; then info+=("active")
  else bad+=("service $(systemctl is-active "$NGINX_UNIT" 2>/dev/null)"); fi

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
  if [[ "$unit" != none ]] && ! systemctl is-active --quiet "$unit"; then
    push "$TOKEN_MYSQL" down "CRITICAL service $unit $(systemctl is-active "$unit" 2>/dev/null)"; return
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
  if [[ "$unit" != none ]] && ! systemctl is-active --quiet "$unit"; then
    push "$TOKEN_REDIS" down "CRITICAL service $unit $(systemctl is-active "$unit" 2>/dev/null)"; return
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
  local synced ntp off_ms="" src="" tz o
  tz="$(date +%Z) $(date +%:z)"
  if ! command -v timedatectl >/dev/null; then
    push "$TOKEN_TIME" down "CRITICAL timedatectl tidak tersedia, sinkronisasi waktu tidak dapat diverifikasi"; return
  fi
  synced=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)
  ntp=$(timedatectl show -p NTP --value 2>/dev/null)
  if command -v chronyc >/dev/null && chronyc -n tracking >/dev/null 2>&1; then
    off_ms=$(chronyc -n tracking | awk -F': *' '/^System time/{split($2,a," "); v=a[1]*1000; if (a[3]=="slow") v=-v; printf "%.0f", v}')
    src=$(chronyc -n tracking | awk -F': *' '/^Reference ID/{print $2}' | sed 's/.*(\(.*\))/\1/')
  elif timedatectl timesync-status >/dev/null 2>&1; then
    o=$(timedatectl timesync-status | awk -F': *' '/Offset/{print $2}')
    off_ms=$(awk -v o="$o" 'BEGIN{v=o; sub(/^\+/,"",v); m=1000;
      if (v ~ /us$/) m=0.001; else if (v ~ /ms$/) m=1; else if (v ~ /min$/) m=60000;
      sub(/[a-z]+$/,"",v); printf "%.0f", v*m}')
    src=$(timedatectl timesync-status | awk -F': *' '/Server/{print $2}')
  fi
  local abs="${off_ms#-}"
  if [[ "$synced" != yes ]]; then
    push "$TOKEN_TIME" down "CRITICAL waktu TIDAK tersinkron NTP (NTP service=$ntp), zona $tz" "${abs:-}"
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
        select(.epoch >= $s and .type=="event" and (.event|IN("incident_open","incident_close")|not))
        | "  \(.ts)  \(.severity|ascii_upcase)  \(.event)  \(.message)"' | tail -n 50
    echo
    echo "INSIDEN (50 terakhir):"
    zcat -f "${files[@]}" 2>/dev/null | jq -r --argjson s "$since" '
        select(.epoch >= $s and .type=="event" and (.event|IN("incident_open","incident_close")))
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
# TAG UPTIME KUMA — `sudo kuma-agent.sh tags` mengeluarkan JSON berisi tag
# dari KUMA_TAGS dan sidik SHA-256 token tiap monitor. Dipakai oleh
# fleet/tag-sync.py di komputer admin. Token asli & password Kuma tidak keluar.
# ---------------------------------------------------------------------
cmd_tags() {
  [[ $EUID -eq 0 ]] || { echo "tags harus dijalankan sebagai root (sudo)" >&2; exit 1; }
  local t name val tags='[]'
  for t in $KUMA_TAGS; do
    name="${t%%:*}"; val=""; [[ "$t" == *:* ]] && val="${t#*:}"
    if [[ ! "$name" =~ ^[A-Za-z0-9_.-]{1,40}$ || ! "$val" =~ ^[A-Za-z0-9_./-]{0,60}$ ]]; then
      echo "KUMA_TAGS tidak valid: '$t' (pakai huruf, angka, - _ . ; format nama atau nama:nilai)" >&2; exit 1
    fi
    tags=$(jq -c --arg n "$name" --arg v "$val" '. + [{name:$n, value:$v}]' <<<"$tags")
  done
  declare -A J=([cpu]=resource [ram]=resource [swap]=resource [disk]=resource [load]=resource
                [time]=security [security]=security [pm2]=service [php]=service [nginx]=service
                [mysql]=service [redis]=service [resource]=resource [service]=service)
  local mons='[]' e c var tok pair app
  for e in cpu:TOKEN_CPU ram:TOKEN_RAM swap:TOKEN_SWAP disk:TOKEN_DISK load:TOKEN_LOAD time:TOKEN_TIME \
           pm2:TOKEN_PM2 php:TOKEN_PHP nginx:TOKEN_NGINX mysql:TOKEN_MYSQL redis:TOKEN_REDIS \
           security:TOKEN_SECURITY resource:TOKEN_RESOURCE service:TOKEN_SERVICE; do
    c="${e%%:*}"; var="${e#*:}"; tok="${!var:-}"
    [[ -z "$tok" ]] && continue
    mons=$(jq -c --arg c "$c" --arg j "${J[$c]}" --arg h "$(printf '%s' "$tok" | sha256sum | cut -d' ' -f1)" \
           '. + [{check:$c, jenis:$j, token_sha256:$h}]' <<<"$mons")
  done
  for pair in $PM2_APP_TOKENS; do
    app="${pair%%:*}"; tok="${pair#*:}"; [[ -z "$tok" || "$tok" == "$pair" ]] && continue
    mons=$(jq -c --arg c "pm2:$app" --arg h "$(printf '%s' "$tok" | sha256sum | cut -d' ' -f1)" \
           '. + [{check:$c, jenis:"service", token_sha256:$h}]' <<<"$mons")
  done
  jq -n --arg host "$HOST" --arg ver "$AGENT_VERSION" --arg ts "$(now_iso)" --argjson tj "${KUMA_TAG_JENIS:-1}" \
        --argjson tags "$tags" --argjson mons "$mons" \
     '{host:$host, agent:$ver, generated:$ts, tag_jenis:($tj==1), tags:$tags, monitors:$mons}'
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
  tags)          cmd_tags; exit $? ;;
  -V|--version)  echo "kuma-agent $AGENT_VERSION"; exit 0 ;;
esac

: "${KUMA_URL:?KUMA_URL belum diisi di $CONF}"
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

pids=(); run_security=0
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
  if [[ "$DRY_RUN" == 1 ]]; then "check_$c"; else "check_$c" & pids+=($!); fi
done
for p in "${pids[@]}"; do wait "$p"; done
# security terakhir: memverifikasi log setelah semua check selesai menulis
[[ "${run_security:-0}" == 1 ]] && check_security

if [[ "$MONITOR_MODE" == compact ]]; then
  QUIET_DETAIL=0
  push_group resource "$TOKEN_RESOURCE"       "$GROUP_RESOURCE" 1
  push_group service  "$TOKEN_SERVICE"        "$GROUP_SERVICE"  0
  push_group security "$TOKEN_SECURITY_GROUP" "$GROUP_SECURITY" 0
fi
exit 0
