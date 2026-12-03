#!/usr/bin/env bash
# =====================================================================
#  deploy.sh — pasang / update kuma-agent ke banyak VM lewat SSH
#
#  ./deploy.sh hosts.csv tokens/ --ticket CHG-1234 [opsi]
#
#  Opsi:
#    --ticket ID        nomor change request (wajib, dicatat di audit log tiap VM)
#    --common FILE      setting tambahan untuk semua VM (mis. PM2_USER, PHP_HEALTH_URL)
#    --package FILE     paket agent (default: ../kuma-agent.tar.gz atau dibuat dari folder induk)
#    --parallel N       jumlah VM sekaligus (default 10)
#    --only a,b,c       hanya host tertentu
#    --ssh-user USER    user SSH (default: user saat ini; kolom ssh di hosts.csv lebih diutamakan)
#    --dry-run          tampilkan rencana saja
#
#  Kolom hosts.csv: host,env,role,services[,ssh]
#    ssh = target SSH bila berbeda dari nama host, mis. deploy@10.0.1.21
#
#  Syarat: login SSH pakai key, dan user SSH bisa `sudo` tanpa password (atau login sebagai root).
# =====================================================================
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

usage() { sed -n '3,20p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
[[ $# -lt 2 ]] && usage
HOSTS="$1"; TOKENS="$2"; shift 2
TICKET=""; COMMON=""; PKG=""; PAR=10; ONLY=""; SSH_USER="${USER:-root}"; DRY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ticket) TICKET="$2"; shift 2;;
    --common) COMMON="$2"; shift 2;;
    --package) PKG="$2"; shift 2;;
    --parallel) PAR="$2"; shift 2;;
    --only) ONLY=",$2,"; shift 2;;
    --ssh-user) SSH_USER="$2"; shift 2;;
    --dry-run) DRY=1; shift;;
    *) echo "Opsi tidak dikenal: $1"; usage;;
  esac
done
[[ -f "$HOSTS" ]] || { echo "hosts.csv tidak ditemukan: $HOSTS"; exit 1; }
[[ -d "$TOKENS" ]] || { echo "Folder token tidak ditemukan: $TOKENS (jalankan provision.py dulu)"; exit 1; }
[[ ${#TICKET} -ge 3 ]] || { echo "Wajib --ticket <nomor change request> (jejak audit ISO 27001)"; exit 1; }
[[ -z "$COMMON" || -f "$COMMON" ]] || { echo "File --common tidak ditemukan: $COMMON"; exit 1; }

# paket agent
if [[ -z "$PKG" ]]; then
  if [[ -f "$HERE/../kuma-agent.sh" ]]; then   # dijalankan dari dalam folder paket -> bungkus versi terkini
    PKG="$(mktemp -d)/kuma-agent.tar.gz"
    tar czf "$PKG" -C "$HERE/../.." --exclude='fleet/tokens' --exclude='fleet/deploy-logs' "$(basename "$(cd "$HERE/.." && pwd)")"
  elif [[ -f "$HERE/../../kuma-agent.tar.gz" ]]; then PKG="$HERE/../../kuma-agent.tar.gz"; fi
fi
[[ -f "$PKG" ]] || { echo "Paket tidak ditemukan: $PKG"; exit 1; }

LOGDIR="$HERE/deploy-logs/$(date +%Y%m%d-%H%M%S)"; mkdir -p "$LOGDIR"
OPERATOR="$(id -un)@$(hostname -s)"

# daftar host: host|ssh-target
mapfile -t TARGETS < <(grep -v '^\s*#' "$HOSTS" | grep -v '^\s*$' | awk -F, 'NR==1 && tolower($1)=="host"{next}
  { gsub(/^[ \t]+|[ \t]+$/,"",$1); gsub(/^[ \t]+|[ \t]+$/,"",$5); print $1 "|" ($5==""? "" : $5) }')

deploy_one() {
  local host="${1%%|*}" target="${1#*|}" log tok
  [[ -n "$ONLY" && "$ONLY" != *",$host,"* ]] && return 0
  [[ -z "$target" ]] && target="$SSH_USER@$host"
  [[ "$target" != *@* ]] && target="$SSH_USER@$target"
  log="$LOGDIR/$host.log"; tok="$TOKENS/$host.env"
  if [[ ! -f "$tok" ]]; then echo "GAGAL  $host  (token $tok tidak ada, jalankan provision.py)"; return 1; fi
  if [[ $DRY == 1 ]]; then echo "RENCANA $host -> $target  (token $(grep -c '^TOKEN_' "$tok"), common ${COMMON:-tidak ada})"; return 0; fi

  local ssh_opts=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)
  local rdir="/tmp/kuma-agent-deploy.$$"
  {
    echo "== $(date -Is) deploy $host ($target) oleh $OPERATOR tiket $TICKET"
    ssh "${ssh_opts[@]}" "$target" "mkdir -p $rdir && chmod 700 $rdir" &&
    scp -q "${ssh_opts[@]}" "$PKG" "$tok" ${COMMON:+"$COMMON"} "$target:$rdir/" &&
    ssh "${ssh_opts[@]}" "$target" "sudo -n bash -s -- '$rdir' '$(basename "$tok")' '$(basename "${COMMON:-none}")' '$TICKET' '$OPERATOR'" <<'REMOTE'
set -euo pipefail
RDIR="$1"; TOK="$2"; COMMON="$3"; TICKET="$4"; OPERATOR="$5"
CONF=/etc/kuma-agent/kuma-agent.conf
cd "$RDIR"; tar xzf kuma-agent.tar.gz; cd kuma-agent
bash install.sh >/dev/null
# blok setting dari deploy ditaruh di akhir config (menimpa nilai di atasnya),
# diganti utuh setiap deploy ulang; setting manual di atas blok tetap aman.
tmp=$(mktemp)
awk '/^# >>> kuma-agent fleet >>>/{skip=1} !skip{print} /^# <<< kuma-agent fleet <<</{skip=0}' "$CONF" > "$tmp"
{
  echo "# >>> kuma-agent fleet >>>  (dikelola deploy.sh — jangan edit di sini, edit common.conf / provision)"
  echo "# deploy $(date -Is) oleh $OPERATOR tiket $TICKET"
  grep -E '^[A-Z][A-Z0-9_]*=' "$RDIR/$TOK"
  [[ "$COMMON" != none && -f "$RDIR/$COMMON" ]] && grep -E '^[A-Z][A-Z0-9_]*=' "$RDIR/$COMMON"
  echo "# <<< kuma-agent fleet <<<"
} >> "$tmp"
cat "$tmp" > "$CONF"; rm -f "$tmp"
chown root:root "$CONF"; chmod 600 "$CONF"
echo "-- uji (dry run):"
DRY_RUN=1 /usr/local/bin/kuma-agent.sh 2>&1 | grep -v '^EVENT' || true
systemctl start kuma-agent.service || true
/usr/local/bin/kuma-agent.sh ack "Deploy kuma-agent via deploy.sh oleh $OPERATOR, tiket $TICKET" || true
systemctl start kuma-agent.service || true
echo "-- versi: $(/usr/local/bin/kuma-agent.sh --version)"
rm -rf "$RDIR"
REMOTE
  } >"$log" 2>&1
  local rc=$?
  if [[ $rc -eq 0 ]]; then
    local down; down=$(grep -cE '^down ' "$log")
    if [[ "$down" -gt 0 ]]; then echo "OK*    $host  (terpasang, $down monitor DOWN saat uji — lihat $log)"
    else echo "OK     $host"; fi
  else
    echo "GAGAL  $host  (exit $rc — lihat $log: $(tail -1 "$log"))"
  fi
  return $rc
}
export -f deploy_one
export ONLY SSH_USER DRY TOKENS COMMON PKG LOGDIR TICKET OPERATOR

echo "Deploy ${#TARGETS[@]} host, paralel $PAR, tiket $TICKET, paket $(basename "$PKG")"
[[ $DRY == 0 ]] && echo "Log per host: $LOGDIR"
echo
printf '%s\n' "${TARGETS[@]}" | xargs -P "$PAR" -I{} bash -c 'deploy_one "$@"' _ {} | tee "$LOGDIR/ringkasan.txt"
echo
ok=$(grep -c '^OK' "$LOGDIR/ringkasan.txt"); fail=$(grep -c '^GAGAL' "$LOGDIR/ringkasan.txt")
if [[ $DRY == 1 ]]; then echo "Rencana: $(grep -c '^RENCANA' "$LOGDIR/ringkasan.txt") host. Jalankan tanpa --dry-run untuk eksekusi."; rm -rf "$LOGDIR"
else echo "Selesai: $ok berhasil, $fail gagal."; fi
[[ "$fail" -eq 0 ]]
