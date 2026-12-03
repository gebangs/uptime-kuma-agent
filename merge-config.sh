#!/usr/bin/env bash
# =====================================================================
#  merge-config.sh — tambahkan setting baru dari config versi baru ke
#  config lama, TANPA mengubah nilai yang sudah ada.
#
#  sudo bash merge-config.sh <config-baru> [config-lama] [--dry-run]
#
#    config-baru  file kuma-agent.conf dari paket versi baru
#    config-lama  default /etc/kuma-agent/kuma-agent.conf
#    --dry-run    tampilkan apa yang akan ditambahkan saja
#
#  Aturan:
#   - setting yang sudah ada di config lama TIDAK disentuh (nilai & posisi tetap)
#   - setting baru ditambahkan beserta komentarnya, dalam satu blok bertanda
#     "Ditambahkan otomatis saat upgrade", sebelum blok fleet (bila ada)
#   - config lama dibackup dulu ke <config>.bak-YYYYmmddHHMMSS (mode 600)
#   - setting lama yang tidak dikenal versi baru dibiarkan, hanya dilaporkan
#   - aman dijalankan berulang: kalau tidak ada yang baru, file tidak diubah
# =====================================================================
set -euo pipefail

NEW=""; OLD="/etc/kuma-agent/kuma-agent.conf"; DRY=0; pos=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '3,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) pos=$((pos+1)); if [[ $pos == 1 ]]; then NEW="$a"; else OLD="$a"; fi ;;
  esac
done
[[ -n "$NEW" && -f "$NEW" ]] || { echo "Pemakaian: sudo bash merge-config.sh <config-baru> [config-lama] [--dry-run]" >&2; exit 1; }
[[ -f "$OLD" ]] || { echo "Config lama tidak ditemukan: $OLD" >&2; exit 1; }

VER=""
[[ -f "$(dirname "$NEW")/kuma-agent.sh" ]] && VER=$(grep -m1 '^AGENT_VERSION=' "$(dirname "$NEW")/kuma-agent.sh" | cut -d'"' -f2)

# nama variabel yang sudah didefinisikan di config lama (baris bukan komentar,
# di awal baris atau setelah ';')
defined=$(awk '
  /^[[:space:]]*#/ {next}
  { n=split($0, parts, ";")
    for (i=1;i<=n;i++) if (match(parts[i], /^[[:space:]]*[A-Z][A-Z0-9_]*=/)) {
      v=substr(parts[i], RSTART, RLENGTH); gsub(/[[:space:]=]/, "", v); print v } }' "$OLD" | sort -u)

# ambil blok (komentar + setting) dari config baru yang variabelnya belum ada
block=$(awk -v defined="$defined" '
  BEGIN { n=split(defined, d, "\n"); for (i=1;i<=n;i++) have[d[i]]=1 }
  function flush_reset() { buf=""; nb=0 }
  /^[[:space:]]*$/ { flush_reset(); next }
  /^[[:space:]]*#/ { buf = buf $0 "\n"; nb++; next }
  /^[[:space:]]*[A-Z][A-Z0-9_]*=/ {
    line=$0; comment=""
    # komentar di ujung baris (hanya bila tidak di dalam tanda kutip)
    if (match(line, /[[:space:]]+#[^"\x27]*$/)) { comment=substr(line, RSTART); line=substr(line, 1, RSTART-1) }
    k=split(line, parts, ";"); out=""; missing=0; total=0
    for (i=1;i<=k;i++) {
      p=parts[i]; if (p ~ /^[[:space:]]*$/) continue
      total++
      v=p; sub(/^[[:space:]]*/, "", v); sub(/=.*/, "", v)
      if (!(v in have)) { missing++; sub(/^[[:space:]]*/, "", p); out = out (out=="" ? "" : "; ") p; names = names v " "; have[v]=1 }
    }
    if (missing > 0) {
      printf "%s", buf
      print out (missing==total ? comment : "")
      printf "\n"
    }
    flush_reset(); next
  }
  END { printf "@@NAMES@@%s\n", names }' "$NEW")

added_names=$(sed -n 's/^@@NAMES@@//p' <<<"$block")
body=$(sed '/^@@NAMES@@/d' <<<"$block")

# setting lama yang tidak ada di versi baru (hanya info)
known=$(awk '/^[[:space:]]*#/{next} { n=split($0,p,";"); for(i=1;i<=n;i++) if (match(p[i], /^[[:space:]]*[A-Z][A-Z0-9_]*=/)) { v=substr(p[i],RSTART,RLENGTH); gsub(/[[:space:]=]/,"",v); print v } }' "$NEW" | sort -u)
unknown=$(comm -23 <(echo "$defined") <(echo "$known") | tr '\n' ' ')

if [[ -z "${added_names// /}" ]]; then
  echo "   config sudah lengkap, tidak ada setting baru (nilai lama tidak diubah)"
  [[ -n "${unknown// /}" ]] && echo "   info: setting di config lama yang tidak dikenal versi ini (dibiarkan): $unknown"
  exit 0
fi

stamp=$(date +%Y-%m-%dT%H:%M:%S%:z)
header="# =====================================================================
# Ditambahkan otomatis saat upgrade ke kuma-agent ${VER:-baru} ($stamp)
# Nilai di bawah adalah bawaan versi baru. Setting lama di atas tidak diubah.
# Ubah sesuai kebutuhan, lalu: sudo kuma-agent.sh ack \"Upgrade config ...\"
# =====================================================================
"
echo "   setting baru yang ditambahkan: $added_names"
[[ -n "${unknown// /}" ]] && echo "   info: setting lama yang tidak dikenal versi ini (dibiarkan): $unknown"

if [[ $DRY == 1 ]]; then
  echo "   [dry-run] blok yang akan ditambahkan:"
  printf '%s%s\n' "$header" "$body" | sed 's/^/     | /'
  exit 0
fi

backup="$OLD.bak-$(date +%Y%m%d%H%M%S)"
cp -p "$OLD" "$backup"; chmod 600 "$backup"

tmp=$(mktemp "$(dirname "$OLD")/.merge.XXXXXX")
trap 'rm -f "$tmp"' EXIT
insert="$(printf '%s%s\n' "$header" "$body")"
if grep -q '^# >>> kuma-agent fleet >>>' "$OLD"; then
  # taruh sebelum blok fleet supaya nilai dari deploy.sh tetap yang terakhir (menang)
  awk -v ins="$insert" '/^# >>> kuma-agent fleet >>>/ && !done { print ins; print ""; done=1 } { print }' "$OLD" > "$tmp"
else
  { cat "$OLD"; [[ -n "$(tail -c1 "$OLD")" ]] && echo; echo; printf '%s\n' "$insert"; } > "$tmp"
fi

# validasi: config hasil gabungan harus bisa dibaca bash
if ! bash -n "$tmp" 2>/dev/null; then
  echo "   GAGAL: hasil gabungan tidak valid, config lama tidak diubah (backup: $backup)" >&2
  exit 1
fi
cat "$tmp" > "$OLD"
chown root:root "$OLD" 2>/dev/null || true
chmod 600 "$OLD"
echo "   config lama dibackup ke: $backup"
