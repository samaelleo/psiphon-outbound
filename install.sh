#!/usr/bin/env bash
# Installer for psiphon-outbound.
#   sudo bash install.sh
# Optional overrides:
#   BIN_URL=...     direct URL of a psiphon-tunnel-core Linux binary
#   CONFIG_URL=...  direct URL of a Psiphon client base config (JSON)
#   or place files next to this script:  ./psiphon-tunnel-core  ./base.config.json
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR=/opt/psiphon-outbound
SERVICE_USER=psiphon

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
die()   { red "ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root: sudo bash install.sh"
command -v systemctl >/dev/null || die "systemd is required"

# Files edited on Windows may have CRLF line endings - normalise them.
for f in "$SRC/psiphon-outbound" "$SRC/countries.conf" "$SRC"/systemd/*.service "$SRC/panel/panel.py"; do
  [[ -f "$f" ]] && sed -i 's/\r$//' "$f"
done

# ---------------------------------------------------------------- dependencies
pkgs=()
command -v curl     >/dev/null || pkgs+=(curl)
command -v python3  >/dev/null || pkgs+=(python3)
command -v ss       >/dev/null || pkgs+=(iproute2)
command -v iptables >/dev/null || pkgs+=(iptables)
if ((${#pkgs[@]})); then
  echo "installing: ${pkgs[*]}"
  if   command -v apt-get >/dev/null; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}"
  elif command -v dnf     >/dev/null; then dnf install -y -q "${pkgs[@]}"
  elif command -v yum     >/dev/null; then yum install -y -q "${pkgs[@]}"
  else die "install manually: ${pkgs[*]}"; fi
fi

case "$(uname -m)" in
  x86_64|amd64)  ARCHES=(x86_64 amd64) ;;
  aarch64|arm64) ARCHES=(arm64 aarch64) ;;
  armv7l|armv7)  ARCHES=(arm armv7) ;;
  i386|i686)     ARCHES=(i686 i386 x86) ;;
  *) die "unsupported arch $(uname -m)" ;;
esac

mkdir -p "$APP_DIR/bin" "$APP_DIR/instances"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

is_elf() { [[ "$(head -c4 "$1" 2>/dev/null | od -An -c | tr -d ' ')" == '177ELF' ]]; }
valid_config() {
  python3 - "$1" <<'PY' 2>/dev/null
import json, sys
c = json.load(open(sys.argv[1]))
need = ("PropagationChannelId", "SponsorId", "RemoteServerListSignaturePublicKey")
sys.exit(0 if all(c.get(k) for k in need) else 1)
PY
}

# --------------------------------------------------------------------- binary
fetch_binary() {
  local dst="$APP_DIR/bin/psiphon-tunnel-core" u a urls=()
  if [[ -f "$SRC/psiphon-tunnel-core" ]]; then
    is_elf "$SRC/psiphon-tunnel-core" || die "./psiphon-tunnel-core is not a Linux binary"
    install -m 755 "$SRC/psiphon-tunnel-core" "$dst"; green "binary: local file"; return
  fi
  [[ -n "${BIN_URL:-}" ]] && urls+=("$BIN_URL")
  for a in "${ARCHES[@]}"; do
    urls+=("https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/master/linux/psiphon-tunnel-core-$a")
    urls+=("https://raw.githubusercontent.com/SpherionOS/PsiphonLinux/main/psiphon-tunnel-core-$a")
    urls+=("https://raw.githubusercontent.com/SpherionOS/PsiphonLinux/master/psiphon-tunnel-core-$a")
  done
  for u in "${urls[@]}"; do
    if curl -fsSL -m 120 "$u" -o "$TMP/bin" && is_elf "$TMP/bin"; then
      install -m 755 "$TMP/bin" "$dst"; green "binary: $u"; return
    fi
  done
  die "could not download psiphon-tunnel-core. Put the binary next to install.sh as ./psiphon-tunnel-core or set BIN_URL=..."
}

# ---------------------------------------------------------------- base config
fetch_config() {
  local dst="$APP_DIR/base.config.json" u urls=()
  if [[ -f "$SRC/base.config.json" ]]; then
    valid_config "$SRC/base.config.json" || die "./base.config.json is not a valid Psiphon config"
    install -m 640 "$SRC/base.config.json" "$dst"; green "config: local file"; return
  fi
  if [[ -f "$dst" ]] && valid_config "$dst"; then green "config: keeping existing $dst"; return; fi
  [[ -n "${CONFIG_URL:-}" ]] && urls+=("$CONFIG_URL")
  urls+=(
    "https://raw.githubusercontent.com/SpherionOS/PsiphonLinux/main/psiphon.config"
    "https://raw.githubusercontent.com/SpherionOS/PsiphonLinux/master/psiphon.config"
  )
  for u in "${urls[@]}"; do
    if curl -fsSL -m 60 "$u" -o "$TMP/cfg" && valid_config "$TMP/cfg"; then
      install -m 640 "$TMP/cfg" "$dst"; green "config: $u"; return
    fi
  done
  die "could not get a Psiphon base config. Put one next to install.sh as ./base.config.json or set CONFIG_URL=..."
}

fetch_binary
fetch_config

# ----------------------------------------------------------------- user/files
id "$SERVICE_USER" >/dev/null 2>&1 || \
  useradd --system --no-create-home --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"

[[ -f "$APP_DIR/countries.conf" ]] || install -m 644 "$SRC/countries.conf" "$APP_DIR/countries.conf"
install -m 755 "$SRC/psiphon-outbound" /usr/local/bin/psiphon-outbound
install -m 644 "$SRC/systemd/psiphon-outbound@.service"         /etc/systemd/system/
install -m 644 "$SRC/systemd/psiphon-outbound-firewall.service" /etc/systemd/system/
install -m 644 "$SRC/systemd/psiphon-outbound-panel.service"    /etc/systemd/system/
install -d -m 700 "$APP_DIR/panel"
install -m 700 "$SRC/panel/panel.py" "$APP_DIR/panel/panel.py"
install -d -m 755 "$APP_DIR/panel/static"
install -m 644 "$SRC"/panel/static/* "$APP_DIR/panel/static/"
chown root:"$SERVICE_USER" "$APP_DIR/base.config.json"
systemctl daemon-reload

# ------------------------------------------------------------------- start up
psiphon-outbound generate
systemctl enable --now psiphon-outbound-firewall >/dev/null
psiphon-outbound start
psiphon-outbound restart >/dev/null

# ------------------------------------------------------------------ web panel
python3 "$APP_DIR/panel/panel.py" --setup
chmod 600 "$APP_DIR/panel.json"
systemctl enable psiphon-outbound-panel >/dev/null
systemctl restart psiphon-outbound-panel

PANEL_PORT="$(python3 -c 'import json;print(json.load(open("/opt/psiphon-outbound/panel.json"))["port"])')"
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  red "ufw is active: open the panel port with:  ufw allow ${PANEL_PORT}/tcp"
fi

green "
Installed. Instances need ~30-90s to connect. Then:
  psiphon-outbound status       # ports & service state
  psiphon-outbound test         # real exit country per port
  psiphon-outbound outbounds    # JSON to paste into x-ui Outbounds
  psiphon-outbound panel        # web panel address
"
