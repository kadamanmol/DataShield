#!/bin/sh
# Install the DataShield agent for the current user (no sudo).
#
#   ./install.sh path/to/datashield-agent   install the binary and start it at login
#   ./install.sh --uninstall                 stop it and remove the binary and LaunchAgent
#
# Enroll first:  datashield-agent enroll --server https://... --token dsenr_...
# The device key stays in your Keychain after uninstall; enrolling again replaces it.
set -eu

LABEL="dev.datashield.agent"
BIN_DIR="$HOME/Library/Application Support/DataShield/bin"
AGENT="$BIN_DIR/datashield-agent"
LOG_DIR="$HOME/Library/Logs/DataShield"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
HERE="$(cd "$(dirname "$0")" && pwd)"
DOMAIN="gui/$(id -u)"

stop_agent() {
  launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
}

if [ "${1:-}" = "--uninstall" ]; then
  stop_agent
  rm -f -- "$PLIST" "$AGENT" "$BIN_DIR/datashield-vision" "$BIN_DIR/datashield-ml"
  echo "DataShield agent removed."
  exit 0
fi

SRC="${1:?usage: install.sh path/to/datashield-agent | --uninstall}"
[ -x "$SRC" ] || { echo "not an executable: $SRC" >&2; exit 1; }

mkdir -p "$BIN_DIR" "$LOG_DIR" "$(dirname "$PLIST")"
chmod 700 "$BIN_DIR"
cp "$SRC" "$AGENT"
chmod 755 "$AGENT"
# Unsigned builds: clear the download quarantine flag on this copy only.
xattr -d com.apple.quarantine "$AGENT" 2>/dev/null || true
# The optional helpers (photo text reader, on-device model), when built next to the agent.
for helper in datashield-vision datashield-ml; do
  if [ -x "$(dirname "$SRC")/$helper" ]; then
    cp "$(dirname "$SRC")/$helper" "$BIN_DIR/$helper"
    chmod 755 "$BIN_DIR/$helper"
    xattr -d com.apple.quarantine "$BIN_DIR/$helper" 2>/dev/null || true
  fi
done

if ! "$AGENT" status | grep -q "^Device:"; then
  echo "This Mac is not enrolled yet. Run: \"$AGENT\" enroll --server URL --token TOKEN" >&2
  exit 1
fi

# Escape characters that are special to sed, then fill in the plist.
esc() { printf '%s' "$1" | sed -e 's/[&|\\]/\\&/g'; }
sed -e "s|__AGENT_PATH__|$(esc "$AGENT")|" -e "s|__LOG_DIR__|$(esc "$LOG_DIR")|" \
  "$HERE/$LABEL.plist" > "$PLIST"
chmod 644 "$PLIST"
plutil -lint "$PLIST" >/dev/null

stop_agent
launchctl bootstrap "$DOMAIN" "$PLIST"
echo "DataShield agent installed and running. Logs: $LOG_DIR/agent.log"
