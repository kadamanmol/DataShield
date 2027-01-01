#!/bin/sh
# Install the DataShield agent for the current user (no sudo), from a build folder.
#
#   ./install.sh path/to/datashield-agent   copy the binary and start it at login
#   ./install.sh --uninstall                 stop it and remove the binary and LaunchAgent
#
# The copy goes to ~/Library/Application Support/DataShield/bin; the LaunchAgent is written by
# the agent itself (`datashield-agent service install`). The DataShield Agent package
# (`make pkg`) installs to /Applications/DataShield Agent instead; then run
# "/Applications/DataShield Agent/datashield-agent" service install.
#
# Enroll first:  datashield-agent enroll --server https://... --token dsenr_...
# The device key stays in your Keychain after uninstall; enrolling again replaces it.
set -eu

LABEL="dev.datashield.agent"
BIN_DIR="$HOME/Library/Application Support/DataShield/bin"
AGENT="$BIN_DIR/datashield-agent"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

if [ "${1:-}" = "--uninstall" ]; then
  if [ -x "$AGENT" ]; then
    "$AGENT" service uninstall
  else
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    rm -f -- "$PLIST"
  fi
  rm -f -- "$AGENT" "$BIN_DIR/datashield-vision" "$BIN_DIR/datashield-ml"
  echo "DataShield agent removed."
  exit 0
fi

SRC="${1:?usage: install.sh path/to/datashield-agent | --uninstall}"
[ -x "$SRC" ] || { echo "not an executable: $SRC" >&2; exit 1; }

mkdir -p "$BIN_DIR"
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

"$AGENT" service install
