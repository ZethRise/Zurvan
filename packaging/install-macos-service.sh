#!/usr/bin/env bash
# Install, manage, or remove Zurvan as a macOS launchd LaunchDaemon.
# Usage: sudo ./install-macos-service.sh [install|uninstall|start|stop|status]

set -euo pipefail

ACTION="${1:-install}"
LABEL="com.zurvan.proxy"
PLIST_DEST="/Library/LaunchDaemons/${LABEL}.plist"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLIST_SRC="${SCRIPT_DIR}/${LABEL}.plist"
BIN_SRC="${SCRIPT_DIR}/zurvan"
BIN_DEST="/usr/local/bin/zurvan"
CFG_DIR="/usr/local/etc/zurvan"
LOG_DIR="/var/log/zurvan"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: please run this script with sudo (root privileges required for LaunchDaemons)." >&2
  exit 1
fi

case "${ACTION}" in
  install)
    mkdir -p /usr/local/bin "${CFG_DIR}" "${LOG_DIR}"
    if [[ -f "${BIN_SRC}" ]]; then
      install -m 0755 "${BIN_SRC}" "${BIN_DEST}"
    elif [[ ! -x "${BIN_DEST}" ]]; then
      echo "error: zurvan binary not found at '${BIN_SRC}' or '${BIN_DEST}'." >&2
      exit 1
    fi
    install -m 0644 "${PLIST_SRC}" "${PLIST_DEST}"
    chown root:wheel "${PLIST_DEST}"
    if [[ ! -f "${CFG_DIR}/config.toml" ]]; then
      echo "warning: create '${CFG_DIR}/config.toml' before starting the daemon."
    fi
    launchctl bootout "system/${LABEL}" 2>/dev/null || true
    launchctl bootstrap system "${PLIST_DEST}"
    echo "Installed and started Zurvan LaunchDaemon (${LABEL})."
    ;;
  start)
    launchctl kickstart -k "system/${LABEL}"
    echo "Started ${LABEL}."
    ;;
  stop)
    launchctl bootout "system/${LABEL}" 2>/dev/null || true
    echo "Stopped ${LABEL}."
    ;;
  status)
    launchctl print "system/${LABEL}" || echo "${LABEL} is not loaded."
    ;;
  uninstall)
    launchctl bootout "system/${LABEL}" 2>/dev/null || true
    rm -f "${PLIST_DEST}"
    echo "Removed Zurvan LaunchDaemon (${LABEL})."
    ;;
  *)
    echo "Usage: sudo $0 [install|uninstall|start|stop|status]" >&2
    exit 1
    ;;
esac
