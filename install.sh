#!/bin/sh
# Installs Gmail Hub for the current user (macOS / Linux) and starts the setup wizard.
set -eu

SOURCE="${GMAIL_HUB_SOURCE:-https://github.com/ryagnaguru/gmail-hub/archive/refs/tags/v0.4.0.tar.gz}"

main() {
  if ! command -v uv >/dev/null 2>&1; then
    echo "Installing uv (Python package manager)..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    PATH="${XDG_BIN_HOME:-$HOME/.local/bin}:$PATH"
  fi
  uv tool install --force --python ">=3.11" "$SOURCE"
  bin="$(uv tool dir --bin)/gmail-hub"
  if [ -z "${GMAIL_HUB_NO_SETUP:-}" ] && (: </dev/tty) 2>/dev/null; then
    PATH="$(uv tool dir --bin):$PATH" "$bin" setup </dev/tty
  else
    echo "Installed. To finish, run: $bin setup"
  fi
}

main  # wrapped so a partly downloaded script does nothing
