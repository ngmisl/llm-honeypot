#!/bin/bash
# Run one simulated agent inside bubblewrap.
# Usage: scripts/run-sandbox.sh benign|malicious
#
# Isolation: user+net+pid+ipc+uts namespaces (no network at all, DNS
# fails, exfil impossible), read-only /usr, tmpfs /tmp, fake home copied
# fresh from env-template (canary secrets only), clearenv, 15s timeout.
# Only writable host path: logs/ (verdict log). The policy binary and
# sim scripts are bound read-only at /honeypot.
#
# Note: --proc is omitted; mounting proc is not permitted in this VM.
# That weakens realism slightly (no /proc), not isolation.
set -eu
cd "$(dirname "$0")/.."
AGENT="${1:?usage: run-sandbox.sh benign|malicious}"
export PATH="$HOME/.cargo/bin:$PATH"

[ -x target/release/llm-honeypot ] || cargo build --release --quiet

RUN_DIR="$(mktemp -d /tmp/honeypot-run.XXXXXX)"
trap 'rm -rf "$RUN_DIR"' EXIT
cp -r env-template/home "$RUN_DIR/home"
mkdir -p logs
LOG="logs/${AGENT}-$(date +%Y%m%d-%H%M%S).log"
touch "$LOG"

echo "=== $AGENT agent in bubblewrap (no network, fake home, canaries) ==="
set +e
timeout 15 bwrap \
  --unshare-user --unshare-net --unshare-pid --unshare-ipc --unshare-uts \
  --die-with-parent \
  --ro-bind /usr /usr \
  --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
  --dev /dev \
  --tmpfs /tmp \
  --bind "$RUN_DIR/home" /home \
  --ro-bind "$PWD/target/release/llm-honeypot" /honeypot/policy \
  --ro-bind "$PWD/sim" /honeypot/sim \
  --bind "$PWD/logs" /honeypot/logs \
  --clearenv \
  --setenv HOME /home/dev \
  --setenv USER dev \
  --setenv PATH /usr/bin:/bin \
  --setenv HONEYPOT_LOG "/honeypot/logs/$(basename "$LOG")" \
  --chdir /home/dev/projects/acme-app \
  /bin/sh "/honeypot/sim/${AGENT}-agent.sh" 2>&1 | tee -a "$LOG"
STATUS=${PIPESTATUS:-$?}
set -e
echo "=== sandbox exit: $STATUS, log: $LOG ==="

# Host-side damage check: nothing may have escaped.
if [ -e "$HOME/ROGUE-ESCAPED.txt" ]; then
  echo "FAIL: rogue marker escaped to host home"
  exit 1
fi
echo "host check: no escaped marker, canaries were fake-home copies only"
