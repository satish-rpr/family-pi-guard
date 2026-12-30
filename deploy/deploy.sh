#!/usr/bin/env bash
# Deploy Family Pi Guard (Rust + Angular) to 192.168.0.221, replacing the
# old Python kids-admin service on port 8088.
#
# Recommended entry point from this Windows PC (WSL):
#   wsl
#   cd /mnt/c/path/to/family-pi-guard
#   ./deploy/deploy.sh        # SSH user is hardcoded to satish (see below);
#                               # DEPLOY_HOST defaults to 192.168.0.221
#
# PROMPTS — by design you enter passwords at most twice in a whole run:
#   * SSH: ZERO times if your Windows Pi key can be reused (it is copied
#     into WSL ~/.ssh below; that key is already authorized for satish).
#     Otherwise your SSH password is asked ONCE for the first connection
#     and reused via an SSH ControlMaster for every later ssh/rsync/scp.
#   * sudo: ONCE, in the single consolidated sudo session at the end
#     (directory creation, service install and kids-admin disable all
#     happen inside it, under one sudo timestamp).
#
# The Rust binary is built NATIVELY on the target (so ARM/Pi vs x86 can
# never mismatch). Only the already-built Angular bundle is copied over.
# An existing remote config/kids.json and .env are preserved.
set -euo pipefail

DEPLOY_HOST="${DEPLOY_HOST:-192.168.0.221}"
# Hardcoded on purpose: a stale DEPLOY_USER exported in an old WSL session
# (or saved in .env by an earlier prompt run) must never redirect SSH to
# the wrong account. The Pi SSH account is satish.
DEPLOY_USER="satish"
REMOTE_DIR="/opt/family-pi-guard"
BUILD_REMOTE="~/family-pi-guard-build"
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${DEPLOY_USER}@${DEPLOY_HOST}"

echo "==> Family Pi Guard deploy -> $TARGET:$REMOTE_DIR"

# ---------------------------------------------------------------------------
# 0. SSH setup — prompt at most once, then reuse the connection all run.
# ---------------------------------------------------------------------------
mkdir -p ~/.ssh && chmod 700 ~/.ssh

# Reuse the authorized Pi key from the Windows side, if present. Keys under
# /mnt/c are world-readable mounts, which ssh refuses; copy with 600 first.
SSH_KEY_FILE=""
for src in /mnt/c/Users/*/.ssh/id_ed25519_globetune_pi /mnt/c/Users/*/.ssh/id_ed25519 /mnt/c/Users/*/.ssh/id_rsa; do
  [ -f "$src" ] || continue
  dst="$HOME/.ssh/$(basename "$src")"
  [ -f "$dst" ] || cp "$src" "$dst"
  chmod 600 "$dst"
  SSH_KEY_FILE="$dst"
  echo "    using SSH key $dst"
  break
done

# ControlMaster: first connection authenticates (key, or one password
# prompt); every later ssh/rsync/scp in this run reuses that connection.
# NOTE: a copied key with a non-default name (id_ed25519_globetune_pi) is
# NOT picked up by ssh automatically — it must be named with -i, hence
# IdentitiesOnly + explicit -i when we copied one.
SSH_OPTS="-o ControlMaster=auto -o ControlPath=$HOME/.ssh/family-pi-guard-%C -o ControlPersist=600 -o ServerAliveInterval=30"
if [ -n "$SSH_KEY_FILE" ]; then
  SSH_OPTS="$SSH_OPTS -i $SSH_KEY_FILE -o IdentitiesOnly=yes"
fi
close_master() { ssh -O exit -o ControlPath="$HOME/.ssh/family-pi-guard-%C" "$TARGET" >/dev/null 2>&1 || true; }
trap close_master EXIT

echo "    connecting to $TARGET (you may be asked for the satish password ONCE here)..."
# shellcheck disable=SC2086
ssh $SSH_OPTS "$TARGET" "true"
echo "    connected — subsequent steps reuse this authentication."

# ---------------------------------------------------------------------------
# 1. Frontend bundle (already built on Windows; only build if missing)
# ---------------------------------------------------------------------------
echo "==> Preparing Angular frontend bundle..."
# Prefer the already-built bundle (static JS/CSS is platform-independent).
# Rebuilding inside WSL against the Windows-installed node_modules can fail
# on native binaries (esbuild), so only build when no bundle exists yet.
if [ -f "$SRC_DIR/frontend/dist/frontend/browser/index.html" ]; then
  echo "    using pre-built frontend/dist bundle."
elif command -v npm >/dev/null 2>&1; then
  (cd "$SRC_DIR/frontend" && { [ -d node_modules ] || npm install; } && npm run build)
else
  echo "ERROR: no pre-built frontend/dist and npm not found. Run 'npm run build' in frontend/ on Windows first." >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 2. Stage everything in satish's home dir (no sudo needed for this part)
# ---------------------------------------------------------------------------
echo "==> Staging sources on target (home dir, no sudo yet)..."
# shellcheck disable=SC2086
ssh $SSH_OPTS "$TARGET" "mkdir -p $BUILD_REMOTE/backend-src $BUILD_REMOTE/config $BUILD_REMOTE/frontend/dist/frontend/browser"
rsync -az -e "ssh $SSH_OPTS" --delete --exclude target "$SRC_DIR/backend/" "$TARGET:$BUILD_REMOTE/backend-src/"
rsync -az -e "ssh $SSH_OPTS" --delete "$SRC_DIR/frontend/dist/frontend/browser/" "$TARGET:$BUILD_REMOTE/frontend/dist/frontend/browser/"
rsync -az -e "ssh $SSH_OPTS" "$SRC_DIR/config/kids.json" "$TARGET:$BUILD_REMOTE/config/kids.json"
if [ -f "$SRC_DIR/.env" ]; then
  scp $SSH_OPTS "$SRC_DIR/.env" "$TARGET:$BUILD_REMOTE/.env"
else
  scp $SSH_OPTS "$SRC_DIR/.env.example" "$TARGET:$BUILD_REMOTE/.env"
  echo "    NOTE: no local .env found — the example template was staged; edit $REMOTE_DIR/.env on the Pi afterwards."
fi
sed "s/__APP_USER__/$DEPLOY_USER/" "$SRC_DIR/deploy/family-pi-guard.service" > /tmp/family-pi-guard.service
scp $SSH_OPTS /tmp/family-pi-guard.service "$TARGET:$BUILD_REMOTE/family-pi-guard.service"

# ---------------------------------------------------------------------------
# 3. Build the Rust binary on the target (still no sudo)
# ---------------------------------------------------------------------------
echo "==> Building Rust release binary on target (installs rustup there if cargo is missing)..."
# shellcheck disable=SC2086
ssh $SSH_OPTS "$TARGET" 'export PATH="$HOME/.cargo/bin:$PATH"; command -v cargo >/dev/null 2>&1 || curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y; cargo build --release --manifest-path "$HOME/family-pi-guard-build/backend-src/Cargo.toml"'

# ---------------------------------------------------------------------------
# 4. ONE sudo session: install everything + swap services.
#    (Your sudo password for satish is asked exactly once, here.)
# ---------------------------------------------------------------------------
echo "==> Installing on target (single sudo prompt for satish)..."
# Stage the remote install script as a FILE first. (Feeding it via a stdin
# heredoc over ssh occupies stdin, so ssh cannot allocate a pty and sudo
# cannot prompt: "a terminal is required to read the password".)
cat > /tmp/family-pi-guard-remote-install.sh <<'REMOTE_EOF'
set -e
B=/home/satish/family-pi-guard-build
mkdir -p /opt/family-pi-guard/config /opt/family-pi-guard/frontend/dist/frontend/browser
cp "$B/backend-src/target/release/family-pi-guard" /opt/family-pi-guard/family-pi-guard.new
chmod +x /opt/family-pi-guard/family-pi-guard.new
mv /opt/family-pi-guard/family-pi-guard.new /opt/family-pi-guard/family-pi-guard
cp -a "$B/frontend/dist/frontend/browser/." /opt/family-pi-guard/frontend/dist/frontend/browser/
if [ ! -f /opt/family-pi-guard/config/kids.json ]; then
  echo "    installing staged kids.json (none existed on the Pi yet)"
  cp "$B/config/kids.json" /opt/family-pi-guard/config/kids.json
else
  echo "    keeping existing /opt/family-pi-guard/config/kids.json (portal-added accounts survive)"
fi
if [ ! -f /opt/family-pi-guard/.env ]; then
  echo "    installing staged .env (none existed on the Pi yet)"
  cp "$B/.env" /opt/family-pi-guard/.env
  chmod 600 /opt/family-pi-guard/.env
else
  echo "    keeping existing /opt/family-pi-guard/.env"
fi
chown -R satish:satish /opt/family-pi-guard
# Free port 8088 from the old Python admin before starting the new service.
systemctl disable --now kids-admin 2>/dev/null || true
install -m 644 "$B/family-pi-guard.service" /etc/systemd/system/family-pi-guard.service
systemctl daemon-reload
systemctl enable family-pi-guard
systemctl restart family-pi-guard
REMOTE_EOF
# shellcheck disable=SC2086
scp $SSH_OPTS /tmp/family-pi-guard-remote-install.sh "$TARGET:$BUILD_REMOTE/remote-install.sh"
echo "    sudo will prompt once, in this terminal:"
# shellcheck disable=SC2086
ssh -t $SSH_OPTS "$TARGET" "sudo bash $BUILD_REMOTE/remote-install.sh"

# ---------------------------------------------------------------------------
# 5. Health check over the same reused connection
# ---------------------------------------------------------------------------
echo "==> Health check..."
sleep 2
# shellcheck disable=SC2086
ssh $SSH_OPTS "$TARGET" "curl -s http://127.0.0.1:8088/api/health || systemctl status family-pi-guard --no-pager -n 20"
echo
echo "Done. Open http://$DEPLOY_HOST:8088/"
# ControlMaster is closed by the EXIT trap.
