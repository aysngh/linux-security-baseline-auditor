#!/bin/bash
# ============================================================
# install_deps.sh – Install Python dependencies and optional tools
# ============================================================
# Supports RHEL/CentOS/Rocky and Debian/Ubuntu
# Usage: sudo bash scripts/install_deps.sh
# ============================================================

set -euo pipefail

PYTHON="${PYTHON:-python3}"

echo "======================================================="
echo "  Linux Security Baseline Auditor – Dependency Setup"
echo "======================================================="

# ── Python dependency ────────────────────────────────────────
if ! command -v "$PYTHON" &>/dev/null; then
    echo "[ERROR] Python 3 not found. Install python3 first."
    exit 1
fi

PY_VERSION=$("$PYTHON" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo "  Python : $PY_VERSION"

# Install PyYAML if not already installed
"$PYTHON" -m pip install --quiet pyyaml
echo "  [OK] PyYAML installed"

# ── Optional: install audit tools (requires root) ─────────────
if [[ $EUID -eq 0 ]]; then
    # Detect package manager
    if command -v dnf &>/dev/null; then
        PKG_MGR="dnf"
    elif command -v yum &>/dev/null; then
        PKG_MGR="yum"
    elif command -v apt-get &>/dev/null; then
        PKG_MGR="apt-get"
    else
        echo "[WARN] Cannot detect package manager. Skip system package install."
        PKG_MGR=""
    fi

    if [[ -n "$PKG_MGR" ]]; then
        if [[ "$PKG_MGR" == "apt-get" ]]; then
            apt-get update -qq
            apt-get install -y -q auditd audispd-plugins 2>/dev/null || true
            echo "  [OK] auditd packages installed (apt)"
        else
            $PKG_MGR install -y audit audit-libs 2>/dev/null || true
            echo "  [OK] audit packages installed ($PKG_MGR)"
        fi
    fi
else
    echo "  [SKIP] System package install skipped (not root)"
fi

echo ""
echo "  Dependencies installed. Run the auditor with:"
echo "    sudo python3 audit.py"
echo "    sudo python3 audit.py --output html"
echo ""
