#!/bin/bash
# ============================================================
# quick_audit.sh – Convenience wrapper for the Python auditor
# ============================================================
# Usage:
#   chmod +x scripts/quick_audit.sh
#   sudo ./scripts/quick_audit.sh [--html] [--json] [--all]
# ============================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
AUDIT_PY="$PROJECT_DIR/audit.py"
CONFIG="$PROJECT_DIR/config/default_policy.yaml"
REPORTS_DIR="$PROJECT_DIR/reports"
PYTHON="${PYTHON:-python3}"

mkdir -p "$REPORTS_DIR"

# Parse args
OUTPUT_FORMAT="terminal"
VERBOSE=""

for arg in "$@"; do
    case "$arg" in
        --html)    OUTPUT_FORMAT="html" ;;
        --json)    OUTPUT_FORMAT="json" ;;
        --all)     OUTPUT_FORMAT="all"  ;;
        --verbose|-v) VERBOSE="--verbose" ;;
        --strict)  CONFIG="$PROJECT_DIR/config/strict_policy.yaml" ;;
        *)         echo "Unknown option: $arg"; exit 1 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo ""
    echo "⚠  Warning: Not running as root. Some checks may return errors."
    echo "   Re-run with: sudo ./scripts/quick_audit.sh"
    echo ""
fi

echo "======================================================"
echo "  Linux Security Baseline Auditor"
echo "======================================================"
echo "  Config  : $CONFIG"
echo "  Format  : $OUTPUT_FORMAT"
echo "  Reports : $REPORTS_DIR"
echo "======================================================"

"$PYTHON" "$AUDIT_PY" \
    --config "$CONFIG" \
    --output "$OUTPUT_FORMAT" \
    $VERBOSE

echo ""
echo "Audit complete."
