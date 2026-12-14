#!/usr/bin/env bash
# ==============================================================================
# PiShield Backup & Restore Utility
# Snapshots .env, AdGuard config, and Micro-SIEM state into a portable archive.
# ==============================================================================
set -e

BACKUP_DIR="./backups"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
ARCHIVE="${BACKUP_DIR}/pishield_backup_${TIMESTAMP}.tar.gz"

usage() {
    echo "Usage:"
    echo "  $0 backup                  Create a timestamped backup in ./backups/"
    echo "  $0 restore <archive.tar.gz> Restore configuration and SIEM state"
    exit 1
}

case "${1:-backup}" in
    backup)
        mkdir -p "${BACKUP_DIR}"
        TARGETS=""
        [ -f ".env" ] && TARGETS="${TARGETS} .env"
        [ -d "data/conf" ] && TARGETS="${TARGETS} data/conf"
        [ -f "data/siem_state.json" ] && TARGETS="${TARGETS} data/siem_state.json"

        if [ -z "${TARGETS}" ]; then
            echo "[!] Nothing to back up (.env or data/ not found)."
            exit 1
        fi

        tar -czf "${ARCHIVE}" ${TARGETS}
        echo "[✓] Backup created: ${ARCHIVE}"
        ;;
    restore)
        FILE="${2:-}"
        if [ -z "${FILE}" ] || [ ! -f "${FILE}" ]; then
            echo "[✗] Backup archive not found: ${FILE}"
            usage
        fi
        tar -xzf "${FILE}" -C .
        echo "[✓] Restored from ${FILE}. Restarting PiShield..."
        docker compose up -d
        ;;
    *)
        usage
        ;;
esac
