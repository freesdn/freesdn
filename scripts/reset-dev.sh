#!/usr/bin/env bash
# FreeSDN Development Reset Script
# Resets the development stack (.env.dev, made by ./install.sh --dev) to a fresh state:
# its containers and ALL its volumes are removed. No other stack is touched.
#
# Usage (from freesdn/ root):
#   ./scripts/reset-dev.sh
#
# Or on Windows PowerShell:
#   .\scripts\reset-dev.ps1

set -e

# Resolve freesdn/ root (parent of scripts/)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FREESDN_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$FREESDN_ROOT"

# The files of the installer, each named with -f: without one, Docker Compose takes those of
# an exported COMPOSE_FILE, and this stopped and started another stack.
PYTHON="$(command -v python3 || command -v python)" || {
    echo "ERROR: Python not found. Install Python 3.10+ and try again."
    exit 1
}
if [ ! -f .env.dev ]; then
    echo "ERROR: There is no .env.dev. ./install.sh --dev makes the development stack."
    exit 1
fi
# The shell's value would win over the file's, and name another stack.
unset COMPOSE_PROJECT_NAME
# Without a name Compose takes the folder's, which can be another stack: its volumes, with
# its database backups, would go.
if [ -z "$("$PYTHON" scripts/env_value.py .env.dev COMPOSE_PROJECT_NAME)" ]; then
    echo "ERROR: .env.dev has no COMPOSE_PROJECT_NAME. Nothing was removed."
    echo "       Set the one of the development stack (COMPOSE_PROJECT_NAME=freesdn-dev)."
    exit 1
fi
FILES="$("$PYTHON" scripts/install_config.py --dev --compose-files)"
COMPOSE_ARGS=(--env-file .env.dev)
while IFS= read -r file; do
    COMPOSE_ARGS+=(-f "${file%$'\r'}")
done <<< "$FILES"

echo "============================================"
echo "FreeSDN Development Environment Reset"
echo "============================================"

# Stop any running services, and remove their volumes for a fresh start
echo -e "\n[1/4] Stopping services and removing their volumes..."
docker compose "${COMPOSE_ARGS[@]}" down --volumes

# Pull latest images
echo -e "\n[2/4] Pulling latest images..."
docker pull postgres:18.6-trixie
docker pull valkey/valkey:8.1.3-bookworm

# Start fresh containers
echo -e "\n[3/4] Starting fresh containers..."
docker compose "${COMPOSE_ARGS[@]}" up -d

# Wait for postgres to be ready
echo -e "\n[4/4] Waiting for PostgreSQL to be ready..."
attempts=0
until docker compose "${COMPOSE_ARGS[@]}" exec -T postgres pg_isready -U freesdn > /dev/null 2>&1; do
    attempts=$((attempts + 1))
    if [ "$attempts" -ge 30 ]; then
        echo "  PostgreSQL did not start in time. Check docker compose logs."
        exit 1
    fi
    echo "  Waiting for PostgreSQL..."
    sleep 2
done
echo "  PostgreSQL is ready!"

echo -e "\n============================================"
echo "Infrastructure ready!"
echo ""
echo "Next steps:"
echo "  1. cd backend"
echo "  2. alembic upgrade head"
echo "  3. python -m scripts.seed_demo_data"
echo "  4. uvicorn app.main:app --reload --port 8000"
echo ""
echo "Default login:"
echo "  Email: admin@example.com"
echo "  Password: demo"
echo "============================================"
