#!/usr/bin/env bash
set -euo pipefail

cd /workspaces/QueryPilot
uv sync --frozen --group dev
npm --prefix frontend ci --no-fund --no-audit
uv run --no-sync alembic -c backend/alembic.ini upgrade head
printf '\nFoundation dependencies and development migration are ready.\n'
printf 'Run the API and frontend commands in README.md; no analytics is enabled yet.\n'
