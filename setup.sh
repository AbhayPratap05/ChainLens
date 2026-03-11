#!/usr/bin/env bash
set -euo pipefail

###############################################################################
# setup.sh — Install project dependencies
#
# Add your install commands below (e.g., npm install, pip install, cargo build).
# This script is run once before grading to set up the environment.
###############################################################################

# Decompress block fixtures if not already present
for gz in fixtures/blocks/*.dat.gz; do
  dat="${gz%.gz}"
  if [[ ! -f "$dat" ]]; then
    echo "Decompressing $(basename "$gz")..."
    gunzip -k "$gz"
  fi
done

# Install Node.js dependencies for the web visualizer
WEB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/src/web"
if [[ -d "$WEB_DIR" ]]; then
  echo "Installing Node.js dependencies..."
  (cd "$WEB_DIR" && npm install --prefer-offline 2>&1 | tail -5)
  echo "Building frontend..."
  (cd "$WEB_DIR" && npm run build 2>&1 | tail -5)
fi

echo "Setup complete"
