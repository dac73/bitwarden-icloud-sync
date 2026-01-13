#!/bin/bash
# run.sh - Run pwsync with Go directly
#
# Usage: ./scripts/run.sh [command] [args...]
# Example: ./scripts/run.sh sync ./testdata

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR"

# Check if Go is installed
if ! command -v go &>/dev/null; then
    echo "Error: Go is not installed or not in PATH"
    echo "Please install Go from https://go.dev/dl/"
    exit 1
fi

# Run the application
exec go run ./cmd/pwsync "$@"
