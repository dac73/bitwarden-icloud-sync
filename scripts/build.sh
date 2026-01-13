#!/bin/bash
# build.sh - Build pwsync binary
#
# Usage: ./scripts/build.sh [output-path]
# Example: ./scripts/build.sh ./bin/pwsync

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR"

# Default output path
OUTPUT="${1:-./bin/pwsync}"

# Create output directory
mkdir -p "$(dirname "$OUTPUT")"

# Check if Go is installed
if ! command -v go &>/dev/null; then
    echo "Error: Go is not installed or not in PATH"
    echo "Please install Go from https://go.dev/dl/"
    exit 1
fi

echo "Building pwsync..."
go build -ldflags="-w -s" -o "$OUTPUT" ./cmd/pwsync

echo "Built: $OUTPUT"
echo ""
echo "Usage:"
echo "  $OUTPUT sync <folder-path>"
echo "  $OUTPUT --help"
