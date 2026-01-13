#!/bin/bash
# container-run.sh - Run pwsync in a container (auto-detects Docker/Podman)
#
# Usage: ./scripts/container-run.sh <data-folder> [additional-args...]
# Example: ./scripts/container-run.sh ./testdata --fuzzy
#
# The script will:
#   1. Auto-detect whether Docker or Podman is available
#   2. Build the container image if needed
#   3. Run the sync command with the specified data folder mounted

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
IMAGE_NAME="pwsync"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Auto-detect container runtime
detect_runtime() {
    if command -v podman &>/dev/null; then
        echo "podman"
    elif command -v docker &>/dev/null; then
        echo "docker"
    else
        log_error "No container runtime found!"
        echo ""
        echo "Please install one of the following:"
        echo "  - Docker: https://docs.docker.com/get-docker/"
        echo "  - Podman: https://podman.io/getting-started/installation"
        exit 1
    fi
}

# Check if image exists
image_exists() {
    local runtime=$1
    $runtime image inspect "$IMAGE_NAME" &>/dev/null
}

# Build the image
build_image() {
    local runtime=$1
    log_info "Building $IMAGE_NAME image using $runtime..."
    cd "$PROJECT_DIR"
    $runtime build -t "$IMAGE_NAME" .
}

# Main
main() {
    if [ $# -lt 1 ]; then
        echo "Usage: $0 <data-folder> [additional-args...]"
        echo ""
        echo "Examples:"
        echo "  $0 ./testdata"
        echo "  $0 ./testdata --fuzzy"
        echo "  $0 /path/to/passwords --no-tui"
        exit 1
    fi

    DATA_FOLDER="$1"
    shift
    EXTRA_ARGS="$@"

    # Validate data folder
    if [ ! -d "$DATA_FOLDER" ]; then
        log_error "Data folder does not exist: $DATA_FOLDER"
        exit 1
    fi

    # Get absolute path
    DATA_FOLDER_ABS="$(cd "$DATA_FOLDER" && pwd)"

    # Detect runtime
    RUNTIME=$(detect_runtime)
    log_info "Using container runtime: $RUNTIME"

    # Build image if needed
    if ! image_exists "$RUNTIME"; then
        build_image "$RUNTIME"
    else
        log_info "Image $IMAGE_NAME already exists"
    fi

    # Create exports directory if it doesn't exist
    EXPORTS_DIR="$PROJECT_DIR/exports"
    mkdir -p "$EXPORTS_DIR"

    log_info "Mounting data folder: $DATA_FOLDER_ABS"
    log_info "Exports will be saved to: $EXPORTS_DIR"

    # Run the container
    # -it: Interactive terminal (required for TUI)
    # --rm: Remove container after exit
    # -v: Mount volumes
    #   - Data folder as read-only (:ro)
    #   - Exports folder as read-write
    exec $RUNTIME run -it --rm \
        -v "$DATA_FOLDER_ABS:/data:ro" \
        -v "$EXPORTS_DIR:/exports" \
        "$IMAGE_NAME" sync /data -o /exports $EXTRA_ARGS
}

main "$@"
