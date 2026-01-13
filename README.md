# pwsync - Bitwarden ↔ iCloud Password Sync

A CLI tool to compare and sync passwords, passkeys, and TOTP secrets between Bitwarden and iCloud Passwords.

## Features

- **Auto-detection**: Automatically detects file format (Bitwarden JSON or iCloud CSV)
- **Interactive TUI**: Git-like diff visualization with colors and scrolling
- **Multiple views**: Filter by all entries, changes only, or new entries
- **Smart matching**: Match entries by URL + username with optional fuzzy domain matching
- **Conflict resolution**: Manual selection for conflicting entries
- **Native export**: Export to each provider's native import format
- **Container support**: Run via Docker or Podman

## Installation

### From Source (Go)

```bash
# Clone the repository
git clone https://github.com/dariotislar/pwsync.git
cd pwsync

# Build
./scripts/build.sh

# Or run directly
./scripts/run.sh sync <folder-path>
```

### Using Docker/Podman

```bash
# The script auto-detects your container runtime
./scripts/container-run.sh <folder-path>
```

## Usage

### Basic Usage

```bash
# Point to a folder containing your password exports
pwsync sync ./my-passwords

# Enable fuzzy domain matching
pwsync sync ./my-passwords --fuzzy

# Non-interactive mode (outputs diff to stdout)
pwsync sync ./my-passwords --no-tui
```

### TUI Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `↑/k`, `↓/j` | Navigate up/down |
| `PgUp/PgDn` | Page up/down |
| `Enter` | Expand/collapse entry details |
| `Space` | Select/deselect entry |
| `a` | Select all visible entries |
| `A` | Deselect all |
| `1-5` | Switch view modes |
| `b` | Resolve conflict: keep Bitwarden |
| `c` | Resolve conflict: keep iCloud |
| `e` | Export selected → Bitwarden format |
| `i` | Export selected → iCloud format |
| `E` | Export all visible → Bitwarden format |
| `I` | Export all visible → iCloud format |
| `?` | Toggle help |
| `q` | Quit |

### View Modes

- `1` - All entries
- `2` - Changed entries (exist in both but differ)
- `3` - New entries (only in one provider)
- `4` - Bitwarden only
- `5` - iCloud only

## Preparing Export Files

### Bitwarden

1. Open Bitwarden (web vault or desktop app)
2. Go to Settings → Export Vault
3. Choose format: `.json`
4. **Important**: Select "Unencrypted" export
5. Save the file

### iCloud Passwords

1. Open System Settings (macOS) or Settings (iOS)
2. Go to Passwords
3. Click `...` menu → Export All Passwords
4. Save the CSV file

## Project Structure

```
pwsync/
├── cmd/pwsync/          # CLI entry point
├── internal/
│   ├── models/          # Data models
│   ├── parser/          # File parsers & detection
│   ├── diff/            # Diff engine
│   ├── totp/            # TOTP converter
│   ├── exporter/        # Export generators
│   └── tui/             # Terminal UI
├── scripts/             # Helper scripts
├── testdata/            # Sample test files
├── Dockerfile
└── README.md
```

## Running with Containers

The tool can run in Docker or Podman. The `container-run.sh` script handles everything:

```bash
# Auto-detects container runtime, builds if needed, and runs
./scripts/container-run.sh ./my-passwords

# With additional flags
./scripts/container-run.sh ./my-passwords --fuzzy
```

Or manually:

```bash
# Build
docker build -t pwsync .

# Run
docker run -it --rm \
  -v /path/to/passwords:/data:ro \
  -v ./exports:/exports \
  pwsync sync /data -o /exports
```

## Security Notes

- **Never commit real password files** to version control
- Export files are unencrypted - handle with care
- The tool processes files locally; no network requests are made
- Consider deleting export files after syncing

## License

MIT
