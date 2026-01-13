package tui

import "github.com/dariotislar/pwsync/internal/diff"

// ViewMode represents the current view filter
type ViewMode int

const (
	ViewAll      ViewMode = iota // Show all entries
	ViewChanged                  // Show only modified entries
	ViewNew                      // Show entries only in one provider
	ViewBWOnly                   // Show entries only in Bitwarden
	ViewICOnly                   // Show entries only in iCloud
)

func (v ViewMode) String() string {
	switch v {
	case ViewAll:
		return "All"
	case ViewChanged:
		return "Changed"
	case ViewNew:
		return "New"
	case ViewBWOnly:
		return "BW Only"
	case ViewICOnly:
		return "iCloud Only"
	default:
		return "Unknown"
	}
}

// FilterEntries returns entries matching the current view mode
func FilterEntries(entries []*diff.DiffEntry, mode ViewMode) []*diff.DiffEntry {
	switch mode {
	case ViewAll:
		return entries

	case ViewChanged:
		var filtered []*diff.DiffEntry
		for _, e := range entries {
			if e.Category == diff.DiffModified {
				filtered = append(filtered, e)
			}
		}
		return filtered

	case ViewNew:
		var filtered []*diff.DiffEntry
		for _, e := range entries {
			if e.Category == diff.DiffOnlyBitwarden || e.Category == diff.DiffOnlyICloud {
				filtered = append(filtered, e)
			}
		}
		return filtered

	case ViewBWOnly:
		var filtered []*diff.DiffEntry
		for _, e := range entries {
			if e.Category == diff.DiffOnlyBitwarden {
				filtered = append(filtered, e)
			}
		}
		return filtered

	case ViewICOnly:
		var filtered []*diff.DiffEntry
		for _, e := range entries {
			if e.Category == diff.DiffOnlyICloud {
				filtered = append(filtered, e)
			}
		}
		return filtered

	default:
		return entries
	}
}

// ViewModes returns all available view modes
func ViewModes() []ViewMode {
	return []ViewMode{ViewAll, ViewChanged, ViewNew, ViewBWOnly, ViewICOnly}
}
