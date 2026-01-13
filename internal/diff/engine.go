package diff

import (
	"sort"

	"github.com/dariotislar/pwsync/internal/models"
	"github.com/dariotislar/pwsync/internal/totp"
)

// DiffCategory represents the type of difference
type DiffCategory int

const (
	DiffIdentical      DiffCategory = iota // Entry is identical in both
	DiffOnlyBitwarden                      // Entry only exists in Bitwarden
	DiffOnlyICloud                         // Entry only exists in iCloud
	DiffModified                           // Entry exists in both but differs
)

func (c DiffCategory) String() string {
	switch c {
	case DiffIdentical:
		return "identical"
	case DiffOnlyBitwarden:
		return "only_bitwarden"
	case DiffOnlyICloud:
		return "only_icloud"
	case DiffModified:
		return "modified"
	default:
		return "unknown"
	}
}

// DiffEntry represents a single diff result
type DiffEntry struct {
	Category   DiffCategory
	Bitwarden  *models.Entry // Entry from Bitwarden (nil if only in iCloud)
	ICloud     *models.Entry // Entry from iCloud (nil if only in Bitwarden)
	MatchKey   string        // The key used for matching
	Diffs      map[string][2]string // Field differences (field -> [bw_value, ic_value])
	Selected   bool          // Whether user has selected this entry
	Resolution Resolution    // How to resolve conflicts
}

// Resolution represents how a conflict should be resolved
type Resolution int

const (
	ResolutionNone      Resolution = iota // No resolution chosen
	ResolutionBitwarden                   // Keep Bitwarden version
	ResolutionICloud                      // Keep iCloud version
	ResolutionMerge                       // Manual merge
)

// DiffResult contains the complete diff between two password stores
type DiffResult struct {
	Entries       []*DiffEntry
	OnlyBitwarden []*DiffEntry
	OnlyICloud    []*DiffEntry
	Modified      []*DiffEntry
	Identical     []*DiffEntry

	// Statistics
	TotalBitwarden int
	TotalICloud    int
}

// Engine computes diffs between password stores
type Engine struct {
	Options MatchOptions
}

// NewEngine creates a new diff engine
func NewEngine(opts MatchOptions) *Engine {
	return &Engine{Options: opts}
}

// Compute calculates the diff between Bitwarden and iCloud entries
func (e *Engine) Compute(bitwarden, icloud []*models.Entry) *DiffResult {
	result := &DiffResult{
		TotalBitwarden: len(bitwarden),
		TotalICloud:    len(icloud),
	}

	// Build index of iCloud entries by ALL possible match keys
	icloudIndex := make(map[string]*models.Entry)
	icloudUsed := make(map[*models.Entry]bool)
	for _, entry := range icloud {
		keys := MatchKeys(entry, e.Options)
		for _, key := range keys {
			icloudIndex[key] = entry
		}
	}

	// Process Bitwarden entries - try to match using any key
	bwMatched := make(map[*models.Entry]bool)
	for _, bwEntry := range bitwarden {
		keys := MatchKeys(bwEntry, e.Options)
		var icEntry *models.Entry
		var matchedKey string

		// Try each key until we find a match
		for _, key := range keys {
			if ic, found := icloudIndex[key]; found && !icloudUsed[ic] {
				icEntry = ic
				matchedKey = key
				break
			}
		}

		if icEntry != nil {
			icloudUsed[icEntry] = true
			bwMatched[bwEntry] = true

			// Check if entries are identical or modified
			if e.areEntriesEqual(bwEntry, icEntry) {
				diffEntry := &DiffEntry{
					Category:  DiffIdentical,
					Bitwarden: bwEntry,
					ICloud:    icEntry,
					MatchKey:  matchedKey,
				}
				result.Entries = append(result.Entries, diffEntry)
				result.Identical = append(result.Identical, diffEntry)
			} else {
				diffEntry := &DiffEntry{
					Category:  DiffModified,
					Bitwarden: bwEntry,
					ICloud:    icEntry,
					MatchKey:  matchedKey,
					Diffs:     e.computeFieldDiffs(bwEntry, icEntry),
				}
				result.Entries = append(result.Entries, diffEntry)
				result.Modified = append(result.Modified, diffEntry)
			}
		} else {
			// Only in Bitwarden
			diffEntry := &DiffEntry{
				Category:  DiffOnlyBitwarden,
				Bitwarden: bwEntry,
				MatchKey:  keys[0],
			}
			result.Entries = append(result.Entries, diffEntry)
			result.OnlyBitwarden = append(result.OnlyBitwarden, diffEntry)
		}
	}

	// Find entries only in iCloud
	for _, icEntry := range icloud {
		if !icloudUsed[icEntry] {
			keys := MatchKeys(icEntry, e.Options)
			key := ""
			if len(keys) > 0 {
				key = keys[0]
			}
			diffEntry := &DiffEntry{
				Category: DiffOnlyICloud,
				ICloud:   icEntry,
				MatchKey: key,
			}
			result.Entries = append(result.Entries, diffEntry)
			result.OnlyICloud = append(result.OnlyICloud, diffEntry)
		}
	}

	// Sort entries by name for consistent display
	sort.Slice(result.Entries, func(i, j int) bool {
		nameI := e.getEntryName(result.Entries[i])
		nameJ := e.getEntryName(result.Entries[j])
		return nameI < nameJ
	})

	return result
}

func (e *Engine) getEntryName(d *DiffEntry) string {
	if d.Bitwarden != nil {
		return d.Bitwarden.Name
	}
	if d.ICloud != nil {
		return d.ICloud.Name
	}
	return ""
}

func (e *Engine) areEntriesEqual(bw, ic *models.Entry) bool {
	// Compare core fields
	if bw.Username != ic.Username {
		return false
	}
	if bw.Password != ic.Password {
		return false
	}
	if bw.Notes != ic.Notes {
		return false
	}

	// Compare TOTP
	if !totp.IsEquivalent(bw.TOTP, ic.TOTP) {
		return false
	}

	return true
}

func (e *Engine) computeFieldDiffs(bw, ic *models.Entry) map[string][2]string {
	diffs := make(map[string][2]string)

	if bw.Name != ic.Name {
		diffs["Name"] = [2]string{bw.Name, ic.Name}
	}
	if bw.Username != ic.Username {
		diffs["Username"] = [2]string{bw.Username, ic.Username}
	}
	if bw.Password != ic.Password {
		diffs["Password"] = [2]string{maskPassword(bw.Password), maskPassword(ic.Password)}
	}
	if bw.Notes != ic.Notes {
		diffs["Notes"] = [2]string{bw.Notes, ic.Notes}
	}

	// Compare TOTP
	bwTOTP := ""
	icTOTP := ""
	if bw.TOTP != nil {
		bwTOTP = bw.TOTP.ToOTPAuthURI()
	}
	if ic.TOTP != nil {
		icTOTP = ic.TOTP.ToOTPAuthURI()
	}
	if bwTOTP != icTOTP {
		diffs["TOTP"] = [2]string{bwTOTP, icTOTP}
	}

	return diffs
}

func maskPassword(p string) string {
	if len(p) == 0 {
		return "(empty)"
	}
	if len(p) <= 4 {
		return "****"
	}
	return p[:2] + "****" + p[len(p)-2:]
}

// FilterByCategory returns entries matching the given categories
func (r *DiffResult) FilterByCategory(categories ...DiffCategory) []*DiffEntry {
	catMap := make(map[DiffCategory]bool)
	for _, c := range categories {
		catMap[c] = true
	}

	var filtered []*DiffEntry
	for _, e := range r.Entries {
		if catMap[e.Category] {
			filtered = append(filtered, e)
		}
	}
	return filtered
}

// GetSelected returns all selected entries
func (r *DiffResult) GetSelected() []*DiffEntry {
	var selected []*DiffEntry
	for _, e := range r.Entries {
		if e.Selected {
			selected = append(selected, e)
		}
	}
	return selected
}

// SelectAll selects all entries matching the given categories
func (r *DiffResult) SelectAll(categories ...DiffCategory) {
	catMap := make(map[DiffCategory]bool)
	for _, c := range categories {
		catMap[c] = true
	}

	for _, e := range r.Entries {
		if catMap[e.Category] {
			e.Selected = true
		}
	}
}

// ClearSelection clears all selections
func (r *DiffResult) ClearSelection() {
	for _, e := range r.Entries {
		e.Selected = false
	}
}
