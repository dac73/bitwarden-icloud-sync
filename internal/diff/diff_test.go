package diff

import (
	"testing"

	"github.com/dariotislar/pwsync/internal/models"
)

func TestMatchKey(t *testing.T) {
	tests := []struct {
		name   string
		entry  *models.Entry
		opts   MatchOptions
		want   string
	}{
		{
			name: "standard matching",
			entry: &models.Entry{
				URLs:     []string{"https://github.com/login"},
				Username: "User@Example.com",
			},
			opts: DefaultMatchOptions(),
			want: "github.com|user@example.com",
		},
		{
			name: "fuzzy domain matching",
			entry: &models.Entry{
				URLs:     []string{"https://login.auth.github.com"},
				Username: "user@example.com",
			},
			opts: MatchOptions{FuzzyDomain: true},
			want: "github.com|user@example.com",
		},
		{
			name: "case sensitive",
			entry: &models.Entry{
				URLs:     []string{"https://GitHub.com"},
				Username: "User@Example.com",
			},
			opts: MatchOptions{CaseSensitive: true},
			want: "GitHub.com|User@Example.com",
		},
		{
			name: "no URL with username",
			entry: &models.Entry{
				Name:     "My Service",
				Username: "user@example.com",
			},
			opts: DefaultMatchOptions(),
			want: "name:my service|user@example.com",
		},
		{
			name: "no URL no username",
			entry: &models.Entry{
				Name: "My Service",
			},
			opts: DefaultMatchOptions(),
			want: "name:my service",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := MatchKey(tt.entry, tt.opts)
			if got != tt.want {
				t.Errorf("MatchKey() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEngine_Compute(t *testing.T) {
	bitwarden := []*models.Entry{
		{
			ID:       "bw-1",
			Name:     "github.com",
			URLs:     []string{"https://github.com"},
			Username: "user@example.com",
			Password: "password123",
		},
		{
			ID:       "bw-2",
			Name:     "slack.com",
			URLs:     []string{"https://slack.com"},
			Username: "user@example.com",
			Password: "slackpass",
		},
		{
			ID:       "bw-3",
			Name:     "netflix.com",
			URLs:     []string{"https://netflix.com"},
			Username: "user@example.com",
			Password: "netflix-bw",
		},
	}

	icloud := []*models.Entry{
		{
			ID:       "ic-1",
			Name:     "github.com",
			URLs:     []string{"https://github.com"},
			Username: "user@example.com",
			Password: "password123", // Same as BW
		},
		{
			ID:       "ic-2",
			Name:     "spotify.com",
			URLs:     []string{"https://spotify.com"},
			Username: "user@example.com",
			Password: "spotifypass",
		},
		{
			ID:       "ic-3",
			Name:     "netflix.com",
			URLs:     []string{"https://netflix.com"},
			Username: "user@example.com",
			Password: "netflix-ic", // Different from BW
		},
	}

	engine := NewEngine(DefaultMatchOptions())
	result := engine.Compute(bitwarden, icloud)

	// Check counts
	if result.TotalBitwarden != 3 {
		t.Errorf("TotalBitwarden = %d, want 3", result.TotalBitwarden)
	}
	if result.TotalICloud != 3 {
		t.Errorf("TotalICloud = %d, want 3", result.TotalICloud)
	}

	// Check categories
	if len(result.Identical) != 1 {
		t.Errorf("Identical = %d, want 1 (github.com)", len(result.Identical))
	}
	if len(result.Modified) != 1 {
		t.Errorf("Modified = %d, want 1 (netflix.com)", len(result.Modified))
	}
	if len(result.OnlyBitwarden) != 1 {
		t.Errorf("OnlyBitwarden = %d, want 1 (slack.com)", len(result.OnlyBitwarden))
	}
	if len(result.OnlyICloud) != 1 {
		t.Errorf("OnlyICloud = %d, want 1 (spotify.com)", len(result.OnlyICloud))
	}

	// Verify modified entry has correct diff
	if len(result.Modified) > 0 {
		mod := result.Modified[0]
		if mod.Diffs == nil {
			t.Error("Modified entry should have Diffs")
		} else if _, ok := mod.Diffs["Password"]; !ok {
			t.Error("Modified entry should have Password diff")
		}
	}
}

func TestEngine_ComputeWithFuzzyMatching(t *testing.T) {
	bitwarden := []*models.Entry{
		{
			ID:       "bw-1",
			Name:     "login.github.com",
			URLs:     []string{"https://login.github.com"},
			Username: "user@example.com",
			Password: "password123",
		},
	}

	icloud := []*models.Entry{
		{
			ID:       "ic-1",
			Name:     "github.com",
			URLs:     []string{"https://github.com"},
			Username: "user@example.com",
			Password: "password123",
		},
	}

	// Without fuzzy matching - should be different entries
	engine := NewEngine(MatchOptions{FuzzyDomain: false})
	result := engine.Compute(bitwarden, icloud)

	if len(result.Identical) != 0 {
		t.Error("Without fuzzy matching, entries should not match")
	}

	// With fuzzy matching - should match
	engine = NewEngine(MatchOptions{FuzzyDomain: true})
	result = engine.Compute(bitwarden, icloud)

	if len(result.Identical) != 1 {
		t.Error("With fuzzy matching, entries should match")
	}
}

func TestDiffResult_FilterByCategory(t *testing.T) {
	result := &DiffResult{
		Entries: []*DiffEntry{
			{Category: DiffIdentical},
			{Category: DiffModified},
			{Category: DiffOnlyBitwarden},
			{Category: DiffOnlyICloud},
		},
	}

	// Filter for new entries only
	filtered := result.FilterByCategory(DiffOnlyBitwarden, DiffOnlyICloud)
	if len(filtered) != 2 {
		t.Errorf("FilterByCategory returned %d entries, want 2", len(filtered))
	}
}

func TestDiffResult_SelectAll(t *testing.T) {
	result := &DiffResult{
		Entries: []*DiffEntry{
			{Category: DiffIdentical},
			{Category: DiffModified},
			{Category: DiffOnlyBitwarden},
		},
	}

	// Select all modified
	result.SelectAll(DiffModified)

	selectedCount := 0
	for _, e := range result.Entries {
		if e.Selected {
			selectedCount++
			if e.Category != DiffModified {
				t.Error("Non-modified entry was selected")
			}
		}
	}

	if selectedCount != 1 {
		t.Errorf("Selected %d entries, want 1", selectedCount)
	}
}

func TestDiffResult_ClearSelection(t *testing.T) {
	result := &DiffResult{
		Entries: []*DiffEntry{
			{Category: DiffModified, Selected: true},
			{Category: DiffOnlyBitwarden, Selected: true},
		},
	}

	result.ClearSelection()

	for _, e := range result.Entries {
		if e.Selected {
			t.Error("Entry still selected after ClearSelection")
		}
	}
}

func TestEngine_ComputeWithMissingURL(t *testing.T) {
	// Test that entries match when one has URL and the other doesn't,
	// using name+username as fallback key
	bitwarden := []*models.Entry{
		{
			ID:       "bw-1",
			Name:     "Arc browser",
			URLs:     []string{}, // No URL in Bitwarden
			Username: "user@example.com",
			Password: "password123",
		},
	}

	icloud := []*models.Entry{
		{
			ID:       "ic-1",
			Name:     "Arc browser",
			URLs:     []string{"https://arc.net/"}, // Has URL in iCloud
			Username: "user@example.com",
			Password: "password123",
		},
	}

	engine := NewEngine(DefaultMatchOptions())
	result := engine.Compute(bitwarden, icloud)

	// Should match via name+username fallback
	if len(result.Identical) != 1 {
		t.Errorf("Expected 1 identical entry, got %d", len(result.Identical))
		if len(result.OnlyBitwarden) > 0 {
			t.Errorf("OnlyBitwarden: %d entries", len(result.OnlyBitwarden))
		}
		if len(result.OnlyICloud) > 0 {
			t.Errorf("OnlyICloud: %d entries", len(result.OnlyICloud))
		}
	}
}

func TestDiffCategory_String(t *testing.T) {
	tests := []struct {
		cat  DiffCategory
		want string
	}{
		{DiffIdentical, "identical"},
		{DiffModified, "modified"},
		{DiffOnlyBitwarden, "only_bitwarden"},
		{DiffOnlyICloud, "only_icloud"},
		{DiffCategory(99), "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.cat.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}
