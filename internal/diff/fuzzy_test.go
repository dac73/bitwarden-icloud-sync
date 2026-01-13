package diff

import (
	"testing"

	"github.com/dariotislar/pwsync/internal/models"
)

func TestSimilarityScore(t *testing.T) {
	tests := []struct {
		name     string
		a        *models.Entry
		b        *models.Entry
		minScore float64
		maxScore float64
	}{
		{
			name: "identical entries",
			a: &models.Entry{
				Name:     "github.com",
				URLs:     []string{"https://github.com"},
				Username: "user@example.com",
			},
			b: &models.Entry{
				Name:     "github.com",
				URLs:     []string{"https://github.com"},
				Username: "user@example.com",
			},
			minScore: 1.0,
			maxScore: 1.0,
		},
		{
			name: "same domain, different subdomain",
			a: &models.Entry{
				Name:     "login.github.com",
				URLs:     []string{"https://login.github.com"},
				Username: "user@example.com",
			},
			b: &models.Entry{
				Name:     "github.com",
				URLs:     []string{"https://github.com"},
				Username: "user@example.com",
			},
			minScore: 0.7,
			maxScore: 1.0,
		},
		{
			name: "completely different",
			a: &models.Entry{
				Name:     "github.com",
				URLs:     []string{"https://github.com"},
				Username: "alice@example.com",
			},
			b: &models.Entry{
				Name:     "netflix.com",
				URLs:     []string{"https://netflix.com"},
				Username: "bob@test.com",
			},
			minScore: 0.0,
			maxScore: 0.4, // Some similarity due to .com suffix
		},
		{
			name:     "empty entries",
			a:        &models.Entry{},
			b:        &models.Entry{},
			minScore: 0.0,
			maxScore: 0.1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			score := SimilarityScore(tt.a, tt.b)
			if score < tt.minScore || score > tt.maxScore {
				t.Errorf("SimilarityScore() = %f, want between %f and %f",
					score, tt.minScore, tt.maxScore)
			}
		})
	}
}

func TestStringSimilarity(t *testing.T) {
	tests := []struct {
		a        string
		b        string
		minScore float64
	}{
		{"hello", "hello", 1.0},
		{"hello", "hallo", 0.6},
		{"", "", 0.0},
		{"abc", "", 0.0},
		{"github.com", "github.org", 0.7},
	}

	for _, tt := range tests {
		t.Run(tt.a+"_"+tt.b, func(t *testing.T) {
			score := stringSimilarity(tt.a, tt.b)
			if score < tt.minScore {
				t.Errorf("stringSimilarity(%q, %q) = %f, want >= %f",
					tt.a, tt.b, score, tt.minScore)
			}
		})
	}
}

func TestFindFuzzyMatches(t *testing.T) {
	source := []*models.Entry{
		{
			ID:       "s1",
			Name:     "login.github.com",
			URLs:     []string{"https://login.github.com"},
			Username: "user@example.com",
			Password: "pass123",
		},
		{
			ID:       "s2",
			Name:     "totally-different.com",
			URLs:     []string{"https://totally-different.com"},
			Username: "other@test.com",
			Password: "other123",
		},
	}

	target := []*models.Entry{
		{
			ID:       "t1",
			Name:     "github.com",
			URLs:     []string{"https://github.com"},
			Username: "user@example.com",
			Password: "pass123",
		},
	}

	matches := FindFuzzyMatches(source, target, 0.7)

	// Should find a fuzzy match between login.github.com and github.com
	if len(matches) == 0 {
		t.Error("Expected at least one fuzzy match")
	}

	// Matches should be sorted by score descending
	for i := 1; i < len(matches); i++ {
		if matches[i].Score > matches[i-1].Score {
			t.Error("Matches not sorted by score descending")
		}
	}
}

func TestIsPotentialDuplicate(t *testing.T) {
	tests := []struct {
		name string
		a    *models.Entry
		b    *models.Entry
		want bool
	}{
		{
			name: "same password and username",
			a:    &models.Entry{Username: "user", Password: "pass123"},
			b:    &models.Entry{Username: "user", Password: "pass123"},
			want: true,
		},
		{
			name: "different password and low similarity",
			a:    &models.Entry{Username: "alice", Password: "pass123", Name: "site-a.com", URLs: []string{"https://site-a.com"}},
			b:    &models.Entry{Username: "bob", Password: "different", Name: "site-b.org", URLs: []string{"https://site-b.org"}},
			want: false,
		},
		{
			name: "high similarity",
			a: &models.Entry{
				Name:     "github.com",
				URLs:     []string{"https://github.com"},
				Username: "user@example.com",
			},
			b: &models.Entry{
				Name:     "github.com",
				URLs:     []string{"https://github.com"},
				Username: "user@example.com",
			},
			want: true,
		},
		{
			name: "empty username and password but matching",
			a:    &models.Entry{},
			b:    &models.Entry{},
			want: false, // Empty credentials don't count as duplicate
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsPotentialDuplicate(tt.a, tt.b)
			if got != tt.want {
				t.Errorf("IsPotentialDuplicate() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGroupByDomain(t *testing.T) {
	entries := []*models.Entry{
		{ID: "1", URLs: []string{"https://github.com"}},
		{ID: "2", URLs: []string{"https://login.github.com"}},
		{ID: "3", URLs: []string{"https://netflix.com"}},
		{ID: "4", URLs: []string{"https://www.netflix.com"}},
	}

	// Without fuzzy
	groups := GroupByDomain(entries, false)
	if len(groups) != 4 {
		t.Errorf("Without fuzzy: got %d groups, want 4", len(groups))
	}

	// With fuzzy (should group by base domain)
	groups = GroupByDomain(entries, true)
	if len(groups) != 2 {
		t.Errorf("With fuzzy: got %d groups, want 2", len(groups))
	}

	// Check github group has 2 entries
	if len(groups["github.com"]) != 2 {
		t.Errorf("github.com group has %d entries, want 2", len(groups["github.com"]))
	}
}
