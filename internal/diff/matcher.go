package diff

import (
	"strings"

	"github.com/dariotislar/pwsync/internal/models"
)

// MatchOptions configures how entries are matched
type MatchOptions struct {
	FuzzyDomain   bool // Enable fuzzy domain matching
	CaseSensitive bool // Case-sensitive username matching
}

// DefaultMatchOptions returns default matching options
func DefaultMatchOptions() MatchOptions {
	return MatchOptions{
		FuzzyDomain:   false,
		CaseSensitive: false,
	}
}

// MatchKey generates the primary matching key for an entry
func MatchKey(e *models.Entry, opts MatchOptions) string {
	keys := MatchKeys(e, opts)
	if len(keys) > 0 {
		return keys[0]
	}
	return ""
}

// MatchKeys generates all possible matching keys for an entry
// This allows matching entries even when one has a URL and the other doesn't
func MatchKeys(e *models.Entry, opts MatchOptions) []string {
	var keys []string

	domain := ""
	if len(e.URLs) > 0 {
		domain = models.ExtractDomain(e.URLs[0])
		if opts.FuzzyDomain {
			domain = models.ExtractBaseDomain(domain)
		}
	}

	username := e.Username
	name := e.Name
	if !opts.CaseSensitive {
		domain = strings.ToLower(domain)
		username = strings.ToLower(username)
		name = strings.ToLower(name)
	}

	// Primary key: domain + username (if domain exists)
	if domain != "" && username != "" {
		keys = append(keys, domain+"|"+username)
	}

	// Secondary key: name + username (always useful for matching)
	if name != "" && username != "" {
		keys = append(keys, "name:"+name+"|"+username)
	}

	// Fallback: just name (for entries without username)
	if name != "" && username == "" {
		keys = append(keys, "name:"+name)
	}

	// If no keys generated, use name as last resort
	if len(keys) == 0 && name != "" {
		keys = append(keys, "name:"+name)
	}

	return keys
}

// FindMatches finds entries from source that match entries in target
func FindMatches(source, target []*models.Entry, opts MatchOptions) map[string]*models.Entry {
	// Build index of target entries
	targetIndex := make(map[string]*models.Entry)
	for _, e := range target {
		key := MatchKey(e, opts)
		targetIndex[key] = e
	}

	// Find matching entries
	matches := make(map[string]*models.Entry)
	for _, e := range source {
		key := MatchKey(e, opts)
		if match, ok := targetIndex[key]; ok {
			matches[e.ID] = match
		}
	}

	return matches
}

// GroupByDomain groups entries by their primary domain
func GroupByDomain(entries []*models.Entry, fuzzy bool) map[string][]*models.Entry {
	groups := make(map[string][]*models.Entry)

	for _, e := range entries {
		domain := ""
		if len(e.URLs) > 0 {
			domain = models.ExtractDomain(e.URLs[0])
			if fuzzy {
				domain = models.ExtractBaseDomain(domain)
			}
		}
		domain = strings.ToLower(domain)

		groups[domain] = append(groups[domain], e)
	}

	return groups
}
