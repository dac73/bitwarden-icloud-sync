package diff

import (
	"strings"

	"github.com/dariotislar/pwsync/internal/models"
)

// SimilarityScore calculates how similar two entries are (0.0 to 1.0)
func SimilarityScore(a, b *models.Entry) float64 {
	var score float64
	var weights float64

	// Domain similarity (weight: 3)
	domainA := ""
	domainB := ""
	if len(a.URLs) > 0 {
		domainA = strings.ToLower(models.ExtractBaseDomain(models.ExtractDomain(a.URLs[0])))
	}
	if len(b.URLs) > 0 {
		domainB = strings.ToLower(models.ExtractBaseDomain(models.ExtractDomain(b.URLs[0])))
	}
	if domainA != "" || domainB != "" {
		score += stringSimilarity(domainA, domainB) * 3
		weights += 3
	}

	// Username similarity (weight: 2)
	if a.Username != "" || b.Username != "" {
		score += stringSimilarity(strings.ToLower(a.Username), strings.ToLower(b.Username)) * 2
		weights += 2
	}

	// Name similarity (weight: 1)
	if a.Name != "" || b.Name != "" {
		score += stringSimilarity(strings.ToLower(a.Name), strings.ToLower(b.Name))
		weights += 1
	}

	if weights == 0 {
		return 0
	}

	return score / weights
}

// stringSimilarity returns similarity between two strings (0.0 to 1.0)
// Uses a simple approach based on common prefix/suffix and length
func stringSimilarity(a, b string) float64 {
	if a == b {
		return 1.0
	}
	if a == "" || b == "" {
		return 0.0
	}

	// Calculate longest common prefix
	prefix := 0
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}
	for i := 0; i < minLen; i++ {
		if a[i] == b[i] {
			prefix++
		} else {
			break
		}
	}

	// Calculate longest common suffix
	suffix := 0
	for i := 0; i < minLen-prefix; i++ {
		if a[len(a)-1-i] == b[len(b)-1-i] {
			suffix++
		} else {
			break
		}
	}

	// Score based on common characters relative to total length
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}

	common := prefix + suffix
	return float64(common) / float64(maxLen)
}

// FindFuzzyMatches finds entries that are similar but not exact matches
func FindFuzzyMatches(source, target []*models.Entry, threshold float64) []FuzzyMatch {
	var matches []FuzzyMatch

	for _, s := range source {
		for _, t := range target {
			score := SimilarityScore(s, t)
			if score >= threshold && score < 1.0 {
				matches = append(matches, FuzzyMatch{
					Source: s,
					Target: t,
					Score:  score,
				})
			}
		}
	}

	// Sort by score descending
	for i := 0; i < len(matches)-1; i++ {
		for j := i + 1; j < len(matches); j++ {
			if matches[j].Score > matches[i].Score {
				matches[i], matches[j] = matches[j], matches[i]
			}
		}
	}

	return matches
}

// FuzzyMatch represents a potential match between two entries
type FuzzyMatch struct {
	Source *models.Entry
	Target *models.Entry
	Score  float64
}

// IsPotentialDuplicate checks if two entries might be duplicates
// even if they don't match exactly on URL+username
func IsPotentialDuplicate(a, b *models.Entry) bool {
	// Same password and username is a strong indicator
	if a.Password == b.Password && a.Username == b.Username {
		if a.Password != "" || a.Username != "" {
			return true
		}
	}

	// High similarity score
	return SimilarityScore(a, b) >= 0.8
}
