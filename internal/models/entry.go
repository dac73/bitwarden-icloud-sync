package models

import (
	"net/url"
	"strings"
	"time"
)

// Provider represents a password manager provider
type Provider string

const (
	ProviderBitwarden Provider = "bitwarden"
	ProviderICloud    Provider = "icloud"
	ProviderUnknown   Provider = "unknown"
)

// EntryType represents the type of password entry
type EntryType int

const (
	EntryTypeLogin      EntryType = 1
	EntryTypeSecureNote EntryType = 2
	EntryTypeCard       EntryType = 3
	EntryTypeIdentity   EntryType = 4
)

func (t EntryType) String() string {
	switch t {
	case EntryTypeLogin:
		return "Login"
	case EntryTypeSecureNote:
		return "Secure Note"
	case EntryTypeCard:
		return "Card"
	case EntryTypeIdentity:
		return "Identity"
	default:
		return "Unknown"
	}
}

// TOTPSecret represents a TOTP configuration
type TOTPSecret struct {
	Secret    string
	Issuer    string
	Account   string
	Algorithm string // SHA1, SHA256, SHA512
	Digits    int    // 6 or 8
	Period    int    // usually 30
}

// ToOTPAuthURI converts the TOTP secret to an otpauth:// URI
func (t *TOTPSecret) ToOTPAuthURI() string {
	if t == nil || t.Secret == "" {
		return ""
	}

	// Build label (issuer:account or just account)
	label := t.Account
	if t.Issuer != "" && t.Account != "" {
		label = t.Issuer + ":" + t.Account
	}

	u := url.URL{
		Scheme: "otpauth",
		Host:   "totp",
		Path:   "/" + label,
	}

	q := url.Values{}
	q.Set("secret", t.Secret)
	if t.Issuer != "" {
		q.Set("issuer", t.Issuer)
	}
	if t.Digits != 0 && t.Digits != 6 {
		q.Set("digits", string(rune('0'+t.Digits)))
	}
	if t.Period != 0 && t.Period != 30 {
		q.Set("period", string(rune('0'+t.Period/10)) + string(rune('0'+t.Period%10)))
	}
	if t.Algorithm != "" && t.Algorithm != "SHA1" {
		q.Set("algorithm", t.Algorithm)
	}

	u.RawQuery = q.Encode()
	return u.String()
}

// ParseOTPAuthURI parses an otpauth:// URI into a TOTPSecret
func ParseOTPAuthURI(uri string) (*TOTPSecret, error) {
	if uri == "" {
		return nil, nil
	}

	u, err := url.Parse(uri)
	if err != nil {
		return nil, err
	}

	if u.Scheme != "otpauth" {
		return nil, nil
	}

	totp := &TOTPSecret{
		Algorithm: "SHA1",
		Digits:    6,
		Period:    30,
	}

	// Parse label (path after /totp/)
	label := strings.TrimPrefix(u.Path, "/")
	if strings.Contains(label, ":") {
		parts := strings.SplitN(label, ":", 2)
		totp.Issuer = parts[0]
		totp.Account = parts[1]
	} else {
		totp.Account = label
	}

	// Parse query parameters
	q := u.Query()
	totp.Secret = q.Get("secret")
	if issuer := q.Get("issuer"); issuer != "" {
		totp.Issuer = issuer
	}
	if algo := q.Get("algorithm"); algo != "" {
		totp.Algorithm = strings.ToUpper(algo)
	}
	if digits := q.Get("digits"); digits != "" {
		if d := parseDigits(digits); d > 0 {
			totp.Digits = d
		}
	}
	if period := q.Get("period"); period != "" {
		if p := parsePeriod(period); p > 0 {
			totp.Period = p
		}
	}

	return totp, nil
}

func parseDigits(s string) int {
	if len(s) == 1 && s[0] >= '0' && s[0] <= '9' {
		return int(s[0] - '0')
	}
	return 0
}

func parsePeriod(s string) int {
	var n int
	for _, c := range s {
		if c >= '0' && c <= '9' {
			n = n*10 + int(c-'0')
		}
	}
	return n
}

// Entry represents a unified password entry across providers
type Entry struct {
	ID           string
	Name         string
	Username     string
	Password     string
	URLs         []string
	TOTP         *TOTPSecret
	Notes        string
	Folder       string
	Type         EntryType
	Source       Provider
	CreatedAt    time.Time
	ModifiedAt   time.Time
	CustomFields map[string]string
	Favorite     bool

	// Original data for re-export
	OriginalData interface{}
}

// PrimaryDomain extracts the primary domain from the first URL
func (e *Entry) PrimaryDomain() string {
	if len(e.URLs) == 0 {
		return ""
	}
	return ExtractDomain(e.URLs[0])
}

// MatchKey returns a key for matching entries (domain + username)
func (e *Entry) MatchKey() string {
	return strings.ToLower(e.PrimaryDomain() + "|" + e.Username)
}

// ExtractDomain extracts the domain from a URL string
func ExtractDomain(urlStr string) string {
	// Handle android app URLs
	if strings.HasPrefix(urlStr, "androidapp://") {
		return strings.TrimPrefix(urlStr, "androidapp://")
	}

	u, err := url.Parse(urlStr)
	if err != nil {
		return urlStr
	}

	host := u.Hostname()
	if host == "" {
		return urlStr
	}

	return host
}

// ExtractBaseDomain extracts the base domain (e.g., example.com from login.example.com)
func ExtractBaseDomain(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) <= 2 {
		return domain
	}

	// Handle common TLDs like co.uk, com.au, etc.
	commonSLDs := map[string]bool{
		"co.uk": true, "com.au": true, "co.nz": true,
		"co.jp": true, "com.br": true, "co.in": true,
	}

	if len(parts) >= 3 {
		lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
		if commonSLDs[lastTwo] {
			if len(parts) >= 3 {
				return parts[len(parts)-3] + "." + lastTwo
			}
		}
	}

	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

// Clone creates a deep copy of the entry
func (e *Entry) Clone() *Entry {
	clone := *e
	clone.URLs = make([]string, len(e.URLs))
	copy(clone.URLs, e.URLs)

	if e.TOTP != nil {
		totpCopy := *e.TOTP
		clone.TOTP = &totpCopy
	}

	if e.CustomFields != nil {
		clone.CustomFields = make(map[string]string)
		for k, v := range e.CustomFields {
			clone.CustomFields[k] = v
		}
	}

	return &clone
}

// IsEqual compares two entries for equality (ignoring source and original data)
func (e *Entry) IsEqual(other *Entry) bool {
	if e == nil || other == nil {
		return e == other
	}

	if e.Name != other.Name ||
		e.Username != other.Username ||
		e.Password != other.Password ||
		e.Notes != other.Notes ||
		e.Type != other.Type {
		return false
	}

	// Compare URLs
	if len(e.URLs) != len(other.URLs) {
		return false
	}
	for i, url := range e.URLs {
		if url != other.URLs[i] {
			return false
		}
	}

	// Compare TOTP
	if (e.TOTP == nil) != (other.TOTP == nil) {
		return false
	}
	if e.TOTP != nil {
		if e.TOTP.Secret != other.TOTP.Secret {
			return false
		}
	}

	return true
}

// Diff returns fields that differ between two entries
func (e *Entry) Diff(other *Entry) map[string][2]string {
	diffs := make(map[string][2]string)

	if e.Name != other.Name {
		diffs["Name"] = [2]string{e.Name, other.Name}
	}
	if e.Username != other.Username {
		diffs["Username"] = [2]string{e.Username, other.Username}
	}
	if e.Password != other.Password {
		diffs["Password"] = [2]string{maskPassword(e.Password), maskPassword(other.Password)}
	}
	if e.Notes != other.Notes {
		diffs["Notes"] = [2]string{e.Notes, other.Notes}
	}

	// Compare TOTP
	eTOTP := ""
	oTOTP := ""
	if e.TOTP != nil {
		eTOTP = e.TOTP.ToOTPAuthURI()
	}
	if other.TOTP != nil {
		oTOTP = other.TOTP.ToOTPAuthURI()
	}
	if eTOTP != oTOTP {
		diffs["TOTP"] = [2]string{eTOTP, oTOTP}
	}

	return diffs
}

func maskPassword(p string) string {
	if len(p) == 0 {
		return ""
	}
	if len(p) <= 4 {
		return strings.Repeat("*", len(p))
	}
	return p[:2] + strings.Repeat("*", len(p)-4) + p[len(p)-2:]
}
