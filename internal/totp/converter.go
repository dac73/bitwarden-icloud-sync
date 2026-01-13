package totp

import (
	"github.com/dariotislar/pwsync/internal/models"
)

// ConvertForProvider converts a TOTP secret to the format expected by a provider
func ConvertForProvider(totp *models.TOTPSecret, target models.Provider) *models.TOTPSecret {
	if totp == nil {
		return nil
	}

	// Both providers use otpauth:// URI format, so minimal conversion needed
	// Just ensure defaults are set correctly
	result := &models.TOTPSecret{
		Secret:    totp.Secret,
		Issuer:    totp.Issuer,
		Account:   totp.Account,
		Algorithm: totp.Algorithm,
		Digits:    totp.Digits,
		Period:    totp.Period,
	}

	// Set defaults if not specified
	if result.Algorithm == "" {
		result.Algorithm = "SHA1"
	}
	if result.Digits == 0 {
		result.Digits = 6
	}
	if result.Period == 0 {
		result.Period = 30
	}

	return result
}

// Normalize ensures TOTP has standard defaults filled in
func Normalize(totp *models.TOTPSecret) *models.TOTPSecret {
	if totp == nil {
		return nil
	}

	return &models.TOTPSecret{
		Secret:    totp.Secret,
		Issuer:    totp.Issuer,
		Account:   totp.Account,
		Algorithm: defaultString(totp.Algorithm, "SHA1"),
		Digits:    defaultInt(totp.Digits, 6),
		Period:    defaultInt(totp.Period, 30),
	}
}

// IsEquivalent checks if two TOTP secrets are functionally equivalent
func IsEquivalent(a, b *models.TOTPSecret) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}

	// Normalize both before comparison
	aNorm := Normalize(a)
	bNorm := Normalize(b)

	// Secret is the key comparison - must match exactly
	if aNorm.Secret != bNorm.Secret {
		return false
	}

	// Algorithm, digits, and period should match for functional equivalence
	if aNorm.Algorithm != bNorm.Algorithm {
		return false
	}
	if aNorm.Digits != bNorm.Digits {
		return false
	}
	if aNorm.Period != bNorm.Period {
		return false
	}

	return true
}

func defaultString(val, def string) string {
	if val == "" {
		return def
	}
	return val
}

func defaultInt(val, def int) int {
	if val == 0 {
		return def
	}
	return val
}
