package totp

import (
	"testing"

	"github.com/dariotislar/pwsync/internal/models"
)

func TestConvertForProvider(t *testing.T) {
	tests := []struct {
		name   string
		totp   *models.TOTPSecret
		target models.Provider
		want   *models.TOTPSecret
	}{
		{
			name:   "nil TOTP",
			totp:   nil,
			target: models.ProviderBitwarden,
			want:   nil,
		},
		{
			name: "with defaults",
			totp: &models.TOTPSecret{
				Secret: "JBSWY3DPEHPK3PXP",
			},
			target: models.ProviderBitwarden,
			want: &models.TOTPSecret{
				Secret:    "JBSWY3DPEHPK3PXP",
				Algorithm: "SHA1",
				Digits:    6,
				Period:    30,
			},
		},
		{
			name: "preserve existing values",
			totp: &models.TOTPSecret{
				Secret:    "TESTSECRET",
				Issuer:    "Test",
				Account:   "user@test.com",
				Algorithm: "SHA256",
				Digits:    8,
				Period:    60,
			},
			target: models.ProviderICloud,
			want: &models.TOTPSecret{
				Secret:    "TESTSECRET",
				Issuer:    "Test",
				Account:   "user@test.com",
				Algorithm: "SHA256",
				Digits:    8,
				Period:    60,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ConvertForProvider(tt.totp, tt.target)

			if tt.want == nil {
				if got != nil {
					t.Errorf("expected nil, got %+v", got)
				}
				return
			}

			if got == nil {
				t.Fatal("expected non-nil result")
			}

			if got.Secret != tt.want.Secret {
				t.Errorf("Secret = %q, want %q", got.Secret, tt.want.Secret)
			}
			if got.Algorithm != tt.want.Algorithm {
				t.Errorf("Algorithm = %q, want %q", got.Algorithm, tt.want.Algorithm)
			}
			if got.Digits != tt.want.Digits {
				t.Errorf("Digits = %d, want %d", got.Digits, tt.want.Digits)
			}
			if got.Period != tt.want.Period {
				t.Errorf("Period = %d, want %d", got.Period, tt.want.Period)
			}
		})
	}
}

func TestNormalize(t *testing.T) {
	tests := []struct {
		name string
		totp *models.TOTPSecret
		want *models.TOTPSecret
	}{
		{
			name: "nil",
			totp: nil,
			want: nil,
		},
		{
			name: "empty algorithm",
			totp: &models.TOTPSecret{Secret: "ABC"},
			want: &models.TOTPSecret{Secret: "ABC", Algorithm: "SHA1", Digits: 6, Period: 30},
		},
		{
			name: "custom values preserved",
			totp: &models.TOTPSecret{
				Secret:    "XYZ",
				Algorithm: "SHA512",
				Digits:    8,
				Period:    60,
			},
			want: &models.TOTPSecret{
				Secret:    "XYZ",
				Algorithm: "SHA512",
				Digits:    8,
				Period:    60,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Normalize(tt.totp)

			if tt.want == nil {
				if got != nil {
					t.Errorf("expected nil, got %+v", got)
				}
				return
			}

			if got == nil {
				t.Fatal("expected non-nil result")
			}

			if got.Secret != tt.want.Secret {
				t.Errorf("Secret = %q, want %q", got.Secret, tt.want.Secret)
			}
			if got.Algorithm != tt.want.Algorithm {
				t.Errorf("Algorithm = %q, want %q", got.Algorithm, tt.want.Algorithm)
			}
			if got.Digits != tt.want.Digits {
				t.Errorf("Digits = %d, want %d", got.Digits, tt.want.Digits)
			}
			if got.Period != tt.want.Period {
				t.Errorf("Period = %d, want %d", got.Period, tt.want.Period)
			}
		})
	}
}

func TestIsEquivalent(t *testing.T) {
	tests := []struct {
		name string
		a    *models.TOTPSecret
		b    *models.TOTPSecret
		want bool
	}{
		{
			name: "both nil",
			a:    nil,
			b:    nil,
			want: true,
		},
		{
			name: "a nil",
			a:    nil,
			b:    &models.TOTPSecret{Secret: "ABC"},
			want: false,
		},
		{
			name: "b nil",
			a:    &models.TOTPSecret{Secret: "ABC"},
			b:    nil,
			want: false,
		},
		{
			name: "same secret, default values",
			a:    &models.TOTPSecret{Secret: "ABC"},
			b:    &models.TOTPSecret{Secret: "ABC"},
			want: true,
		},
		{
			name: "same secret, explicit defaults",
			a:    &models.TOTPSecret{Secret: "ABC", Algorithm: "SHA1", Digits: 6, Period: 30},
			b:    &models.TOTPSecret{Secret: "ABC"},
			want: true,
		},
		{
			name: "different secrets",
			a:    &models.TOTPSecret{Secret: "ABC"},
			b:    &models.TOTPSecret{Secret: "XYZ"},
			want: false,
		},
		{
			name: "different algorithms",
			a:    &models.TOTPSecret{Secret: "ABC", Algorithm: "SHA1"},
			b:    &models.TOTPSecret{Secret: "ABC", Algorithm: "SHA256"},
			want: false,
		},
		{
			name: "different digits",
			a:    &models.TOTPSecret{Secret: "ABC", Digits: 6},
			b:    &models.TOTPSecret{Secret: "ABC", Digits: 8},
			want: false,
		},
		{
			name: "different periods",
			a:    &models.TOTPSecret{Secret: "ABC", Period: 30},
			b:    &models.TOTPSecret{Secret: "ABC", Period: 60},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsEquivalent(tt.a, tt.b)
			if got != tt.want {
				t.Errorf("IsEquivalent() = %v, want %v", got, tt.want)
			}
		})
	}
}
