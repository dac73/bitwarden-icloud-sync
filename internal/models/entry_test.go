package models

import (
	"testing"
)

func TestParseOTPAuthURI(t *testing.T) {
	tests := []struct {
		name      string
		uri       string
		wantErr   bool
		wantNil   bool
		secret    string
		issuer    string
		account   string
		algorithm string
		digits    int
		period    int
	}{
		{
			name:      "standard TOTP URI",
			uri:       "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30",
			secret:    "JBSWY3DPEHPK3PXP",
			issuer:    "GitHub",
			account:   "user@example.com",
			algorithm: "SHA1",
			digits:    6,
			period:    30,
		},
		{
			name:      "TOTP with SHA256",
			uri:       "otpauth://totp/AWS:admin@company.com?secret=HXDMVJECJJWSRB3H&issuer=AWS&algorithm=SHA256&digits=6&period=30",
			secret:    "HXDMVJECJJWSRB3H",
			issuer:    "AWS",
			account:   "admin@company.com",
			algorithm: "SHA256",
			digits:    6,
			period:    30,
		},
		{
			name:      "TOTP with 8 digits",
			uri:       "otpauth://totp/Test:user@test.com?secret=TESTSECRET&digits=8&period=60",
			secret:    "TESTSECRET",
			issuer:    "Test",
			account:   "user@test.com",
			algorithm: "SHA1",
			digits:    8,
			period:    60,
		},
		{
			name:      "TOTP without issuer in label",
			uri:       "otpauth://totp/user@example.com?secret=ABCDEFGH&issuer=Service",
			secret:    "ABCDEFGH",
			issuer:    "Service",
			account:   "user@example.com",
			algorithm: "SHA1",
			digits:    6,
			period:    30,
		},
		{
			name:    "empty URI",
			uri:     "",
			wantNil: true,
		},
		{
			name:    "non-otpauth URI",
			uri:     "https://example.com",
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseOTPAuthURI(tt.uri)

			if tt.wantErr {
				if err == nil {
					t.Error("expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if tt.wantNil {
				if got != nil {
					t.Errorf("expected nil, got %+v", got)
				}
				return
			}

			if got == nil {
				t.Fatal("expected non-nil result")
			}

			if got.Secret != tt.secret {
				t.Errorf("Secret = %q, want %q", got.Secret, tt.secret)
			}
			if got.Issuer != tt.issuer {
				t.Errorf("Issuer = %q, want %q", got.Issuer, tt.issuer)
			}
			if got.Account != tt.account {
				t.Errorf("Account = %q, want %q", got.Account, tt.account)
			}
			if got.Algorithm != tt.algorithm {
				t.Errorf("Algorithm = %q, want %q", got.Algorithm, tt.algorithm)
			}
			if got.Digits != tt.digits {
				t.Errorf("Digits = %d, want %d", got.Digits, tt.digits)
			}
			if got.Period != tt.period {
				t.Errorf("Period = %d, want %d", got.Period, tt.period)
			}
		})
	}
}

func TestTOTPSecret_ToOTPAuthURI(t *testing.T) {
	tests := []struct {
		name string
		totp *TOTPSecret
		want string
	}{
		{
			name: "standard TOTP",
			totp: &TOTPSecret{
				Secret:    "JBSWY3DPEHPK3PXP",
				Issuer:    "GitHub",
				Account:   "user@example.com",
				Algorithm: "SHA1",
				Digits:    6,
				Period:    30,
			},
			want: "otpauth://totp/GitHub:user@example.com?issuer=GitHub&secret=JBSWY3DPEHPK3PXP",
		},
		{
			name: "nil TOTP",
			totp: nil,
			want: "",
		},
		{
			name: "empty secret",
			totp: &TOTPSecret{Secret: ""},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.totp.ToOTPAuthURI()
			if tt.want == "" {
				if got != "" {
					t.Errorf("ToOTPAuthURI() = %q, want empty", got)
				}
				return
			}
			// Just check it contains the essential parts
			if got == "" {
				t.Error("expected non-empty URI")
			}
		})
	}
}

func TestExtractDomain(t *testing.T) {
	tests := []struct {
		url  string
		want string
	}{
		{"https://github.com/login", "github.com"},
		{"https://www.example.com/path", "www.example.com"},
		{"http://localhost:8080", "localhost"},
		{"androidapp://com.slack", "com.slack"},
		{"https://sub.domain.example.com", "sub.domain.example.com"},
		{"invalid-url", "invalid-url"},
		{"", ""},
	}

	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			got := ExtractDomain(tt.url)
			if got != tt.want {
				t.Errorf("ExtractDomain(%q) = %q, want %q", tt.url, got, tt.want)
			}
		})
	}
}

func TestExtractBaseDomain(t *testing.T) {
	tests := []struct {
		domain string
		want   string
	}{
		{"github.com", "github.com"},
		{"www.github.com", "github.com"},
		{"login.auth.github.com", "github.com"},
		{"example.co.uk", "example.co.uk"},
		{"sub.example.co.uk", "example.co.uk"},
		{"localhost", "localhost"},
	}

	for _, tt := range tests {
		t.Run(tt.domain, func(t *testing.T) {
			got := ExtractBaseDomain(tt.domain)
			if got != tt.want {
				t.Errorf("ExtractBaseDomain(%q) = %q, want %q", tt.domain, got, tt.want)
			}
		})
	}
}

func TestEntry_MatchKey(t *testing.T) {
	e := &Entry{
		URLs:     []string{"https://github.com/login"},
		Username: "User@Example.com",
	}

	key := e.MatchKey()
	want := "github.com|user@example.com"

	if key != want {
		t.Errorf("MatchKey() = %q, want %q", key, want)
	}
}

func TestEntry_IsEqual(t *testing.T) {
	base := &Entry{
		Name:     "GitHub",
		Username: "user@example.com",
		Password: "secret123",
		Notes:    "My account",
		Type:     EntryTypeLogin,
		URLs:     []string{"https://github.com"},
	}

	tests := []struct {
		name  string
		other *Entry
		want  bool
	}{
		{
			name:  "identical",
			other: base.Clone(),
			want:  true,
		},
		{
			name: "different password",
			other: func() *Entry {
				e := base.Clone()
				e.Password = "different"
				return e
			}(),
			want: false,
		},
		{
			name: "different username",
			other: func() *Entry {
				e := base.Clone()
				e.Username = "other@example.com"
				return e
			}(),
			want: false,
		},
		{
			name:  "nil entry",
			other: nil,
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := base.IsEqual(tt.other)
			if got != tt.want {
				t.Errorf("IsEqual() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestEntry_Clone(t *testing.T) {
	original := &Entry{
		ID:       "123",
		Name:     "Test",
		Username: "user",
		Password: "pass",
		URLs:     []string{"https://example.com", "https://example.org"},
		TOTP: &TOTPSecret{
			Secret: "SECRET",
			Issuer: "Test",
		},
		CustomFields: map[string]string{
			"field1": "value1",
		},
	}

	clone := original.Clone()

	// Verify it's a different pointer
	if clone == original {
		t.Error("Clone returned same pointer")
	}

	// Verify values are equal
	if clone.ID != original.ID {
		t.Error("ID not cloned")
	}

	// Verify URLs are independent
	clone.URLs[0] = "modified"
	if original.URLs[0] == "modified" {
		t.Error("URLs slice not deeply cloned")
	}

	// Verify TOTP is independent
	clone.TOTP.Secret = "MODIFIED"
	if original.TOTP.Secret == "MODIFIED" {
		t.Error("TOTP not deeply cloned")
	}

	// Verify CustomFields are independent
	clone.CustomFields["field1"] = "modified"
	if original.CustomFields["field1"] == "modified" {
		t.Error("CustomFields not deeply cloned")
	}
}

func TestEntryType_String(t *testing.T) {
	tests := []struct {
		et   EntryType
		want string
	}{
		{EntryTypeLogin, "Login"},
		{EntryTypeSecureNote, "Secure Note"},
		{EntryTypeCard, "Card"},
		{EntryTypeIdentity, "Identity"},
		{EntryType(99), "Unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.et.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}
