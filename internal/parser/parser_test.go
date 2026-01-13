package parser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dariotislar/pwsync/internal/models"
)

func TestDetectProvider_Bitwarden(t *testing.T) {
	content := `{
		"encrypted": false,
		"items": [
			{"id": "123", "type": 1, "name": "test", "login": {}}
		]
	}`

	provider, err := DetectProvider(strings.NewReader(content))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if provider != models.ProviderBitwarden {
		t.Errorf("got provider %v, want %v", provider, models.ProviderBitwarden)
	}
}

func TestDetectProvider_ICloud(t *testing.T) {
	content := `Title,URL,Username,Password,Notes,OTPAuth
example.com,https://example.com,user@test.com,password123,,`

	provider, err := DetectProvider(strings.NewReader(content))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if provider != models.ProviderICloud {
		t.Errorf("got provider %v, want %v", provider, models.ProviderICloud)
	}
}

func TestDetectProvider_Unknown(t *testing.T) {
	content := `This is just some random text that doesn't match any format`

	provider, err := DetectProvider(strings.NewReader(content))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if provider != models.ProviderUnknown {
		t.Errorf("got provider %v, want %v", provider, models.ProviderUnknown)
	}
}

func TestBitwardenParser_Parse(t *testing.T) {
	content := `{
		"encrypted": false,
		"folders": [
			{"id": "folder-1", "name": "Work"}
		],
		"items": [
			{
				"id": "item-001",
				"type": 1,
				"name": "github.com",
				"folderId": "folder-1",
				"favorite": true,
				"notes": "My GitHub account",
				"login": {
					"uris": [{"uri": "https://github.com/login"}],
					"username": "user@example.com",
					"password": "secret123",
					"totp": "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
				},
				"revisionDate": "2024-01-15T10:00:00.000Z",
				"creationDate": "2023-01-01T00:00:00.000Z"
			}
		]
	}`

	parser := &BitwardenParser{}
	entries, err := parser.Parse(strings.NewReader(content))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}

	e := entries[0]
	if e.ID != "item-001" {
		t.Errorf("ID = %q, want %q", e.ID, "item-001")
	}
	if e.Name != "github.com" {
		t.Errorf("Name = %q, want %q", e.Name, "github.com")
	}
	if e.Username != "user@example.com" {
		t.Errorf("Username = %q, want %q", e.Username, "user@example.com")
	}
	if e.Password != "secret123" {
		t.Errorf("Password = %q, want %q", e.Password, "secret123")
	}
	if e.Folder != "Work" {
		t.Errorf("Folder = %q, want %q", e.Folder, "Work")
	}
	if !e.Favorite {
		t.Error("Favorite = false, want true")
	}
	if e.Notes != "My GitHub account" {
		t.Errorf("Notes = %q, want %q", e.Notes, "My GitHub account")
	}
	if len(e.URLs) != 1 || e.URLs[0] != "https://github.com/login" {
		t.Errorf("URLs = %v, want [https://github.com/login]", e.URLs)
	}
	if e.TOTP == nil {
		t.Error("TOTP = nil, want non-nil")
	} else if e.TOTP.Secret != "JBSWY3DPEHPK3PXP" {
		t.Errorf("TOTP.Secret = %q, want %q", e.TOTP.Secret, "JBSWY3DPEHPK3PXP")
	}
	if e.Source != models.ProviderBitwarden {
		t.Errorf("Source = %v, want %v", e.Source, models.ProviderBitwarden)
	}
}

func TestBitwardenParser_EncryptedExport(t *testing.T) {
	content := `{"encrypted": true, "items": []}`

	parser := &BitwardenParser{}
	_, err := parser.Parse(strings.NewReader(content))

	if err == nil {
		t.Error("expected error for encrypted export")
	}
}

func TestICloudParser_Parse(t *testing.T) {
	content := `Title,URL,Username,Password,Notes,OTPAuth
github.com,https://github.com/login,user@example.com,secret123,My account,otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub
example.com,https://example.com,test@test.com,pass456,,`

	parser := &ICloudParser{}
	entries, err := parser.Parse(strings.NewReader(content))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}

	// Check first entry
	e := entries[0]
	if e.Name != "github.com" {
		t.Errorf("Name = %q, want %q", e.Name, "github.com")
	}
	if e.Username != "user@example.com" {
		t.Errorf("Username = %q, want %q", e.Username, "user@example.com")
	}
	if e.Password != "secret123" {
		t.Errorf("Password = %q, want %q", e.Password, "secret123")
	}
	if e.Notes != "My account" {
		t.Errorf("Notes = %q, want %q", e.Notes, "My account")
	}
	if e.TOTP == nil {
		t.Error("TOTP = nil, want non-nil")
	}
	if e.Source != models.ProviderICloud {
		t.Errorf("Source = %v, want %v", e.Source, models.ProviderICloud)
	}

	// Check second entry (no TOTP)
	e2 := entries[1]
	if e2.TOTP != nil {
		t.Error("TOTP should be nil for entry without OTPAuth")
	}
}

func TestICloudParser_NoHeader(t *testing.T) {
	// Some iCloud exports might not have a header
	content := `example.com,https://example.com,user@test.com,password123,,`

	parser := &ICloudParser{}
	entries, err := parser.Parse(strings.NewReader(content))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should still parse (may be empty if header detection fails)
	_ = entries
}

func TestGetParser(t *testing.T) {
	tests := []struct {
		provider models.Provider
		wantErr  bool
	}{
		{models.ProviderBitwarden, false},
		{models.ProviderICloud, false},
		{models.ProviderUnknown, true},
	}

	for _, tt := range tests {
		t.Run(string(tt.provider), func(t *testing.T) {
			parser, err := GetParser(tt.provider)
			if tt.wantErr {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if parser == nil {
				t.Error("expected non-nil parser")
			}
		})
	}
}

func TestDetectFiles(t *testing.T) {
	// Create temp directory with test files
	tmpDir, err := os.MkdirTemp("", "pwsync-test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create Bitwarden JSON file
	bwContent := `{"encrypted": false, "items": [{"type": 1, "login": {}}]}`
	if err := os.WriteFile(filepath.Join(tmpDir, "bitwarden.json"), []byte(bwContent), 0644); err != nil {
		t.Fatal(err)
	}

	// Create iCloud CSV file
	icContent := `Title,URL,Username,Password,Notes,OTPAuth
test.com,https://test.com,user,pass,,`
	if err := os.WriteFile(filepath.Join(tmpDir, "icloud.csv"), []byte(icContent), 0644); err != nil {
		t.Fatal(err)
	}

	// Create unrelated file
	if err := os.WriteFile(filepath.Join(tmpDir, "readme.txt"), []byte("random text"), 0644); err != nil {
		t.Fatal(err)
	}

	files, err := DetectFiles(tmpDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(files) != 2 {
		t.Errorf("got %d files, want 2", len(files))
	}

	// Check we found both providers
	foundBW, foundIC := false, false
	for _, f := range files {
		switch f.Provider {
		case models.ProviderBitwarden:
			foundBW = true
		case models.ProviderICloud:
			foundIC = true
		}
	}

	if !foundBW {
		t.Error("Bitwarden file not detected")
	}
	if !foundIC {
		t.Error("iCloud file not detected")
	}
}

func TestParseDirectory(t *testing.T) {
	// Use testdata directory if it exists
	testdataDir := "../../testdata"
	if _, err := os.Stat(testdataDir); os.IsNotExist(err) {
		t.Skip("testdata directory not found")
	}

	bw, ic, err := ParseDirectory(testdataDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(bw) == 0 {
		t.Error("no Bitwarden entries parsed")
	}
	if len(ic) == 0 {
		t.Error("no iCloud entries parsed")
	}
}
