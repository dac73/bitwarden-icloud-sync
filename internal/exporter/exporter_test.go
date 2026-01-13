package exporter

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dariotislar/pwsync/internal/models"
	"github.com/dariotislar/pwsync/internal/parser"
)

func TestBitwardenExporter_Export(t *testing.T) {
	entries := []*models.Entry{
		{
			ID:       "test-1",
			Name:     "github.com",
			Username: "user@example.com",
			Password: "secret123",
			URLs:     []string{"https://github.com/login"},
			Notes:    "My GitHub account",
			Type:     models.EntryTypeLogin,
			Folder:   "Work",
			Favorite: true,
			TOTP: &models.TOTPSecret{
				Secret: "JBSWY3DPEHPK3PXP",
				Issuer: "GitHub",
			},
		},
		{
			ID:       "test-2",
			Name:     "example.com",
			Username: "test@test.com",
			Password: "pass456",
			URLs:     []string{"https://example.com"},
			Type:     models.EntryTypeLogin,
		},
	}

	exporter := &BitwardenExporter{}
	var buf bytes.Buffer

	err := exporter.Export(&buf, entries)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}

	// Parse the output
	var export parser.BitwardenExport
	if err := json.Unmarshal(buf.Bytes(), &export); err != nil {
		t.Fatalf("Failed to parse exported JSON: %v", err)
	}

	// Verify structure
	if export.Encrypted {
		t.Error("Export should not be encrypted")
	}

	if len(export.Items) != 2 {
		t.Errorf("Expected 2 items, got %d", len(export.Items))
	}

	// Verify first item
	item := export.Items[0]
	if item.Name != "github.com" {
		t.Errorf("Name = %q, want %q", item.Name, "github.com")
	}
	if item.Login == nil {
		t.Fatal("Login should not be nil")
	}
	if item.Login.Username == nil || *item.Login.Username != "user@example.com" {
		t.Error("Username not exported correctly")
	}
	if item.Login.Password == nil || *item.Login.Password != "secret123" {
		t.Error("Password not exported correctly")
	}
	if item.Login.TOTP == nil || *item.Login.TOTP == "" {
		t.Error("TOTP should be exported")
	}

	// Verify folders
	if len(export.Folders) != 1 {
		t.Errorf("Expected 1 folder, got %d", len(export.Folders))
	}
}

func TestICloudExporter_Export(t *testing.T) {
	entries := []*models.Entry{
		{
			ID:       "test-1",
			Name:     "github.com",
			Username: "user@example.com",
			Password: "secret123",
			URLs:     []string{"https://github.com/login"},
			Notes:    "My GitHub account",
			Type:     models.EntryTypeLogin,
			TOTP: &models.TOTPSecret{
				Secret: "JBSWY3DPEHPK3PXP",
				Issuer: "GitHub",
			},
		},
		{
			ID:       "test-2",
			Name:     "example.com",
			Username: "test@test.com",
			Password: "pass456",
			URLs:     []string{"https://example.com"},
			Type:     models.EntryTypeLogin,
		},
	}

	exporter := &ICloudExporter{}
	var buf bytes.Buffer

	err := exporter.Export(&buf, entries)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}

	// Parse the output as CSV
	reader := csv.NewReader(strings.NewReader(buf.String()))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("Failed to parse exported CSV: %v", err)
	}

	// Should have header + 2 data rows
	if len(records) != 3 {
		t.Errorf("Expected 3 rows (header + 2 data), got %d", len(records))
	}

	// Verify header
	header := records[0]
	expectedHeader := []string{"Title", "URL", "Username", "Password", "Notes", "OTPAuth"}
	for i, h := range expectedHeader {
		if header[i] != h {
			t.Errorf("Header[%d] = %q, want %q", i, header[i], h)
		}
	}

	// Verify first data row
	row := records[1]
	if row[0] != "github.com" {
		t.Errorf("Title = %q, want %q", row[0], "github.com")
	}
	if row[1] != "https://github.com/login" {
		t.Errorf("URL = %q, want %q", row[1], "https://github.com/login")
	}
	if row[2] != "user@example.com" {
		t.Errorf("Username = %q, want %q", row[2], "user@example.com")
	}
	if row[3] != "secret123" {
		t.Errorf("Password = %q, want %q", row[3], "secret123")
	}
	if row[5] == "" {
		t.Error("OTPAuth should not be empty")
	}
}

func TestICloudExporter_SkipsNonLoginEntries(t *testing.T) {
	entries := []*models.Entry{
		{
			ID:   "login",
			Name: "login entry",
			Type: models.EntryTypeLogin,
		},
		{
			ID:   "note",
			Name: "secure note",
			Type: models.EntryTypeSecureNote,
		},
		{
			ID:   "card",
			Name: "credit card",
			Type: models.EntryTypeCard,
		},
	}

	exporter := &ICloudExporter{}
	var buf bytes.Buffer

	err := exporter.Export(&buf, entries)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}

	reader := csv.NewReader(strings.NewReader(buf.String()))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("Failed to parse exported CSV: %v", err)
	}

	// Should only have header + 1 login entry
	if len(records) != 2 {
		t.Errorf("Expected 2 rows (header + 1 login), got %d", len(records))
	}
}

func TestGetExporter(t *testing.T) {
	tests := []struct {
		provider models.Provider
		wantErr  bool
		wantExt  string
	}{
		{models.ProviderBitwarden, false, "json"},
		{models.ProviderICloud, false, "csv"},
		{models.ProviderUnknown, true, ""},
	}

	for _, tt := range tests {
		t.Run(string(tt.provider), func(t *testing.T) {
			exp, err := GetExporter(tt.provider)
			if tt.wantErr {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if exp.FileExtension() != tt.wantExt {
				t.Errorf("FileExtension() = %q, want %q", exp.FileExtension(), tt.wantExt)
			}
		})
	}
}

func TestBitwardenExporter_Provider(t *testing.T) {
	exp := &BitwardenExporter{}
	if exp.Provider() != models.ProviderBitwarden {
		t.Errorf("Provider() = %v, want %v", exp.Provider(), models.ProviderBitwarden)
	}
}

func TestICloudExporter_Provider(t *testing.T) {
	exp := &ICloudExporter{}
	if exp.Provider() != models.ProviderICloud {
		t.Errorf("Provider() = %v, want %v", exp.Provider(), models.ProviderICloud)
	}
}
