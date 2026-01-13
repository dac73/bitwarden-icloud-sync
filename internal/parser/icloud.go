package parser

import (
	"encoding/csv"
	"io"
	"strings"

	"github.com/dariotislar/pwsync/internal/models"
)

// ICloudParser parses iCloud Passwords CSV exports
type ICloudParser struct{}

// Provider returns the provider type
func (p *ICloudParser) Provider() models.Provider {
	return models.ProviderICloud
}

// Parse parses iCloud CSV export
func (p *ICloudParser) Parse(r io.Reader) ([]*models.Entry, error) {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = -1 // Allow variable fields

	records, err := reader.ReadAll()
	if err != nil {
		return nil, &ParseError{Message: "invalid CSV format", Err: err}
	}

	if len(records) == 0 {
		return nil, &ParseError{Message: "empty CSV file"}
	}

	// Detect column mapping from header
	header := records[0]
	colMap := p.detectColumns(header)

	var entries []*models.Entry
	for i, record := range records[1:] {
		entry, err := p.parseRecord(record, colMap, i+2)
		if err != nil {
			continue // Skip invalid records
		}
		if entry != nil {
			entries = append(entries, entry)
		}
	}

	return entries, nil
}

// columnMap maps field names to column indices
type columnMap struct {
	Title    int
	URL      int
	Username int
	Password int
	Notes    int
	OTPAuth  int
}

func (p *ICloudParser) detectColumns(header []string) columnMap {
	cm := columnMap{
		Title:    -1,
		URL:      -1,
		Username: -1,
		Password: -1,
		Notes:    -1,
		OTPAuth:  -1,
	}

	for i, col := range header {
		col = strings.ToLower(strings.TrimSpace(col))
		switch {
		case col == "title" || col == "name":
			cm.Title = i
		case col == "url" || col == "website" || col == "urls":
			cm.URL = i
		case col == "username" || col == "user" || col == "login":
			cm.Username = i
		case col == "password" || col == "pass":
			cm.Password = i
		case col == "notes" || col == "note" || col == "comments":
			cm.Notes = i
		case col == "otpauth" || col == "otp" || col == "totp" || col == "2fa":
			cm.OTPAuth = i
		}
	}

	// If no header detected, assume standard iCloud format
	// Title,URL,Username,Password,Notes,OTPAuth
	if cm.Title == -1 && cm.URL == -1 && cm.Username == -1 {
		// Check if first row looks like data (has URL-like content)
		if len(header) >= 4 {
			for _, val := range header {
				if strings.Contains(val, "http") || strings.Contains(val, ".") {
					// Looks like data, not header - use default positions
					cm.Title = 0
					cm.URL = 1
					cm.Username = 2
					cm.Password = 3
					if len(header) > 4 {
						cm.Notes = 4
					}
					if len(header) > 5 {
						cm.OTPAuth = 5
					}
					break
				}
			}
		}
	}

	return cm
}

func (p *ICloudParser) parseRecord(record []string, cm columnMap, lineNum int) (*models.Entry, error) {
	entry := &models.Entry{
		Type:   models.EntryTypeLogin,
		Source: models.ProviderICloud,
	}

	// Extract fields based on column mapping
	if cm.Title >= 0 && cm.Title < len(record) {
		entry.Name = strings.TrimSpace(record[cm.Title])
	}

	if cm.URL >= 0 && cm.URL < len(record) {
		url := strings.TrimSpace(record[cm.URL])
		if url != "" {
			entry.URLs = []string{url}
		}
	}

	if cm.Username >= 0 && cm.Username < len(record) {
		entry.Username = strings.TrimSpace(record[cm.Username])
	}

	if cm.Password >= 0 && cm.Password < len(record) {
		entry.Password = strings.TrimSpace(record[cm.Password])
	}

	if cm.Notes >= 0 && cm.Notes < len(record) {
		entry.Notes = strings.TrimSpace(record[cm.Notes])
	}

	if cm.OTPAuth >= 0 && cm.OTPAuth < len(record) {
		otpStr := strings.TrimSpace(record[cm.OTPAuth])
		if otpStr != "" {
			totp, err := models.ParseOTPAuthURI(otpStr)
			if err == nil && totp != nil {
				entry.TOTP = totp
			}
		}
	}

	// Use title as name, or derive from URL if missing
	if entry.Name == "" && len(entry.URLs) > 0 {
		entry.Name = models.ExtractDomain(entry.URLs[0])
	}

	// Generate a deterministic ID from content
	entry.ID = generateICloudID(entry)

	// Store original data for re-export
	entry.OriginalData = record

	return entry, nil
}

func generateICloudID(e *models.Entry) string {
	// Create a deterministic ID from URL + username
	parts := []string{e.Name}
	if len(e.URLs) > 0 {
		parts = append(parts, e.URLs[0])
	}
	parts = append(parts, e.Username)

	return strings.Join(parts, "|")
}
