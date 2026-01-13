package exporter

import (
	"encoding/csv"
	"io"

	"github.com/dariotislar/pwsync/internal/models"
)

// ICloudExporter exports entries to iCloud CSV format
type ICloudExporter struct{}

// Provider returns the target provider
func (e *ICloudExporter) Provider() models.Provider {
	return models.ProviderICloud
}

// FileExtension returns the file extension
func (e *ICloudExporter) FileExtension() string {
	return "csv"
}

// Export writes entries in iCloud CSV format
func (e *ICloudExporter) Export(w io.Writer, entries []*models.Entry) error {
	writer := csv.NewWriter(w)
	defer writer.Flush()

	// Write header
	header := []string{"Title", "URL", "Username", "Password", "Notes", "OTPAuth"}
	if err := writer.Write(header); err != nil {
		return err
	}

	// Write entries
	for _, entry := range entries {
		if entry.Type != models.EntryTypeLogin {
			// iCloud only supports login entries
			continue
		}

		record := e.convertEntry(entry)
		if err := writer.Write(record); err != nil {
			return err
		}
	}

	return nil
}

func (e *ICloudExporter) convertEntry(entry *models.Entry) []string {
	// Title
	title := entry.Name

	// URL - use first URL or empty
	url := ""
	if len(entry.URLs) > 0 {
		url = entry.URLs[0]
	}

	// Username
	username := entry.Username

	// Password
	password := entry.Password

	// Notes
	notes := entry.Notes

	// OTPAuth
	otpauth := ""
	if entry.TOTP != nil {
		otpauth = entry.TOTP.ToOTPAuthURI()
	}

	return []string{title, url, username, password, notes, otpauth}
}
