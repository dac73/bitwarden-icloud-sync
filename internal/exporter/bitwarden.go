package exporter

import (
	"encoding/json"
	"io"
	"time"

	"github.com/dariotislar/pwsync/internal/models"
	"github.com/dariotislar/pwsync/internal/parser"
)

// BitwardenExporter exports entries to Bitwarden JSON format
type BitwardenExporter struct{}

// Provider returns the target provider
func (e *BitwardenExporter) Provider() models.Provider {
	return models.ProviderBitwarden
}

// FileExtension returns the file extension
func (e *BitwardenExporter) FileExtension() string {
	return "json"
}

// Export writes entries in Bitwarden JSON format
func (e *BitwardenExporter) Export(w io.Writer, entries []*models.Entry) error {
	export := parser.BitwardenExport{
		Encrypted: false,
		Folders:   []parser.BitwardenFolder{},
		Items:     make([]parser.BitwardenItem, 0, len(entries)),
	}

	// Collect unique folders
	folderMap := make(map[string]string)
	for _, entry := range entries {
		if entry.Folder != "" {
			if _, exists := folderMap[entry.Folder]; !exists {
				folderID := generateFolderID(entry.Folder)
				folderMap[entry.Folder] = folderID
				export.Folders = append(export.Folders, parser.BitwardenFolder{
					ID:   folderID,
					Name: entry.Folder,
				})
			}
		}
	}

	// Convert entries
	for _, entry := range entries {
		item := e.convertEntry(entry, folderMap)
		export.Items = append(export.Items, item)
	}

	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(export)
}

func (e *BitwardenExporter) convertEntry(entry *models.Entry, folderMap map[string]string) parser.BitwardenItem {
	item := parser.BitwardenItem{
		ID:           entry.ID,
		Type:         int(entry.Type),
		Name:         entry.Name,
		Favorite:     entry.Favorite,
		RevisionDate: formatTime(entry.ModifiedAt),
		CreationDate: formatTime(entry.CreatedAt),
	}

	// Set folder
	if entry.Folder != "" {
		if folderID, ok := folderMap[entry.Folder]; ok {
			item.FolderID = &folderID
		}
	}

	// Set notes
	if entry.Notes != "" {
		item.Notes = &entry.Notes
	}

	// Handle login type
	if entry.Type == models.EntryTypeLogin {
		item.Login = &parser.BitwardenLogin{
			URIs:             make([]parser.BitwardenURI, 0, len(entry.URLs)),
			Fido2Credentials: []parser.BitwardenFido2Cred{},
		}

		// Set credentials
		if entry.Username != "" {
			item.Login.Username = &entry.Username
		}
		if entry.Password != "" {
			item.Login.Password = &entry.Password
		}

		// Set URLs
		for _, url := range entry.URLs {
			item.Login.URIs = append(item.Login.URIs, parser.BitwardenURI{
				URI: url,
			})
		}

		// Set TOTP
		if entry.TOTP != nil {
			totpURI := entry.TOTP.ToOTPAuthURI()
			item.Login.TOTP = &totpURI
		}
	}

	// Handle custom fields
	if len(entry.CustomFields) > 0 {
		for name, value := range entry.CustomFields {
			item.Fields = append(item.Fields, parser.BitwardenField{
				Name:  name,
				Value: value,
				Type:  0, // Text field
			})
		}
	}

	return item
}

func generateFolderID(name string) string {
	// Generate a simple deterministic ID from folder name
	// In a real implementation, you might want to use UUID
	return "folder-" + name
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return time.Now().UTC().Format(time.RFC3339)
	}
	return t.UTC().Format(time.RFC3339)
}
