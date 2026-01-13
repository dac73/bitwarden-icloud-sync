package exporter

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/dariotislar/pwsync/internal/diff"
	"github.com/dariotislar/pwsync/internal/models"
)

// Exporter is the interface for password file exporters
type Exporter interface {
	// Export writes entries to the given writer
	Export(w io.Writer, entries []*models.Entry) error

	// Provider returns the target provider
	Provider() models.Provider

	// FileExtension returns the file extension for this format
	FileExtension() string
}

// GetExporter returns the appropriate exporter for a provider
func GetExporter(provider models.Provider) (Exporter, error) {
	switch provider {
	case models.ProviderBitwarden:
		return &BitwardenExporter{}, nil
	case models.ProviderICloud:
		return &ICloudExporter{}, nil
	default:
		return nil, fmt.Errorf("unknown provider: %s", provider)
	}
}

// ExportToFile exports entries to a file with auto-generated name
func ExportToFile(entries []*models.Entry, provider models.Provider, outputDir string) (string, error) {
	exporter, err := GetExporter(provider)
	if err != nil {
		return "", err
	}

	// Ensure output directory exists
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create output directory: %w", err)
	}

	// Generate filename with timestamp
	timestamp := time.Now().Format("20060102-150405")
	filename := fmt.Sprintf("pwsync-%s-%s.%s", provider, timestamp, exporter.FileExtension())
	filePath := filepath.Join(outputDir, filename)

	// Create file
	f, err := os.Create(filePath)
	if err != nil {
		return "", fmt.Errorf("failed to create file: %w", err)
	}
	defer f.Close()

	// Export
	if err := exporter.Export(f, entries); err != nil {
		return "", fmt.Errorf("failed to export: %w", err)
	}

	return filePath, nil
}

// ExportDiffEntries exports diff entries to a file for import into the target provider
func ExportDiffEntries(diffEntries []*diff.DiffEntry, target models.Provider, outputDir string) (string, error) {
	var entries []*models.Entry

	for _, de := range diffEntries {
		var entry *models.Entry
		var otherEntry *models.Entry // For preserving fields like TOTP

		switch target {
		case models.ProviderBitwarden:
			// For Bitwarden export, prefer iCloud data (exporting from iCloud to Bitwarden)
			if de.ICloud != nil {
				entry = de.ICloud.Clone()
				entry.Source = models.ProviderBitwarden
				otherEntry = de.Bitwarden
			} else if de.Bitwarden != nil {
				entry = de.Bitwarden.Clone()
			}

		case models.ProviderICloud:
			// For iCloud export, prefer Bitwarden data (exporting from Bitwarden to iCloud)
			if de.Bitwarden != nil {
				entry = de.Bitwarden.Clone()
				entry.Source = models.ProviderICloud
				otherEntry = de.ICloud
			} else if de.ICloud != nil {
				entry = de.ICloud.Clone()
			}
		}

		// Handle resolution for modified entries
		if de.Category == diff.DiffModified {
			switch de.Resolution {
			case diff.ResolutionBitwarden:
				if de.Bitwarden != nil {
					entry = de.Bitwarden.Clone()
					entry.Source = target
					otherEntry = de.ICloud
				}
			case diff.ResolutionICloud:
				if de.ICloud != nil {
					entry = de.ICloud.Clone()
					entry.Source = target
					otherEntry = de.Bitwarden
				}
			}
		}

		// Preserve TOTP: if entry doesn't have TOTP but the other entry does, keep it
		if entry != nil && entry.TOTP == nil && otherEntry != nil && otherEntry.TOTP != nil {
			entry.TOTP = otherEntry.TOTP
		}

		if entry != nil {
			entries = append(entries, entry)
		}
	}

	return ExportToFile(entries, target, outputDir)
}
