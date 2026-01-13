package parser

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/dariotislar/pwsync/internal/models"
)

// DetectedFile represents a detected password file
type DetectedFile struct {
	Path     string
	Provider models.Provider
	Format   string // "json", "csv", "txt"
}

// DetectProvider determines the provider from file content
func DetectProvider(r io.Reader) (models.Provider, error) {
	// Read up to 4KB for detection
	buf := make([]byte, 4096)
	n, err := r.Read(buf)
	if err != nil && err != io.EOF {
		return models.ProviderUnknown, err
	}

	content := string(buf[:n])

	// Check for Bitwarden JSON format
	if isBitwardenJSON(content) {
		return models.ProviderBitwarden, nil
	}

	// Check for iCloud CSV format
	if isICloudCSV(content) {
		return models.ProviderICloud, nil
	}

	return models.ProviderUnknown, nil
}

// isBitwardenJSON checks if content looks like Bitwarden JSON export
func isBitwardenJSON(content string) bool {
	// Quick check for JSON
	content = strings.TrimSpace(content)
	if !strings.HasPrefix(content, "{") {
		return false
	}

	// Look for Bitwarden-specific fields
	var data map[string]interface{}
	if err := json.Unmarshal([]byte(content), &data); err != nil {
		// Try partial JSON (content might be truncated)
		return strings.Contains(content, `"items"`) &&
			(strings.Contains(content, `"login"`) ||
				strings.Contains(content, `"type":`) ||
				strings.Contains(content, `"revisionDate"`))
	}

	// Check for items array (Bitwarden export structure)
	if _, ok := data["items"]; ok {
		return true
	}

	// Check for encrypted field (both encrypted and unencrypted exports)
	if _, ok := data["encrypted"]; ok {
		return true
	}

	return false
}

// isICloudCSV checks if content looks like iCloud CSV export
func isICloudCSV(content string) bool {
	// Check first line for CSV header patterns
	scanner := bufio.NewScanner(strings.NewReader(content))
	if !scanner.Scan() {
		return false
	}

	firstLine := strings.ToLower(scanner.Text())

	// iCloud exports have Title,URL,Username,Password,Notes,OTPAuth pattern
	// or similar variations
	icloudPatterns := []string{
		"title",
		"url",
		"username",
		"password",
	}

	matchCount := 0
	for _, pattern := range icloudPatterns {
		if strings.Contains(firstLine, pattern) {
			matchCount++
		}
	}

	// If 3+ patterns match, likely iCloud
	if matchCount >= 3 {
		return true
	}

	// Also check for data rows with otpauth:// URIs
	if strings.Contains(content, "otpauth://") {
		return true
	}

	return false
}

// DetectFiles scans a directory for password export files
func DetectFiles(dirPath string) ([]DetectedFile, error) {
	var files []DetectedFile

	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, err
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".json" && ext != ".csv" && ext != ".txt" {
			continue
		}

		fullPath := filepath.Join(dirPath, entry.Name())
		f, err := os.Open(fullPath)
		if err != nil {
			continue
		}

		provider, err := DetectProvider(f)
		f.Close()

		if err != nil {
			continue
		}

		if provider == models.ProviderUnknown {
			continue
		}

		files = append(files, DetectedFile{
			Path:     fullPath,
			Provider: provider,
			Format:   strings.TrimPrefix(ext, "."),
		})
	}

	return files, nil
}

// ParseFile parses a single file with auto-detection
func ParseFile(path string) ([]*models.Entry, models.Provider, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, models.ProviderUnknown, err
	}

	// Detect provider
	provider, err := DetectProvider(bytes.NewReader(content))
	if err != nil {
		return nil, models.ProviderUnknown, err
	}

	if provider == models.ProviderUnknown {
		return nil, models.ProviderUnknown, &ParseError{
			Message: "unable to detect provider from file content",
		}
	}

	// Get parser and parse
	parser, err := GetParser(provider)
	if err != nil {
		return nil, provider, err
	}

	entries, err := parser.Parse(bytes.NewReader(content))
	if err != nil {
		return nil, provider, err
	}

	return entries, provider, nil
}

// ParseError list for collecting errors during directory parsing
type ParseErrors struct {
	Errors []error
}

func (pe *ParseErrors) Add(err error) {
	pe.Errors = append(pe.Errors, err)
}

func (pe *ParseErrors) HasErrors() bool {
	return len(pe.Errors) > 0
}

// ParseDirectory parses all detected files in a directory
func ParseDirectory(dirPath string) (bitwarden []*models.Entry, icloud []*models.Entry, err error) {
	files, err := DetectFiles(dirPath)
	if err != nil {
		return nil, nil, err
	}

	for _, file := range files {
		entries, provider, parseErr := ParseFile(file.Path)
		if parseErr != nil {
			// Return the error so caller can see what failed
			return nil, nil, fmt.Errorf("failed to parse %s: %w", file.Path, parseErr)
		}

		switch provider {
		case models.ProviderBitwarden:
			bitwarden = append(bitwarden, entries...)
		case models.ProviderICloud:
			icloud = append(icloud, entries...)
		}
	}

	return bitwarden, icloud, nil
}
