package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dariotislar/pwsync/internal/models"
)

// BitwardenExport represents the top-level Bitwarden export structure
type BitwardenExport struct {
	Encrypted bool                `json:"encrypted"`
	Folders   []BitwardenFolder   `json:"folders"`
	Items     []BitwardenItem     `json:"items"`
}

// BitwardenFolder represents a folder in Bitwarden
type BitwardenFolder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// BitwardenItem represents a single item in Bitwarden
type BitwardenItem struct {
	ID              string                   `json:"id"`
	OrganizationID  *string                  `json:"organizationId"`
	FolderID        *string                  `json:"folderId"`
	Type            int                      `json:"type"`
	Reprompt        int                      `json:"reprompt"`
	Name            string                   `json:"name"`
	Notes           *string                  `json:"notes"`
	Favorite        bool                     `json:"favorite"`
	Fields          []BitwardenField         `json:"fields"`
	Login           *BitwardenLogin          `json:"login"`
	Card            *BitwardenCard           `json:"card"`
	Identity        *BitwardenIdentity       `json:"identity"`
	SecureNote      *BitwardenSecureNote     `json:"secureNote"`
	PasswordHistory []BitwardenPasswordHist  `json:"passwordHistory"`
	CollectionIDs   []string                 `json:"collectionIds"`
	RevisionDate    string                   `json:"revisionDate"`
	CreationDate    string                   `json:"creationDate"`
}

// BitwardenLogin represents login data
type BitwardenLogin struct {
	URIs             []BitwardenURI          `json:"uris"`
	Username         *string                 `json:"username"`
	Password         *string                 `json:"password"`
	TOTP             *string                 `json:"totp"`
	Fido2Credentials []BitwardenFido2Cred    `json:"fido2Credentials"`
}

// BitwardenURI represents a URI entry
type BitwardenURI struct {
	URI   string  `json:"uri"`
	Match *int    `json:"match"`
}

// BitwardenFido2Cred represents FIDO2/WebAuthn credentials
type BitwardenFido2Cred struct {
	CredentialID    string      `json:"credentialId"`
	KeyType         string      `json:"keyType"`
	KeyAlgorithm    string      `json:"keyAlgorithm"`
	KeyCurve        string      `json:"keyCurve"`
	KeyValue        string      `json:"keyValue"`
	RpID            string      `json:"rpId"`
	UserHandle      string      `json:"userHandle"`
	UserName        string      `json:"userName"`
	Counter         interface{} `json:"counter"` // Can be int or string depending on BW version
	RpName          string      `json:"rpName"`
	UserDisplayName string      `json:"userDisplayName"`
	Discoverable    string      `json:"discoverable"`
	CreationDate    string      `json:"creationDate"`
}

// BitwardenField represents a custom field
type BitwardenField struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Type     int    `json:"type"`
	LinkedID *int   `json:"linkedId"`
}

// BitwardenCard represents card data
type BitwardenCard struct {
	CardholderName string  `json:"cardholderName"`
	Brand          string  `json:"brand"`
	Number         string  `json:"number"`
	ExpMonth       string  `json:"expMonth"`
	ExpYear        string  `json:"expYear"`
	Code           string  `json:"code"`
}

// BitwardenIdentity represents identity data
type BitwardenIdentity struct {
	Title          string `json:"title"`
	FirstName      string `json:"firstName"`
	MiddleName     string `json:"middleName"`
	LastName       string `json:"lastName"`
	Address1       string `json:"address1"`
	Address2       string `json:"address2"`
	Address3       string `json:"address3"`
	City           string `json:"city"`
	State          string `json:"state"`
	PostalCode     string `json:"postalCode"`
	Country        string `json:"country"`
	Company        string `json:"company"`
	Email          string `json:"email"`
	Phone          string `json:"phone"`
	SSN            string `json:"ssn"`
	Username       string `json:"username"`
	PassportNumber string `json:"passportNumber"`
	LicenseNumber  string `json:"licenseNumber"`
}

// BitwardenSecureNote represents secure note data
type BitwardenSecureNote struct {
	Type int `json:"type"`
}

// BitwardenPasswordHist represents password history
type BitwardenPasswordHist struct {
	LastUsedDate string `json:"lastUsedDate"`
	Password     string `json:"password"`
}

// BitwardenParser parses Bitwarden JSON exports
type BitwardenParser struct{}

// stripBOM removes UTF-8 BOM if present
func stripBOM(data []byte) []byte {
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return data[3:]
	}
	return data
}

// Provider returns the provider type
func (p *BitwardenParser) Provider() models.Provider {
	return models.ProviderBitwarden
}

// Parse parses Bitwarden JSON export
func (p *BitwardenParser) Parse(r io.Reader) ([]*models.Entry, error) {
	// Read all content first to handle BOM and whitespace
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, &ParseError{Message: "failed to read file", Err: err}
	}

	// Strip UTF-8 BOM if present (common in Windows exports)
	data = stripBOM(data)

	var export BitwardenExport
	if err := json.Unmarshal(data, &export); err != nil {
		// Show more context about the error
		preview := string(data)
		if len(preview) > 200 {
			preview = preview[:200] + "..."
		}
		return nil, &ParseError{
			Message: fmt.Sprintf("invalid JSON format: %v\nFile preview: %s", err, preview),
			Err:     err,
		}
	}

	if export.Encrypted {
		return nil, &ParseError{Message: "encrypted exports are not supported, please export unencrypted"}
	}

	// Build folder map
	folders := make(map[string]string)
	for _, f := range export.Folders {
		folders[f.ID] = f.Name
	}

	var entries []*models.Entry
	for _, item := range export.Items {
		entry := p.convertItem(item, folders)
		if entry != nil {
			entries = append(entries, entry)
		}
	}

	return entries, nil
}

func (p *BitwardenParser) convertItem(item BitwardenItem, folders map[string]string) *models.Entry {
	entry := &models.Entry{
		ID:           item.ID,
		Name:         strings.TrimSpace(item.Name),
		Type:         models.EntryType(item.Type),
		Source:       models.ProviderBitwarden,
		Favorite:     item.Favorite,
		OriginalData: item,
	}

	// Set folder
	if item.FolderID != nil {
		entry.Folder = folders[*item.FolderID]
	}

	// Set notes
	if item.Notes != nil {
		entry.Notes = *item.Notes
	}

	// Parse dates
	if t, err := time.Parse(time.RFC3339, item.RevisionDate); err == nil {
		entry.ModifiedAt = t
	}
	if t, err := time.Parse(time.RFC3339, item.CreationDate); err == nil {
		entry.CreatedAt = t
	}

	// Handle login type
	if item.Login != nil {
		if item.Login.Username != nil {
			entry.Username = strings.TrimSpace(*item.Login.Username)
		}
		if item.Login.Password != nil {
			entry.Password = *item.Login.Password
		}

		// Extract URLs
		for _, u := range item.Login.URIs {
			entry.URLs = append(entry.URLs, strings.TrimSpace(u.URI))
		}

		// Parse TOTP
		if item.Login.TOTP != nil && *item.Login.TOTP != "" {
			totp, err := models.ParseOTPAuthURI(*item.Login.TOTP)
			if err == nil && totp != nil {
				entry.TOTP = totp
			}
		}
	}

	// Handle custom fields
	if len(item.Fields) > 0 {
		entry.CustomFields = make(map[string]string)
		for _, f := range item.Fields {
			entry.CustomFields[f.Name] = f.Value
		}
	}

	return entry
}
