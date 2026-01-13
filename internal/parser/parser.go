package parser

import (
	"fmt"
	"io"

	"github.com/dariotislar/pwsync/internal/models"
)

// Parser is the interface for password file parsers
type Parser interface {
	// Parse reads entries from the given reader
	Parse(r io.Reader) ([]*models.Entry, error)

	// Provider returns the provider this parser handles
	Provider() models.Provider
}

// ParseError represents a parsing error with context
type ParseError struct {
	Line    int
	Message string
	Err     error
}

func (e *ParseError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Message)
	}
	return e.Message
}

func (e *ParseError) Unwrap() error {
	return e.Err
}

// GetParser returns the appropriate parser for a provider
func GetParser(provider models.Provider) (Parser, error) {
	switch provider {
	case models.ProviderBitwarden:
		return &BitwardenParser{}, nil
	case models.ProviderICloud:
		return &ICloudParser{}, nil
	default:
		return nil, fmt.Errorf("unknown provider: %s", provider)
	}
}
