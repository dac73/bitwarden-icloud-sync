package tui

import "github.com/charmbracelet/lipgloss"

// Styles contains all TUI styles
type Styles struct {
	// General
	App           lipgloss.Style
	Header        lipgloss.Style
	Footer        lipgloss.Style
	StatusBar     lipgloss.Style

	// List items
	ItemNormal    lipgloss.Style
	ItemSelected  lipgloss.Style
	ItemCursor    lipgloss.Style
	ItemExpanded  lipgloss.Style

	// Diff colors (git-like)
	Addition      lipgloss.Style
	Deletion      lipgloss.Style
	Modification  lipgloss.Style
	Identical     lipgloss.Style

	// Labels
	LabelBW       lipgloss.Style
	LabelIC       lipgloss.Style
	LabelModified lipgloss.Style
	LabelNew      lipgloss.Style

	// Fields
	FieldName     lipgloss.Style
	FieldValue    lipgloss.Style
	FieldDiff     lipgloss.Style

	// Help
	HelpKey       lipgloss.Style
	HelpDesc      lipgloss.Style

	// View tabs
	TabActive     lipgloss.Style
	TabInactive   lipgloss.Style

	// Messages
	Success       lipgloss.Style
	Error         lipgloss.Style
	Warning       lipgloss.Style
}

// DefaultStyles returns git-like color scheme styles
func DefaultStyles() Styles {
	return Styles{
		App: lipgloss.NewStyle().
			Padding(1, 2),

		Header: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("15")).
			Background(lipgloss.Color("62")).
			Padding(0, 2).
			MarginBottom(1),

		Footer: lipgloss.NewStyle().
			Foreground(lipgloss.Color("241")).
			MarginTop(1),

		StatusBar: lipgloss.NewStyle().
			Foreground(lipgloss.Color("241")).
			Background(lipgloss.Color("236")).
			Padding(0, 1),

		// List items
		ItemNormal: lipgloss.NewStyle().
			Foreground(lipgloss.Color("252")),

		ItemSelected: lipgloss.NewStyle().
			Foreground(lipgloss.Color("229")).
			Bold(true),

		ItemCursor: lipgloss.NewStyle().
			Background(lipgloss.Color("237")).
			Foreground(lipgloss.Color("15")),

		ItemExpanded: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("62")).
			Padding(0, 1).
			MarginLeft(2),

		// Git-like diff colors
		Addition: lipgloss.NewStyle().
			Foreground(lipgloss.Color("46")). // Bright green
			Bold(true),

		Deletion: lipgloss.NewStyle().
			Foreground(lipgloss.Color("196")). // Bright red
			Bold(true),

		Modification: lipgloss.NewStyle().
			Foreground(lipgloss.Color("226")). // Yellow
			Bold(true),

		Identical: lipgloss.NewStyle().
			Foreground(lipgloss.Color("241")). // Dim gray
			Faint(true),

		// Labels
		LabelBW: lipgloss.NewStyle().
			Foreground(lipgloss.Color("33")). // Blue
			Bold(true),

		LabelIC: lipgloss.NewStyle().
			Foreground(lipgloss.Color("213")). // Pink/purple
			Bold(true),

		LabelModified: lipgloss.NewStyle().
			Foreground(lipgloss.Color("226")). // Yellow
			Background(lipgloss.Color("58")).
			Padding(0, 1),

		LabelNew: lipgloss.NewStyle().
			Foreground(lipgloss.Color("46")). // Green
			Background(lipgloss.Color("22")).
			Padding(0, 1),

		// Fields
		FieldName: lipgloss.NewStyle().
			Foreground(lipgloss.Color("111")). // Light blue
			Width(12),

		FieldValue: lipgloss.NewStyle().
			Foreground(lipgloss.Color("252")),

		FieldDiff: lipgloss.NewStyle().
			Foreground(lipgloss.Color("226")).
			Italic(true),

		// Help
		HelpKey: lipgloss.NewStyle().
			Foreground(lipgloss.Color("39")),

		HelpDesc: lipgloss.NewStyle().
			Foreground(lipgloss.Color("241")),

		// View tabs
		TabActive: lipgloss.NewStyle().
			Foreground(lipgloss.Color("15")).
			Background(lipgloss.Color("62")).
			Padding(0, 2).
			Bold(true),

		TabInactive: lipgloss.NewStyle().
			Foreground(lipgloss.Color("252")).
			Background(lipgloss.Color("238")).
			Padding(0, 2),

		// Messages
		Success: lipgloss.NewStyle().
			Foreground(lipgloss.Color("46")).
			Bold(true),

		Error: lipgloss.NewStyle().
			Foreground(lipgloss.Color("196")).
			Bold(true),

		Warning: lipgloss.NewStyle().
			Foreground(lipgloss.Color("226")).
			Bold(true),
	}
}
