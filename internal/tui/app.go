package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/dariotislar/pwsync/internal/diff"
	"github.com/dariotislar/pwsync/internal/exporter"
	"github.com/dariotislar/pwsync/internal/models"
)

// Model is the main TUI model
type Model struct {
	// Data
	diffResult *diff.DiffResult
	filtered   []*diff.DiffEntry
	outputDir  string

	// UI State
	cursor      int
	expanded    map[int]bool
	viewMode    ViewMode
	showHelp    bool
	message     string
	messageType string // "success", "error", "warning"

	// Dimensions
	width  int
	height int

	// Components
	keys   KeyMap
	styles Styles
	help   help.Model
}

// NewModel creates a new TUI model
func NewModel(result *diff.DiffResult, outputDir string) Model {
	m := Model{
		diffResult: result,
		outputDir:  outputDir,
		expanded:   make(map[int]bool),
		viewMode:   ViewAll,
		keys:       DefaultKeyMap(),
		styles:     DefaultStyles(),
		help:       help.New(),
	}
	m.updateFiltered()
	return m
}

func (m *Model) updateFiltered() {
	m.filtered = FilterEntries(m.diffResult.Entries, m.viewMode)
	if m.cursor >= len(m.filtered) {
		m.cursor = max(0, len(m.filtered)-1)
	}
}

// Init implements tea.Model
func (m Model) Init() tea.Cmd {
	return nil
}

// Update implements tea.Model
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.help.Width = msg.Width

	case tea.KeyMsg:
		// Clear message on any key press
		m.message = ""

		switch {
		case key.Matches(msg, m.keys.Quit):
			return m, tea.Quit

		case key.Matches(msg, m.keys.Help):
			m.showHelp = !m.showHelp

		case key.Matches(msg, m.keys.Up):
			if m.cursor > 0 {
				m.cursor--
			}

		case key.Matches(msg, m.keys.Down):
			if m.cursor < len(m.filtered)-1 {
				m.cursor++
			}

		case key.Matches(msg, m.keys.PageUp):
			m.cursor = max(0, m.cursor-10)

		case key.Matches(msg, m.keys.PageDown):
			m.cursor = min(len(m.filtered)-1, m.cursor+10)

		case key.Matches(msg, m.keys.Home):
			m.cursor = 0

		case key.Matches(msg, m.keys.End):
			m.cursor = max(0, len(m.filtered)-1)

		case key.Matches(msg, m.keys.Expand):
			m.expanded[m.cursor] = !m.expanded[m.cursor]

		case key.Matches(msg, m.keys.Select):
			if m.cursor < len(m.filtered) {
				m.filtered[m.cursor].Selected = !m.filtered[m.cursor].Selected
			}

		case key.Matches(msg, m.keys.SelectAll):
			for _, e := range m.filtered {
				e.Selected = true
			}

		case key.Matches(msg, m.keys.DeselectAll):
			for _, e := range m.filtered {
				e.Selected = false
			}

		case key.Matches(msg, m.keys.ViewAll):
			m.viewMode = ViewAll
			m.updateFiltered()

		case key.Matches(msg, m.keys.ViewChanged):
			m.viewMode = ViewChanged
			m.updateFiltered()

		case key.Matches(msg, m.keys.ViewNew):
			m.viewMode = ViewNew
			m.updateFiltered()

		case key.Matches(msg, m.keys.ViewBWOnly):
			m.viewMode = ViewBWOnly
			m.updateFiltered()

		case key.Matches(msg, m.keys.ViewICOnly):
			m.viewMode = ViewICOnly
			m.updateFiltered()

		case key.Matches(msg, m.keys.ResolveBW):
			if m.cursor < len(m.filtered) && m.filtered[m.cursor].Category == diff.DiffModified {
				m.filtered[m.cursor].Resolution = diff.ResolutionBitwarden
				m.message = "Resolved: keep Bitwarden version"
				m.messageType = "success"
			}

		case key.Matches(msg, m.keys.ResolveIC):
			if m.cursor < len(m.filtered) && m.filtered[m.cursor].Category == diff.DiffModified {
				m.filtered[m.cursor].Resolution = diff.ResolutionICloud
				m.message = "Resolved: keep iCloud version"
				m.messageType = "success"
			}

		case key.Matches(msg, m.keys.ExportBW):
			m.exportSelected(models.ProviderBitwarden)

		case key.Matches(msg, m.keys.ExportIC):
			m.exportSelected(models.ProviderICloud)

		case key.Matches(msg, m.keys.ExportAllBW):
			m.exportAll(models.ProviderBitwarden)

		case key.Matches(msg, m.keys.ExportAllIC):
			m.exportAll(models.ProviderICloud)
		}
	}

	return m, nil
}

func (m *Model) exportSelected(target models.Provider) {
	var selected []*diff.DiffEntry
	for _, e := range m.filtered {
		if e.Selected {
			selected = append(selected, e)
		}
	}

	if len(selected) == 0 {
		m.message = "No entries selected"
		m.messageType = "warning"
		return
	}

	path, err := exporter.ExportDiffEntries(selected, target, m.outputDir)
	if err != nil {
		m.message = fmt.Sprintf("Export failed: %v", err)
		m.messageType = "error"
		return
	}

	m.message = fmt.Sprintf("Exported %d entries to %s", len(selected), path)
	m.messageType = "success"
}

func (m *Model) exportAll(target models.Provider) {
	if len(m.filtered) == 0 {
		m.message = "No entries to export"
		m.messageType = "warning"
		return
	}

	path, err := exporter.ExportDiffEntries(m.filtered, target, m.outputDir)
	if err != nil {
		m.message = fmt.Sprintf("Export failed: %v", err)
		m.messageType = "error"
		return
	}

	m.message = fmt.Sprintf("Exported %d entries to %s", len(m.filtered), path)
	m.messageType = "success"
}

// View implements tea.Model
func (m Model) View() string {
	if m.width == 0 {
		return "Loading..."
	}

	var b strings.Builder

	// Header (fixed at top)
	header := m.styles.Header.Render("Password Sync - Bitwarden ↔ iCloud")
	b.WriteString(header + "\n")

	// Stats
	stats := RenderStats(m.diffResult, m.styles)
	b.WriteString(m.styles.StatusBar.Render(stats) + "\n\n")

	// Tabs
	tabs := RenderTabs(m.viewMode, m.styles)
	b.WriteString(tabs + "\n\n")

	// Calculate available height for entry list
	fixedHeight := 10 // header + stats + tabs + footer
	if m.showHelp {
		fixedHeight += 10
	}
	if m.message != "" {
		fixedHeight += 2
	}
	listHeight := m.height - fixedHeight
	if listHeight < 5 {
		listHeight = 5
	}

	// Build list content with proper scrolling
	var listContent strings.Builder
	usedLines := 0

	// Find start position - scroll to keep cursor visible
	start := 0
	for i := 0; i < m.cursor && i < len(m.filtered); i++ {
		entryLines := 1
		if m.expanded[i] {
			entryLines = 10 // Approximate expanded height
		}
		if usedLines+entryLines > listHeight-3 {
			start = i + 1
			usedLines = 0
		} else {
			usedLines += entryLines
		}
	}

	// Render entries from start
	usedLines = 0
	for i := start; i < len(m.filtered); i++ {
		entry := m.filtered[i]
		isCursor := i == m.cursor
		isExpanded := m.expanded[i]

		line := RenderDiffEntry(entry, m.styles, isExpanded, entry.Selected, isCursor)
		lineCount := strings.Count(line, "\n") + 1

		// Stop if we'd exceed available height (but always show cursor)
		if usedLines+lineCount > listHeight && i != m.cursor {
			break
		}

		listContent.WriteString(line + "\n")
		usedLines += lineCount
	}

	b.WriteString(listContent.String())

	// Padding if list is short
	for i := usedLines; i < listHeight; i++ {
		b.WriteString("\n")
	}

	// Message
	if m.message != "" {
		var msgStyle lipgloss.Style
		switch m.messageType {
		case "success":
			msgStyle = m.styles.Success
		case "error":
			msgStyle = m.styles.Error
		case "warning":
			msgStyle = m.styles.Warning
		default:
			msgStyle = m.styles.Footer
		}
		b.WriteString(msgStyle.Render(m.message) + "\n")
	}

	// Help
	if m.showHelp {
		b.WriteString("\n" + m.help.View(m.keys))
	} else {
		helpText := m.styles.HelpDesc.Render("Press ? for help | 5=iCloud only | E=export all to BW")
		b.WriteString(helpText)
	}

	return m.styles.App.Render(b.String())
}

// Run starts the TUI
func Run(result *diff.DiffResult, outputDir string) error {
	model := NewModel(result, outputDir)
	p := tea.NewProgram(model, tea.WithAltScreen())
	_, err := p.Run()
	return err
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
