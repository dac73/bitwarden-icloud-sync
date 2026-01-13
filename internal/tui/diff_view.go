package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/dariotislar/pwsync/internal/diff"
	"github.com/dariotislar/pwsync/internal/models"
)

// RenderDiffEntry renders a single diff entry
func RenderDiffEntry(entry *diff.DiffEntry, styles Styles, expanded bool, selected bool, cursor bool) string {
	var b strings.Builder

	// Build the main line
	prefix := "  "
	if selected {
		prefix = "● "
	}
	if cursor {
		prefix = "▶ "
	}

	// Entry name and category indicator
	name := getEntryName(entry)
	categoryIndicator := renderCategory(entry.Category, styles)

	// Main line
	mainLine := fmt.Sprintf("%s%s %s", prefix, categoryIndicator, name)

	if cursor {
		mainLine = styles.ItemCursor.Render(mainLine)
	} else if selected {
		mainLine = styles.ItemSelected.Render(mainLine)
	} else {
		mainLine = styles.ItemNormal.Render(mainLine)
	}

	b.WriteString(mainLine)

	// Expanded details
	if expanded {
		b.WriteString("\n")
		b.WriteString(renderExpandedDetails(entry, styles))
	}

	return b.String()
}

func getEntryName(entry *diff.DiffEntry) string {
	if entry.Bitwarden != nil {
		return entry.Bitwarden.Name
	}
	if entry.ICloud != nil {
		return entry.ICloud.Name
	}
	return "(unknown)"
}

func renderCategory(cat diff.DiffCategory, styles Styles) string {
	switch cat {
	case diff.DiffOnlyBitwarden:
		return styles.Addition.Render("[+BW]")
	case diff.DiffOnlyICloud:
		return styles.Addition.Render("[+IC]")
	case diff.DiffModified:
		return styles.Modification.Render("[~]")
	case diff.DiffIdentical:
		return styles.Identical.Render("[=]")
	default:
		return "[?]"
	}
}

func renderExpandedDetails(entry *diff.DiffEntry, styles Styles) string {
	var b strings.Builder

	switch entry.Category {
	case diff.DiffOnlyBitwarden:
		b.WriteString(renderSingleEntry("Bitwarden", entry.Bitwarden, styles))

	case diff.DiffOnlyICloud:
		b.WriteString(renderSingleEntry("iCloud", entry.ICloud, styles))

	case diff.DiffModified:
		b.WriteString(renderDiffComparison(entry, styles))

	case diff.DiffIdentical:
		b.WriteString(renderSingleEntry("Both", entry.Bitwarden, styles))
	}

	return styles.ItemExpanded.Render(b.String())
}

func renderSingleEntry(source string, entry *models.Entry, styles Styles) string {
	if entry == nil {
		return ""
	}

	var b strings.Builder
	b.WriteString(styles.LabelBW.Render(source) + "\n")

	b.WriteString(renderField("Name", entry.Name, styles))
	b.WriteString(renderField("Username", entry.Username, styles))
	b.WriteString(renderField("Password", maskPass(entry.Password), styles))
	if len(entry.URLs) > 0 {
		b.WriteString(renderField("URL", entry.URLs[0], styles))
	}
	if entry.Notes != "" {
		b.WriteString(renderField("Notes", truncate(entry.Notes, 50), styles))
	}
	if entry.TOTP != nil {
		b.WriteString(renderField("TOTP", "configured", styles))
	}

	return b.String()
}

func renderDiffComparison(entry *diff.DiffEntry, styles Styles) string {
	var b strings.Builder

	// Header
	bwLabel := styles.LabelBW.Render("Bitwarden")
	icLabel := styles.LabelIC.Render("iCloud")
	b.WriteString(fmt.Sprintf("%-20s │ %-20s\n", bwLabel, icLabel))
	b.WriteString(strings.Repeat("─", 20) + "─┼─" + strings.Repeat("─", 20) + "\n")

	// Show diffs
	if entry.Diffs != nil {
		for field, values := range entry.Diffs {
			bwVal := truncate(values[0], 18)
			icVal := truncate(values[1], 18)

			// Color the values based on what's different
			if values[0] == "" {
				bwVal = styles.Deletion.Render("(empty)")
			} else {
				bwVal = styles.Deletion.Render(bwVal)
			}

			if values[1] == "" {
				icVal = styles.Addition.Render("(empty)")
			} else {
				icVal = styles.Addition.Render(icVal)
			}

			b.WriteString(fmt.Sprintf("%s:\n", styles.FieldName.Render(field)))
			b.WriteString(fmt.Sprintf("  %-20s │ %-20s\n", bwVal, icVal))
		}
	}

	// Resolution status
	if entry.Resolution != diff.ResolutionNone {
		b.WriteString("\n")
		switch entry.Resolution {
		case diff.ResolutionBitwarden:
			b.WriteString(styles.Success.Render("→ Keep Bitwarden version"))
		case diff.ResolutionICloud:
			b.WriteString(styles.Success.Render("→ Keep iCloud version"))
		}
	}

	return b.String()
}

func renderField(name, value string, styles Styles) string {
	return fmt.Sprintf("%s: %s\n",
		styles.FieldName.Render(name),
		styles.FieldValue.Render(value))
}

func maskPass(p string) string {
	if p == "" {
		return "(empty)"
	}
	if len(p) <= 4 {
		return "****"
	}
	return p[:2] + strings.Repeat("*", len(p)-4) + p[len(p)-2:]
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

// RenderTabs renders the view mode tabs
func RenderTabs(current ViewMode, styles Styles) string {
	var tabs []string
	modes := ViewModes()

	for _, mode := range modes {
		label := fmt.Sprintf(" %d:%s ", int(mode)+1, mode.String())
		if mode == current {
			tabs = append(tabs, styles.TabActive.Render(label))
		} else {
			tabs = append(tabs, styles.TabInactive.Render(label))
		}
	}

	return lipgloss.JoinHorizontal(lipgloss.Top, tabs...)
}

// RenderStats renders statistics about the diff
func RenderStats(result *diff.DiffResult, styles Styles) string {
	identical := len(result.Identical)
	modified := len(result.Modified)
	bwOnly := len(result.OnlyBitwarden)
	icOnly := len(result.OnlyICloud)

	return fmt.Sprintf(
		"BW: %d │ iCloud: %d │ %s %d │ %s %d │ %s %d │ %s %d",
		result.TotalBitwarden,
		result.TotalICloud,
		styles.Identical.Render("="),
		identical,
		styles.Modification.Render("~"),
		modified,
		styles.Addition.Render("+BW"),
		bwOnly,
		styles.Addition.Render("+IC"),
		icOnly,
	)
}
