package tui

import "github.com/charmbracelet/bubbles/key"

// KeyMap defines all keyboard shortcuts
type KeyMap struct {
	Up           key.Binding
	Down         key.Binding
	PageUp       key.Binding
	PageDown     key.Binding
	Home         key.Binding
	End          key.Binding
	Select       key.Binding
	SelectAll    key.Binding
	DeselectAll  key.Binding
	Expand       key.Binding
	ViewAll      key.Binding
	ViewChanged  key.Binding
	ViewNew      key.Binding
	ViewBWOnly   key.Binding
	ViewICOnly   key.Binding
	ExportBW     key.Binding
	ExportIC     key.Binding
	ExportAllBW  key.Binding
	ExportAllIC  key.Binding
	ResolveBW    key.Binding
	ResolveIC    key.Binding
	Help         key.Binding
	Quit         key.Binding
}

// DefaultKeyMap returns the default key bindings
func DefaultKeyMap() KeyMap {
	return KeyMap{
		Up: key.NewBinding(
			key.WithKeys("up", "k"),
			key.WithHelp("↑/k", "up"),
		),
		Down: key.NewBinding(
			key.WithKeys("down", "j"),
			key.WithHelp("↓/j", "down"),
		),
		PageUp: key.NewBinding(
			key.WithKeys("pgup", "ctrl+u"),
			key.WithHelp("pgup", "page up"),
		),
		PageDown: key.NewBinding(
			key.WithKeys("pgdown", "ctrl+d"),
			key.WithHelp("pgdn", "page down"),
		),
		Home: key.NewBinding(
			key.WithKeys("home", "g"),
			key.WithHelp("home/g", "go to top"),
		),
		End: key.NewBinding(
			key.WithKeys("end", "G"),
			key.WithHelp("end/G", "go to bottom"),
		),
		Select: key.NewBinding(
			key.WithKeys(" "),
			key.WithHelp("space", "select"),
		),
		SelectAll: key.NewBinding(
			key.WithKeys("a"),
			key.WithHelp("a", "select all visible"),
		),
		DeselectAll: key.NewBinding(
			key.WithKeys("A"),
			key.WithHelp("A", "deselect all"),
		),
		Expand: key.NewBinding(
			key.WithKeys("enter"),
			key.WithHelp("enter", "expand/collapse"),
		),
		ViewAll: key.NewBinding(
			key.WithKeys("1"),
			key.WithHelp("1", "view all"),
		),
		ViewChanged: key.NewBinding(
			key.WithKeys("2"),
			key.WithHelp("2", "view changed"),
		),
		ViewNew: key.NewBinding(
			key.WithKeys("3"),
			key.WithHelp("3", "view new only"),
		),
		ViewBWOnly: key.NewBinding(
			key.WithKeys("4"),
			key.WithHelp("4", "bitwarden only"),
		),
		ViewICOnly: key.NewBinding(
			key.WithKeys("5"),
			key.WithHelp("5", "icloud only"),
		),
		ExportBW: key.NewBinding(
			key.WithKeys("e"),
			key.WithHelp("e", "export selected → bitwarden"),
		),
		ExportIC: key.NewBinding(
			key.WithKeys("i"),
			key.WithHelp("i", "export selected → icloud"),
		),
		ExportAllBW: key.NewBinding(
			key.WithKeys("E"),
			key.WithHelp("E", "export all visible → bitwarden"),
		),
		ExportAllIC: key.NewBinding(
			key.WithKeys("I"),
			key.WithHelp("I", "export all visible → icloud"),
		),
		ResolveBW: key.NewBinding(
			key.WithKeys("b"),
			key.WithHelp("b", "resolve: keep bitwarden"),
		),
		ResolveIC: key.NewBinding(
			key.WithKeys("c"),
			key.WithHelp("c", "resolve: keep icloud"),
		),
		Help: key.NewBinding(
			key.WithKeys("?"),
			key.WithHelp("?", "toggle help"),
		),
		Quit: key.NewBinding(
			key.WithKeys("q", "ctrl+c"),
			key.WithHelp("q", "quit"),
		),
	}
}

// ShortHelp returns keybindings for the short help view
func (k KeyMap) ShortHelp() []key.Binding {
	return []key.Binding{k.Up, k.Down, k.Select, k.Expand, k.Help, k.Quit}
}

// FullHelp returns keybindings for the expanded help view
func (k KeyMap) FullHelp() [][]key.Binding {
	return [][]key.Binding{
		{k.Up, k.Down, k.PageUp, k.PageDown, k.Home, k.End},
		{k.Select, k.SelectAll, k.DeselectAll, k.Expand},
		{k.ViewAll, k.ViewChanged, k.ViewNew, k.ViewBWOnly, k.ViewICOnly},
		{k.ExportBW, k.ExportIC, k.ExportAllBW, k.ExportAllIC},
		{k.ResolveBW, k.ResolveIC},
		{k.Help, k.Quit},
	}
}
