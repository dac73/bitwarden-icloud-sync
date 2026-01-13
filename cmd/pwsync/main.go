package main

import (
	"fmt"
	"os"

	"github.com/dariotislar/pwsync/internal/diff"
	"github.com/dariotislar/pwsync/internal/parser"
	"github.com/dariotislar/pwsync/internal/tui"
	"github.com/spf13/cobra"
)

var (
	version = "0.1.0"

	// Flags
	outputDir  string
	fuzzyMatch bool
	noTUI      bool
	verbose    bool
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:   "pwsync",
	Short: "Sync passwords between Bitwarden and iCloud",
	Long: `pwsync is a CLI tool for comparing and syncing password entries
between Bitwarden and iCloud Passwords.

Point it at a folder containing export files from both providers
and it will show you the differences in a nice TUI.`,
	Version: version,
}

var syncCmd = &cobra.Command{
	Use:   "sync <folder-path>",
	Short: "Compare and sync password files",
	Long: `Scan a folder for Bitwarden and iCloud password exports,
compute the differences, and display them in an interactive TUI.

Supported formats:
  - Bitwarden: JSON export (unencrypted)
  - iCloud: CSV export

The tool will auto-detect which file belongs to which provider.`,
	Args: cobra.ExactArgs(1),
	RunE: runSync,
}

func init() {
	syncCmd.Flags().StringVarP(&outputDir, "output", "o", "./exports", "Output directory for exported files")
	syncCmd.Flags().BoolVarP(&fuzzyMatch, "fuzzy", "f", false, "Enable fuzzy domain matching (e.g., login.example.com matches example.com)")
	syncCmd.Flags().BoolVar(&noTUI, "no-tui", false, "Run in non-interactive mode, output diff to stdout")
	syncCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Show verbose output for debugging")

	rootCmd.AddCommand(syncCmd)
	rootCmd.AddCommand(versionCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("pwsync version %s\n", version)
	},
}

func runSync(cmd *cobra.Command, args []string) error {
	folderPath := args[0]

	// Check folder exists
	info, err := os.Stat(folderPath)
	if err != nil {
		return fmt.Errorf("cannot access folder: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", folderPath)
	}

	// Detect and parse files
	fmt.Printf("Scanning %s for password files...\n", folderPath)

	files, err := parser.DetectFiles(folderPath)
	if err != nil {
		return fmt.Errorf("failed to scan folder: %w", err)
	}

	if len(files) == 0 {
		return fmt.Errorf("no password files detected in %s", folderPath)
	}

	fmt.Printf("Found %d password file(s):\n", len(files))
	for _, f := range files {
		fmt.Printf("  - %s (%s, %s)\n", f.Path, f.Provider, f.Format)
	}
	fmt.Println()

	// Parse all files
	bitwarden, icloud, err := parser.ParseDirectory(folderPath)
	if err != nil {
		return fmt.Errorf("failed to parse files: %w", err)
	}

	fmt.Printf("Parsed entries: Bitwarden=%d, iCloud=%d\n\n", len(bitwarden), len(icloud))

	if verbose {
		fmt.Println("=== Verbose: Parsed Entries ===")
		fmt.Println("Bitwarden entries:")
		for i, e := range bitwarden {
			fmt.Printf("  [%d] Name=%q, Username=%q, Type=%d, URLs=%v\n", i, e.Name, e.Username, e.Type, e.URLs)
		}
		fmt.Println("iCloud entries:")
		for i, e := range icloud {
			fmt.Printf("  [%d] Name=%q, Username=%q, Type=%d, URLs=%v\n", i, e.Name, e.Username, e.Type, e.URLs)
		}
		fmt.Println()
	}

	if len(bitwarden) == 0 && len(icloud) == 0 {
		return fmt.Errorf("no entries found in any files")
	}

	// Compute diff
	opts := diff.DefaultMatchOptions()
	opts.FuzzyDomain = fuzzyMatch

	engine := diff.NewEngine(opts)
	result := engine.Compute(bitwarden, icloud)

	// Display results
	if noTUI {
		return printDiffText(result)
	}

	return tui.Run(result, outputDir)
}

func printDiffText(result *diff.DiffResult) error {
	fmt.Printf("=== Diff Summary ===\n")
	fmt.Printf("Identical:      %d\n", len(result.Identical))
	fmt.Printf("Modified:       %d\n", len(result.Modified))
	fmt.Printf("Only Bitwarden: %d\n", len(result.OnlyBitwarden))
	fmt.Printf("Only iCloud:    %d\n", len(result.OnlyICloud))
	fmt.Println()

	if len(result.Modified) > 0 {
		fmt.Println("=== Modified Entries ===")
		for _, e := range result.Modified {
			name := ""
			if e.Bitwarden != nil {
				name = e.Bitwarden.Name
			}
			fmt.Printf("  ~ %s\n", name)
			for field, vals := range e.Diffs {
				fmt.Printf("      %s: %q → %q\n", field, vals[0], vals[1])
			}
		}
		fmt.Println()
	}

	if len(result.OnlyBitwarden) > 0 {
		fmt.Println("=== Only in Bitwarden ===")
		for _, e := range result.OnlyBitwarden {
			fmt.Printf("  + %s (%s)\n", e.Bitwarden.Name, e.Bitwarden.Username)
		}
		fmt.Println()
	}

	if len(result.OnlyICloud) > 0 {
		fmt.Println("=== Only in iCloud ===")
		for _, e := range result.OnlyICloud {
			fmt.Printf("  + %s (%s)\n", e.ICloud.Name, e.ICloud.Username)
		}
		fmt.Println()
	}

	return nil
}
