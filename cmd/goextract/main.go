package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	_ "github.com/sourcekris/goExtract/formats/all"
	"github.com/sourcekris/goExtract/internal/extract"
	"github.com/sourcekris/goExtract/internal/identify"
	"github.com/sourcekris/goExtract/pkg/format"
)

var version = "0.6.10"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	cmd := strings.ToLower(args[0])
	rest := args[1:]

	switch cmd {
	case "extract", "x":
		return cmdExtract(rest, stdout, stderr)
	case "list", "l":
		return cmdList(rest, stdout, stderr)
	case "test", "t":
		return cmdTest(rest, stdout, stderr)
	case "identify", "id":
		return cmdIdentify(rest, stdout, stderr)
	case "formats":
		return cmdFormats(stdout)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "goextract %s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", cmd)
		printUsage(stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "goextract — native Go universal extractor for legacy archive formats")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  goextract <command> [flags] [arguments]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  extract, x   Extract archive file (or directory with -a)")
	fmt.Fprintln(w, "  list, l      List archive entries without extracting")
	fmt.Fprintln(w, "  test, t      Test archive decompression and checksums in memory")
	fmt.Fprintln(w, "  identify, id Identify archive format(s) by content")
	fmt.Fprintln(w, "  formats      List all registered native archive formats")
	fmt.Fprintln(w, "  version      Show version information")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run 'goextract <command> -h' for command-specific flags.")
}

func cmdExtract(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("extract", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var destDir, forceFormat string
	var batchAll, recursive, createSubfolders, overwrite, flatten, verbose, quiet bool

	fs.StringVar(&destDir, "d", ".", "Output directory")
	fs.StringVar(&destDir, "dest", ".", "Output directory")
	fs.StringVar(&forceFormat, "f", "", "Force specific archive format ID (e.g. mw, zar)")
	fs.StringVar(&forceFormat, "format", "", "Force specific archive format ID")
	fs.BoolVar(&batchAll, "a", false, "Extract all recognized archives in a directory")
	fs.BoolVar(&batchAll, "all", false, "Extract all recognized archives in a directory")
	fs.BoolVar(&recursive, "r", false, "Recurse subdirectories when using --all")
	fs.BoolVar(&recursive, "recursive", false, "Recurse subdirectories when using --all")
	fs.BoolVar(&createSubfolders, "c", false, "Create per-archive subfolder when using --all")
	fs.BoolVar(&createSubfolders, "create-subfolders", false, "Create per-archive subfolder when using --all")
	fs.BoolVar(&overwrite, "o", false, "Overwrite existing output files")
	fs.BoolVar(&overwrite, "overwrite", false, "Overwrite existing output files")
	fs.BoolVar(&flatten, "flatten", false, "Strip directory paths and extract basenames only")
	fs.BoolVar(&verbose, "v", false, "Verbose output")
	fs.BoolVar(&verbose, "verbose", false, "Verbose output")
	fs.BoolVar(&quiet, "q", false, "Suppress normal output")
	fs.BoolVar(&quiet, "quiet", false, "Suppress normal output")

	if err := fs.Parse(reorderArgs(args, map[string]bool{
		"-d": true, "--dest": true, "-f": true, "--format": true,
	})); err != nil {
		return 1
	}

	pos := fs.Args()
	if len(pos) == 0 {
		fmt.Fprintln(stderr, "error: missing archive file or directory path")
		fs.Usage()
		return 1
	}

	if batchAll {
		summary, err := extract.ExtractDir(pos[0], extract.BatchOptions{
			DestDir:          destDir,
			Recursive:        recursive,
			CreateSubfolders: createSubfolders,
			ForceFormat:      forceFormat,
			Overwrite:        overwrite,
			Flatten:          flatten,
			Verbose:          verbose,
			Quiet:            quiet,
			Out:              stdout,
			ErrOut:           stderr,
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if !quiet {
			fmt.Fprintf(stdout, "Done: %d succeeded, %d skipped, %d failed (of %d files)\n",
				summary.Succeeded, summary.Skipped, summary.Failed, summary.Processed)
		}
		if summary.Failed > 0 {
			return 1
		}
		return 0
	}

	exitCode := 0
	for _, target := range pos {
		opts := format.ExtractOptions{
			DestDir:   destDir,
			Overwrite: overwrite,
			Flatten:   flatten,
			Verbose:   verbose,
			Quiet:     quiet,
		}
		_, _, err := extract.ExtractFile(target, forceFormat, opts, stdout, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			exitCode = 1
		}
	}
	return exitCode
}

func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var forceFormat string
	var asJSON bool
	fs.StringVar(&forceFormat, "f", "", "Force specific archive format ID")
	fs.StringVar(&forceFormat, "format", "", "Force specific archive format ID")
	fs.BoolVar(&asJSON, "json", false, "Output entry list as JSON")

	if err := fs.Parse(reorderArgs(args, map[string]bool{
		"-f": true, "--format": true,
	})); err != nil {
		return 1
	}

	pos := fs.Args()
	if len(pos) == 0 {
		fmt.Fprintln(stderr, "error: missing archive path(s)")
		fs.Usage()
		return 1
	}

	type listPayload struct {
		File    string         `json:"file"`
		Format  string         `json:"format"`
		Variant string         `json:"variant,omitempty"`
		Entries []format.Entry `json:"entries"`
	}

	var jsonResults []listPayload
	exitCode := 0

	for idx, path := range pos {
		entries, match, ok := listOneArchive(path, forceFormat, stderr)
		if !ok {
			exitCode = 1
			continue
		}

		if asJSON {
			jsonResults = append(jsonResults, listPayload{
				File:    path,
				Format:  match.ID,
				Variant: match.Variant,
				Entries: entries,
			})
			continue
		}

		if idx > 0 {
			fmt.Fprintln(stdout)
		}
		variant := ""
		if match.Variant != "" {
			variant = " [" + match.Variant + "]"
		}
		fmt.Fprintf(stdout, "Archive: %s (%s%s)\n\n", path, match.Name, variant)

		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SIZE\tPACKED\tMETHOD\tCRC\tNAME")
		fileCount, dirCount := 0, 0
		for _, e := range entries {
			if e.IsDir {
				dirCount++
			} else {
				fileCount++
			}
			sizeStr := "-"
			if e.Size >= 0 {
				sizeStr = fmt.Sprintf("%d", e.Size)
			}
			packedStr := "-"
			if e.CompressedSize >= 0 {
				packedStr = fmt.Sprintf("%d", e.CompressedSize)
			}
			crcStr := "-"
			if e.HasCRC {
				crcStr = fmt.Sprintf("%08X", e.CRC)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", sizeStr, packedStr, e.Method, crcStr, extract.SafeDisplayName(e.Name))
		}
		_ = tw.Flush()
		if dirCount > 0 {
			fmt.Fprintf(stdout, "\nTotal: %d file(s), %d dir(s)\n", fileCount, dirCount)
		} else {
			fmt.Fprintf(stdout, "\nTotal: %d file(s)\n", fileCount)
		}
	}

	if asJSON && len(jsonResults) > 0 {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		var outVal any = jsonResults
		if len(pos) == 1 && len(jsonResults) == 1 {
			outVal = jsonResults[0]
		}
		if err := enc.Encode(outVal); err != nil {
			fmt.Fprintf(stderr, "error encoding JSON: %v\n", err)
			return 1
		}
	}

	return exitCode
}

func listOneArchive(path, forceFormat string, stderr io.Writer) ([]format.Entry, identify.Match, bool) {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return nil, identify.Match{}, false
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return nil, identify.Match{}, false
	}

	match, err := identify.Identify(f, info.Size(), path, forceFormat)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return nil, match, false
	}

	switch match.Kind {
	case identify.KindSystemPackage:
		fmt.Fprintf(stderr, "%s (%s): unsupported common system package format\n", path, match.Name)
		return nil, match, false
	case identify.KindUnsupportedLegacy:
		fmt.Fprintf(stderr, "%s: identified as %s (native extractor not yet implemented)\n", path, match.Name)
		return nil, match, false
	case identify.KindUnknown:
		fmt.Fprintf(stderr, "%s: unrecognized archive format\n", path)
		return nil, match, false
	}

	subSize := info.Size() - match.DataOffset
	sr := io.NewSectionReader(f, match.DataOffset, subSize)
	entries, err := match.Format.List(sr, subSize, format.ExtractOptions{
		OriginalName: filepath.Base(path),
	})
	if err != nil {
		fmt.Fprintf(stderr, "error listing %s: %v\n", path, err)
		return nil, match, false
	}
	return entries, match, true
}

func cmdTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var forceFormat string
	var verbose, quiet bool
	fs.StringVar(&forceFormat, "f", "", "Force specific archive format ID")
	fs.StringVar(&forceFormat, "format", "", "Force specific archive format ID")
	fs.BoolVar(&verbose, "v", false, "Verbose output")
	fs.BoolVar(&verbose, "verbose", false, "Verbose output")
	fs.BoolVar(&quiet, "q", false, "Suppress normal output")
	fs.BoolVar(&quiet, "quiet", false, "Suppress normal output")

	if err := fs.Parse(reorderArgs(args, map[string]bool{
		"-f": true, "--format": true,
	})); err != nil {
		return 1
	}

	pos := fs.Args()
	if len(pos) == 0 {
		fmt.Fprintln(stderr, "error: missing archive path")
		fs.Usage()
		return 1
	}

	exitCode := 0
	for _, path := range pos {
		opts := format.ExtractOptions{
			TestOnly: true,
			Verbose:  verbose,
			Quiet:    quiet,
		}
		_, res, err := extract.ExtractFile(path, forceFormat, opts, stdout, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			exitCode = 1
			continue
		}
		if !quiet {
			fmt.Fprintf(stdout, "OK: %s (%d file(s), %d bytes verified)\n", path, res.Extracted, res.Bytes)
		}
	}
	return exitCode
}

func cmdIdentify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var forceFormat string
	var asJSON bool
	fs.StringVar(&forceFormat, "f", "", "Force specific archive format ID")
	fs.StringVar(&forceFormat, "format", "", "Force specific archive format ID")
	fs.BoolVar(&asJSON, "json", false, "Output identification results as JSON")

	if err := fs.Parse(reorderArgs(args, map[string]bool{
		"-f": true, "--format": true,
	})); err != nil {
		return 1
	}

	pos := fs.Args()
	if len(pos) == 0 {
		fmt.Fprintln(stderr, "error: missing file path(s)")
		fs.Usage()
		return 1
	}

	type idRow struct {
		File  string         `json:"file"`
		Match identify.Match `json:"match"`
		Error string         `json:"error,omitempty"`
	}

	rows := make([]idRow, 0, len(pos))
	exitCode := 0

	for _, p := range pos {
		m, err := identify.IdentifyFile(p, forceFormat)
		if err != nil {
			rows = append(rows, idRow{File: p, Error: err.Error()})
			if !asJSON {
				fmt.Fprintf(stderr, "%s: error: %v\n", p, err)
			}
			exitCode = 1
			continue
		}
		rows = append(rows, idRow{File: p, Match: m})
		if !asJSON {
			switch m.Kind {
			case identify.KindNative:
				variant := ""
				if m.Variant != "" {
					variant = " [" + m.Variant + "]"
				}
				sfx := ""
				if m.DataOffset > 0 {
					sfx = fmt.Sprintf(", sfx offset=%d", m.DataOffset)
				}
				inner := ""
				if m.Inner != nil {
					inner = " -> " + m.Inner.ChainNames()
				}
				fmt.Fprintf(stdout, "%s: %s (id=%s%s, confidence=%s, via=%s%s)%s\n",
					p, m.Name, m.ID, variant, m.Confidence, m.Source, sfx, inner)
			case identify.KindSystemPackage:
				fmt.Fprintf(stdout, "%s: %s — unsupported common system package format (via=%s)\n",
					p, m.ChainNames(), m.Source)
			case identify.KindUnsupportedLegacy:
				fmt.Fprintf(stdout, "%s: %s — native extractor not yet implemented (via=%s)\n",
					p, m.Name, m.Source)
			default:
				fmt.Fprintf(stdout, "%s: unknown\n", p)
			}
		}
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rows); err != nil {
			fmt.Fprintf(stderr, "error encoding JSON: %v\n", err)
			return 1
		}
	}

	return exitCode
}

func cmdFormats(stdout io.Writer) int {
	all := format.All()
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tEXTENSIONS\tDETECTION")
	for _, f := range all {
		det := "content"
		if f.Headerless() {
			det = "extension / -f (headerless)"
		}
		exts := make([]string, len(f.Extensions()))
		for i, e := range f.Extensions() {
			exts[i] = "." + e
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.ID(), f.Name(), strings.Join(exts, ", "), det)
	}
	_ = tw.Flush()
	return 0
}

// reorderArgs moves flag tokens before positional arguments so Go's stdlib
// flag.FlagSet accepts flags in any position (e.g. `extract archive.zar -d out`).
func reorderArgs(args []string, takesValue map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && takesValue[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}
