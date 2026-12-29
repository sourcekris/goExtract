package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "github.com/sourcekris/goExtract/formats/all"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	defaultCorpusDir     = "corpus"
	defaultUniextractDir = `C:\Users\sewid\.gemini\antigravity\brain\cc793dc1-56fd-4325-9ab0-e52f9b94890c\scratch\uniextract-main`
	defaultDOSBoxPath    = `C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe`
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	corpusDir := fs.String("corpus", defaultCorpusDir, "Path to corpus directory")
	uniDir := fs.String("uniextract", defaultUniextractDir, "Path to uniextract-main directory (defs + toolsdist)")
	dosboxPath := fs.String("dosbox", defaultDOSBoxPath, "Path to DOSBox.exe")
	binPath := fs.String("bin", "", "Path to goextract binary (built automatically if empty)")
	workers := fs.Int("workers", 8, "Parallel worker count")
	timeoutSec := fs.Int("timeout", 15, "Per-archive command timeout in seconds")
	filterFmt := fs.String("format", "", "Filter gauntlet run to a single format ID")
	filterSrc := fs.String("source", "", "Filter gauntlet run to a source prefix")

	// Sembiance polite mirror & evaluator flags
	sembianceDir := fs.String("sembiance-dir", "", "Path to Sembiance mirror directory (default: <corpus>/sembiance)")
	delaySec := fs.Float64("delay", 1.0, "Polite delay in seconds between HTTP requests (mirror-sembiance)")
	rateKBps := fs.Int("rate", 1024, "Download bandwidth limit in KB/s, 0=unlimited (mirror-sembiance)")
	maxFileMB := fs.Int("max-file-mb", 25, "Skip files larger than this size in MiB, 0=unlimited (mirror-sembiance)")
	maxPerDir := fs.Int("max-per-dir", 0, "Cap files downloaded per directory, 0=unlimited (mirror-sembiance)")
	maxFiles := fs.Int("max-files", 0, "Cap total files downloaded in one run, 0=unlimited (mirror-sembiance)")
	mirrorOrder := fs.String("order", "round-robin", "Download ordering: round-robin (breadth-first smallest) or smallest (mirror-sembiance)")
	filterDir := fs.String("dir", "", "Optional substring filter on Sembiance format directory name")
	indexOnly := fs.Bool("index-only", false, "Only crawl/update index.json and print size summary (mirror-sembiance)")
	refreshIndex := fs.Bool("refresh-index", false, "Re-fetch already-indexed Sembiance directories (mirror-sembiance)")
	dryRun := fs.Bool("dry-run", false, "Print exact skip/download plan without downloading files (mirror-sembiance)")
	doExtract := fs.Bool("extract", false, "Also run full disk extraction + Zip-Slip verification (test-sembiance)")
	_ = fs.Parse(os.Args[2:])

	absCorpus, err := filepath.Abs(*corpusDir)
	if err != nil {
		fatal(err)
	}

	switch cmd {
	case "harvest":
		if err := runHarvest(absCorpus, *uniDir); err != nil {
			fatal(err)
		}
	case "negatives":
		if err := runNegatives(absCorpus); err != nil {
			fatal(err)
		}
	case "gen-native":
		if err := runGenNative(absCorpus); err != nil {
			fatal(err)
		}
	case "gen-win32":
		if err := runGenWin32(absCorpus, *uniDir); err != nil {
			fatal(err)
		}
	case "gen-dosbox":
		if err := runGenDOSBox(absCorpus, *uniDir, *dosboxPath); err != nil {
			fatal(err)
		}
	case "gen-sfx":
		if err := runGenWin32SFX(absCorpus, *uniDir); err != nil {
			fatal(err)
		}
		if err := runGenDOSBoxSFX(absCorpus, *uniDir, *dosboxPath); err != nil {
			fatal(err)
		}
	case "gen-wsl":
		if err := runGenWSL(absCorpus); err != nil {
			fatal(err)
		}
	case "fetch-wild":
		if err := runFetchWild(absCorpus, *workers); err != nil {
			fatal(err)
		}
	case "mirror-sembiance":
		dest := *sembianceDir
		if dest == "" {
			dest = filepath.Join(absCorpus, "sembiance")
		}
		cfg := SembianceMirrorConfig{
			DestDir:       dest,
			Delay:         time.Duration(*delaySec * float64(time.Second)),
			RateKBps:      *rateKBps,
			MaxFileBytes:  int64(*maxFileMB) << 20,
			MaxPerDir:     *maxPerDir,
			Order:         *mirrorOrder,
			FilterDir:     *filterDir,
			IndexOnly:     *indexOnly,
			RefreshIndex:  *refreshIndex,
			DryRun:        *dryRun,
			MaxFilesTotal: *maxFiles,
		}
		if err := runMirrorSembiance(cfg); err != nil {
			fatal(err)
		}
	case "test-sembiance":
		if err := runTestSembiance(absCorpus, *sembianceDir, *binPath, *workers, *timeoutSec, *filterDir, *doExtract); err != nil {
			fatal(err)
		}
	case "run":
		if err := runGauntlet(absCorpus, *binPath, *workers, *timeoutSec, *filterFmt, *filterSrc); err != nil {
			fatal(err)
		}
	case "stats":
		if err := printStats(absCorpus); err != nil {
			fatal(err)
		}
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Println("Usage: go run ./tools/gauntlet <command> [flags]")
	fmt.Println("Commands: harvest, negatives, gen-native, gen-win32, gen-dosbox, gen-sfx, gen-wsl, fetch-wild, mirror-sembiance, test-sembiance, run, stats")
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}

func printStats(corpusDir string) error {
	cs, err := OpenCorpusStore(corpusDir)
	if err != nil {
		return err
	}
	bySrc := make(map[string]int)
	byFmt := make(map[string]int)
	byFmtNested := make(map[string]int)
	byFmtSFX := make(map[string]int)
	nestedTotal := 0
	sfxTotal := 0
	for _, e := range cs.Entries() {
		bySrc[e.Source]++
		if e.ExpectedKind == "native" {
			byFmt[e.ExpectedFormat]++
			if strings.HasSuffix(e.Source, "-sfx") {
				byFmtSFX[e.ExpectedFormat]++
				sfxTotal++
			}
			if e.MatchMode == "exact" || e.MatchMode == "suffix" {
				for k := range e.ExpectedFiles {
					if strings.Contains(k, "/") {
						byFmtNested[e.ExpectedFormat]++
						nestedTotal++
						break
					}
				}
			}
		}
	}
	fmt.Printf("Total corpus entries: %d\n\nBy source:\n", len(cs.Entries()))
	var srcs []string
	for s := range bySrc {
		srcs = append(srcs, s)
	}
	sort.Strings(srcs)
	for _, s := range srcs {
		fmt.Printf("  %-22s %d\n", s, bySrc[s])
	}
	var covered, missing, nestedCovered, sfxCovered []string
	for _, f := range format.All() {
		if byFmt[f.ID()] > 0 {
			covered = append(covered, f.ID())
		} else {
			missing = append(missing, f.ID())
		}
		if byFmtNested[f.ID()] > 0 {
			nestedCovered = append(nestedCovered, f.ID())
		}
		if byFmtSFX[f.ID()] > 0 {
			sfxCovered = append(sfxCovered, f.ID())
		}
	}
	fmt.Printf("\nNative format coverage: %d / %d\n", len(covered), len(format.All()))
	fmt.Printf("Subdirectory-verified formats: %d (%d nested archives with exact/suffix path+SHA-256 verification)\n", len(nestedCovered), nestedTotal)
	fmt.Printf("Real-tool SFX-verified formats: %d (%d SFX archives with exact/basename SHA-256 verification)\n", len(sfxCovered), sfxTotal)
	if len(missing) > 0 {
		fmt.Printf("Missing formats (%d): %v\n", len(missing), missing)
	}
	return nil
}
