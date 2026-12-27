package extract

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/internal/identify"
	"github.com/sourcekris/goExtract/pkg/format"
)

// BatchOptions controls directory extraction mode (-a / -r / -c).
type BatchOptions struct {
	DestDir          string
	Recursive        bool
	CreateSubfolders bool
	ForceFormat      string
	Overwrite        bool
	TestOnly         bool
	Flatten          bool
	Verbose          bool
	Quiet            bool
	Out              io.Writer
	ErrOut           io.Writer
}

// BatchSummary aggregates results across a directory extraction run.
type BatchSummary struct {
	Processed int
	Succeeded int
	Skipped   int
	Failed    int
}

// ExtractFile identifies and extracts (or tests) a single archive file.
func ExtractFile(path string, forceFormat string, opts format.ExtractOptions, out, errOut io.Writer) (identify.Match, Result, error) {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}

	f, err := os.Open(path)
	if err != nil {
		return identify.Match{}, Result{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return identify.Match{}, Result{}, err
	}
	if info.IsDir() {
		return identify.Match{}, Result{}, fmt.Errorf("%s is a directory (use --all to extract archives in a directory)", path)
	}

	match, err := identify.Identify(f, info.Size(), path, forceFormat)
	if err != nil {
		return match, Result{}, err
	}

	switch match.Kind {
	case identify.KindSystemPackage:
		return match, Result{}, fmt.Errorf("%s (%s): unsupported common system package format", path, match.Name)
	case identify.KindUnsupportedLegacy:
		return match, Result{}, fmt.Errorf("%s: identified as %s (native extractor not yet implemented)", path, match.Name)
	case identify.KindUnknown:
		return match, Result{}, fmt.Errorf("%s: unrecognized archive format", path)
	}

	opts.OriginalName = filepath.Base(path)
	sink, err := NewSafeSink(opts, out)
	if err != nil {
		return match, Result{}, err
	}
	defer sink.Close()

	if !opts.Quiet {
		variant := ""
		if match.Variant != "" {
			variant = " [" + match.Variant + "]"
		}
		action := "Extracting"
		if opts.TestOnly {
			action = "Testing"
		}
		fmt.Fprintf(out, "%s %s (%s%s, via %s)\n", action, filepath.Base(path), match.Name, variant, match.Source)
	}

	subSize := info.Size() - match.DataOffset
	sr := io.NewSectionReader(f, match.DataOffset, subSize)
	if err := match.Format.Extract(sr, subSize, sink, opts); err != nil {
		return match, sink.Result, err
	}
	return match, sink.Result, nil
}

// ExtractDir scans srcDir and extracts every recognized archive found.
func ExtractDir(srcDir string, bopts BatchOptions) (BatchSummary, error) {
	if bopts.Out == nil {
		bopts.Out = os.Stdout
	}
	if bopts.ErrOut == nil {
		bopts.ErrOut = os.Stderr
	}

	destRoot := bopts.DestDir
	if destRoot == "" {
		destRoot = "."
	}
	absDest, err := filepath.Abs(destRoot)
	if err != nil {
		return BatchSummary{}, err
	}

	absSrc, err := filepath.Abs(srcDir)
	if err != nil {
		return BatchSummary{}, err
	}

	var summary BatchSummary
	walkFn := func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p == absSrc {
				return nil
			}
			// Avoid recursing into the destination directory if it lives inside srcDir.
			if p == absDest {
				return filepath.SkipDir
			}
			if !bopts.Recursive {
				return filepath.SkipDir
			}
			return nil
		}

		summary.Processed++

		preMatch, preErr := identify.IdentifyFile(p, bopts.ForceFormat)
		if preErr != nil {
			fmt.Fprintf(bopts.ErrOut, "%s: %v\n", p, preErr)
			summary.Failed++
			return nil
		}
		switch preMatch.Kind {
		case identify.KindUnknown:
			if bopts.Verbose {
				fmt.Fprintf(bopts.Out, "Skipping unrecognized file: %s\n", p)
			}
			summary.Skipped++
			return nil
		case identify.KindSystemPackage:
			fmt.Fprintf(bopts.ErrOut, "%s (%s): unsupported common system package format\n", p, preMatch.Name)
			summary.Failed++
			return nil
		case identify.KindUnsupportedLegacy:
			fmt.Fprintf(bopts.ErrOut, "%s: identified as %s (native extractor not yet implemented)\n", p, preMatch.Name)
			summary.Failed++
			return nil
		}

		targetDir := absDest
		if bopts.CreateSubfolders {
			base := filepath.Base(p)
			stem := strings.TrimSuffix(base, filepath.Ext(base))
			relSub, sanErr := SanitizeRelPath(stem, true)
			if sanErr != nil {
				// Fall back to the sanitized full basename (or prefixed if leading dots) so
				// filenames like "...zar" can never escape absDest via "..".
				relSub, sanErr = SanitizeRelPath(base, true)
			}
			if sanErr != nil {
				relSub, sanErr = SanitizeRelPath("_"+strings.TrimLeft(base, ". "), true)
			}
			if sanErr != nil {
				fmt.Fprintf(bopts.ErrOut, "error: unsafe subfolder name for %s: %v\n", SafeDisplayName(p), sanErr)
				summary.Failed++
				return nil
			}
			targetDir = filepath.Join(absDest, relSub)
			if !bopts.TestOnly {
				if err := os.MkdirAll(absDest, 0o755); err != nil {
					fmt.Fprintf(bopts.ErrOut, "error creating %s: %v\n", absDest, err)
					summary.Failed++
					return nil
				}
				destRoot, rerr := os.OpenRoot(absDest)
				if rerr != nil {
					fmt.Fprintf(bopts.ErrOut, "error opening %s: %v\n", absDest, rerr)
					summary.Failed++
					return nil
				}
				if serr := checkNoSymlinksRoot(destRoot, relSub); serr != nil {
					_ = destRoot.Close()
					fmt.Fprintf(bopts.ErrOut, "error: %s: %v\n", SafeDisplayName(p), serr)
					summary.Failed++
					return nil
				}
				if _, statErr := destRoot.Lstat(relSub); statErr == nil && !bopts.Overwrite {
					_ = destRoot.Close()
					if !bopts.Quiet {
						fmt.Fprintf(bopts.Out, "Skipping %s: subfolder %s already exists\n", SafeDisplayName(p), targetDir)
					}
					summary.Skipped++
					return nil
				}
				if err := destRoot.MkdirAll(relSub, 0o755); err != nil {
					_ = destRoot.Close()
					fmt.Fprintf(bopts.ErrOut, "error creating %s: %v\n", targetDir, err)
					summary.Failed++
					return nil
				}
				_ = destRoot.Close()
			}
		}

		eopts := format.ExtractOptions{
			DestDir:   targetDir,
			Overwrite: bopts.Overwrite,
			TestOnly:  bopts.TestOnly,
			Flatten:   bopts.Flatten,
			Verbose:   bopts.Verbose,
			Quiet:     bopts.Quiet,
		}
		match, _, err := ExtractFile(p, bopts.ForceFormat, eopts, bopts.Out, bopts.ErrOut)
		if err != nil {
			if match.Kind == identify.KindUnknown {
				if bopts.Verbose {
					fmt.Fprintf(bopts.Out, "Skipping unrecognized file: %s\n", p)
				}
				summary.Skipped++
				return nil
			}
			fmt.Fprintf(bopts.ErrOut, "%v\n", err)
			summary.Failed++
			return nil
		}
		summary.Succeeded++
		return nil
	}

	if err := filepath.WalkDir(absSrc, walkFn); err != nil {
		return summary, err
	}
	return summary, nil
}
