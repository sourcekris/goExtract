package extract

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/format"
)

// ErrPathTraversal is returned when an archive entry attempts to escape the destination directory.
var ErrPathTraversal = errors.New("unsafe archive entry path escapes destination directory")

// Result summarizes an extraction or test run.
type Result struct {
	Extracted int
	Skipped   int
	Bytes     int64
}

// SafeSink implements format.EntrySink with Zip-Slip path sanitization,
// overwrite protection, optional flattening, and --test dry-run support.
type SafeSink struct {
	DestDir   string
	Overwrite bool
	TestOnly  bool
	Flatten   bool
	Verbose   bool
	Quiet     bool
	LogOut    io.Writer
	Result    Result
}

// NewSafeSink creates a SafeSink configured from ExtractOptions.
func NewSafeSink(opts format.ExtractOptions, logOut io.Writer) (*SafeSink, error) {
	dest := opts.DestDir
	if dest == "" {
		dest = "."
	}
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return nil, fmt.Errorf("resolve destination path: %w", err)
	}
	if logOut == nil {
		logOut = os.Stdout
	}
	return &SafeSink{
		DestDir:   absDest,
		Overwrite: opts.Overwrite,
		TestOnly:  opts.TestOnly,
		Flatten:   opts.Flatten,
		Verbose:   opts.Verbose,
		Quiet:     opts.Quiet,
		LogOut:    logOut,
	}, nil
}

// SanitizePath validates and cleans an archive entry path relative to destDir.
// It normalizes backslashes, strips Windows drive letters and leading slashes,
// rejects any ".." traversal escaping destDir, and rejects null bytes.
func SanitizePath(destDir, rawName string, flatten bool) (string, error) {
	if strings.ContainsRune(rawName, '\x00') {
		return "", fmt.Errorf("%w: contains null byte", ErrPathTraversal)
	}

	// Normalize DOS/Windows separators to forward slashes first.
	normalized := strings.ReplaceAll(rawName, "\\", "/")

	// Strip Windows drive prefix like "C:" if present.
	if len(normalized) >= 2 && ((normalized[0] >= 'A' && normalized[0] <= 'Z') || (normalized[0] >= 'a' && normalized[0] <= 'z')) && normalized[1] == ':' {
		normalized = normalized[2:]
	}

	// Strip leading slashes.
	normalized = strings.TrimLeft(normalized, "/")

	// Reject any explicit parent-directory path segments before cleaning so
	// inputs like "../evil" or "a/../../evil" are always caught explicitly.
	parts := strings.Split(normalized, "/")
	cleanParts := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return "", fmt.Errorf("%w: %q", ErrPathTraversal, rawName)
		}
		cleanParts = append(cleanParts, p)
	}

	if len(cleanParts) == 0 {
		return "", fmt.Errorf("%w: empty entry name %q", ErrPathTraversal, rawName)
	}

	if flatten {
		cleanParts = []string{cleanParts[len(cleanParts)-1]}
	}

	rel := filepath.Join(cleanParts...)
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", err
	}
	target := filepath.Join(absDest, rel)

	// Final containment check using filepath.Rel.
	relCheck, err := filepath.Rel(absDest, target)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", fmt.Errorf("%w: %q", ErrPathTraversal, rawName)
	}

	return target, nil
}

// WriteEntry writes a single archive entry safely to disk (or drains into io.Discard in TestOnly mode).
func (s *SafeSink) WriteEntry(entry format.Entry, r io.Reader) error {
	target, err := SanitizePath(s.DestDir, entry.Name, s.Flatten)
	if err != nil {
		return err
	}

	if s.TestOnly {
		var n int64
		if r != nil && !entry.IsDir {
			n, err = io.Copy(io.Discard, r)
			if err != nil {
				return fmt.Errorf("test %q: %w", entry.Name, err)
			}
		}
		s.Result.Extracted++
		s.Result.Bytes += n
		if !s.Quiet && s.Verbose {
			fmt.Fprintf(s.LogOut, "  OK: %s (%d bytes)\n", entry.Name, n)
		}
		return nil
	}

	if entry.IsDir {
		if err := os.MkdirAll(target, 0o755); err != nil {
			return fmt.Errorf("create dir %q: %w", entry.Name, err)
		}
		return nil
	}

	if !s.Overwrite {
		if _, err := os.Stat(target); err == nil {
			// Still drain reader if caller is streaming a solid archive.
			if r != nil {
				if _, derr := io.Copy(io.Discard, r); derr != nil {
					return derr
				}
			}
			s.Result.Skipped++
			if !s.Quiet {
				fmt.Fprintf(s.LogOut, "  Skipping existing file: %s\n", entry.Name)
			}
			return nil
		}
	}

	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fmt.Errorf("create parent dir for %q: %w", entry.Name, err)
	}

	f, err := os.Create(target)
	if err != nil {
		return fmt.Errorf("create %q: %w", entry.Name, err)
	}

	var n int64
	if r != nil {
		n, err = io.Copy(f, r)
	}
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(target)
		return fmt.Errorf("write %q: %w", entry.Name, err)
	}
	if closeErr != nil {
		return fmt.Errorf("close %q: %w", entry.Name, closeErr)
	}

	if !entry.ModTime.IsZero() {
		_ = os.Chtimes(target, entry.ModTime, entry.ModTime)
	}

	s.Result.Extracted++
	s.Result.Bytes += n
	if !s.Quiet {
		fmt.Fprintf(s.LogOut, "  Extracted: %s (%d bytes)\n", entry.Name, n)
	}
	return nil
}
