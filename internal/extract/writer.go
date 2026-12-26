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

// ErrPathTraversal is returned when an archive entry attempts to escape the destination directory
// or uses unsafe filesystem constructs (NTFS ADS colons, symlink traversal, empty/dot-only names).
var ErrPathTraversal = errors.New("unsafe archive entry path escapes destination directory")

// Result summarizes an extraction or test run.
type Result struct {
	Extracted int
	Skipped   int
	Bytes     int64
}

// SafeSink implements format.EntrySink with Zip-Slip path sanitization,
// symlink traversal checks, atomic file writes, overwrite protection,
// optional flattening, and --test dry-run support.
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

func isWindowsReservedName(seg string) bool {
	stem := seg
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	stem = strings.TrimRight(stem, " ")
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

// SanitizePath validates and cleans an archive entry path relative to destDir.
// It normalizes backslashes, strips Windows drive letters and leading slashes,
// rejects ".." traversal, null bytes, NTFS ADS colons, and dot/space-only segments,
// and prefixes "_" onto Windows reserved DOS device names.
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

	// Validate each path segment explicitly before joining.
	parts := strings.Split(normalized, "/")
	cleanParts := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return "", fmt.Errorf("%w: %q", ErrPathTraversal, rawName)
		}
		if strings.ContainsRune(p, ':') {
			return "", fmt.Errorf("%w: colon in path segment %q", ErrPathTraversal, rawName)
		}
		if strings.TrimRight(p, " .") == "" {
			return "", fmt.Errorf("%w: invalid dot/space segment %q", ErrPathTraversal, rawName)
		}
		if isWindowsReservedName(p) {
			p = "_" + p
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

// checkNoSymlinks verifies that no existing path component inside absDest along target is a symlink.
func checkNoSymlinks(absDest, target string) error {
	rel, err := filepath.Rel(absDest, target)
	if err != nil {
		return err
	}
	cur := absDest
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink component %q", ErrPathTraversal, cur)
		}
	}
	return nil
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

	if err := checkNoSymlinks(s.DestDir, target); err != nil {
		return err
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

	parentDir := filepath.Dir(target)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return fmt.Errorf("create parent dir for %q: %w", entry.Name, err)
	}

	// Write to a sibling temp file first and rename into place only on clean completion,
	// so mid-stream decompression/CRC errors never leave partial files or clobber existing ones.
	tmpFile, err := os.CreateTemp(parentDir, ".goextract-*")
	if err != nil {
		return fmt.Errorf("create temp file for %q: %w", entry.Name, err)
	}
	tmpPath := tmpFile.Name()

	var n int64
	if r != nil {
		n, err = io.Copy(tmpFile, r)
	}
	closeErr := tmpFile.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write %q: %w", entry.Name, err)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close %q: %w", entry.Name, closeErr)
	}

	if err := os.Rename(tmpPath, target); err != nil {
		if s.Overwrite {
			_ = os.Chmod(target, 0o644)
			err = os.Rename(tmpPath, target)
		}
		if err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("commit %q: %w", entry.Name, err)
		}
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
