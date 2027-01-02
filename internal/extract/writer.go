package extract

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sourcekris/goExtract/pkg/format"
)

// ErrPathTraversal is returned when an archive entry attempts to escape the destination directory
// or uses unsafe filesystem constructs (NTFS ADS colons, symlink/junction traversal, control chars,
// empty/dot-only names).
var ErrPathTraversal = errors.New("unsafe archive entry path escapes destination directory")

// ErrExtractionLimitExceeded is returned when an archive exceeds SafeSink's per-entry byte cap,
// total archive byte budget, or maximum entry count.
var ErrExtractionLimitExceeded = errors.New("archive extraction safety limit exceeded")

const (
	// DefaultMaxEntryBytes caps any single extracted entry written or tested by SafeSink (512 MiB).
	DefaultMaxEntryBytes int64 = 512 << 20
	// DefaultMaxTotalBytes caps cumulative extracted bytes across a single archive (4 GiB).
	DefaultMaxTotalBytes int64 = 4 << 30
	// DefaultMaxEntries caps total file/directory entries per archive.
	DefaultMaxEntries int = 200000
)

// Result summarizes an extraction or test run.
type Result struct {
	Extracted int
	Skipped   int
	Bytes     int64
}

// SafeSink implements format.EntrySink with Zip-Slip path sanitization,
// kernel-enforced os.Root confinement (eliminating symlink/junction TOCTOU),
// decompression bomb limits, atomic file writes, overwrite protection,
// optional flattening, and --test dry-run support.
type SafeSink struct {
	DestDir       string
	Overwrite     bool
	TestOnly      bool
	Flatten       bool
	Verbose       bool
	Quiet         bool
	LogOut        io.Writer
	Result        Result
	MaxEntryBytes int64 // 0 => DefaultMaxEntryBytes, <0 => unlimited
	MaxTotalBytes int64 // 0 => DefaultMaxTotalBytes, <0 => unlimited
	MaxEntries    int   // 0 => DefaultMaxEntries, <0 => unlimited

	root    *os.Root
	entries int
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

// Close releases the underlying os.Root directory handle, if opened.
func (s *SafeSink) Close() error {
	if s.root != nil {
		err := s.root.Close()
		s.root = nil
		return err
	}
	return nil
}

func (s *SafeSink) ensureRoot() (*os.Root, error) {
	if s.root != nil {
		return s.root, nil
	}
	absDest, err := filepath.Abs(s.DestDir)
	if err != nil {
		return nil, fmt.Errorf("resolve destination path: %w", err)
	}
	if err := os.MkdirAll(absDest, 0o755); err != nil {
		return nil, fmt.Errorf("create destination directory: %w", err)
	}
	root, err := os.OpenRoot(absDest)
	if err != nil {
		return nil, fmt.Errorf("open destination root: %w", err)
	}
	s.DestDir = absDest
	s.root = root
	return root, nil
}

func (s *SafeSink) effectiveMaxEntryBytes() int64 {
	if s.MaxEntryBytes < 0 {
		return 0
	}
	if s.MaxEntryBytes == 0 {
		return DefaultMaxEntryBytes
	}
	return s.MaxEntryBytes
}

func (s *SafeSink) effectiveMaxTotalBytes() int64 {
	if s.MaxTotalBytes < 0 {
		return 0
	}
	if s.MaxTotalBytes == 0 {
		return DefaultMaxTotalBytes
	}
	return s.MaxTotalBytes
}

func (s *SafeSink) effectiveMaxEntries() int {
	if s.MaxEntries < 0 {
		return 0
	}
	if s.MaxEntries == 0 {
		return DefaultMaxEntries
	}
	return s.MaxEntries
}

func isBiDiControlRune(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x061C || r == 0x200E || r == 0x200F
}

func isC1ControlRune(r rune) bool {
	return r >= 0x80 && r <= 0x9F
}

func isUnsafeControlRune(r rune) bool {
	return r < 0x20 || r == 0x7F || isC1ControlRune(r) || isBiDiControlRune(r)
}

// SafeDisplayName strips ASCII C0, Unicode C1 control characters (including ANSI/CSI
// escapes and CR/LF), and BiDi override runes from untrusted archive names before
// printing them to a terminal or log stream.
func SafeDisplayName(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isUnsafeControlRune(r) {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isWindowsReservedName(seg string) bool {
	stem := seg
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	stem = strings.TrimRight(stem, " ")
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

// SanitizeRelPath validates and cleans an archive entry path, returning a
// safe relative path suitable for use with os.Root. It rejects NUL and ASCII
// control characters, ".." traversal, NTFS ADS colons, and dot/space-only
// segments, normalizes trailing dots/spaces (preventing Windows Win32 path
// aliasing), and prefixes "_" onto Windows reserved DOS device names.
func SanitizeRelPath(rawName string, flatten bool) (string, error) {
	for _, r := range rawName {
		if r == '\x00' {
			return "", fmt.Errorf("%w: contains null byte", ErrPathTraversal)
		}
		if r < 0x20 || r == 0x7F || isBiDiControlRune(r) {
			return "", fmt.Errorf("%w: contains unsafe control or bidi character", ErrPathTraversal)
		}
	}

	// Sanitize C1 control runes (U+0080..U+009F, including 8-bit CSI U+009B) to '_'
	// so terminal escapes never land on disk while legacy Latin-1-widened Shift-JIS/MacRoman
	// retro archive names remain extractable.
	rawName = strings.Map(func(r rune) rune {
		if isC1ControlRune(r) {
			return '_'
		}
		return r
	}, rawName)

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
			return "", fmt.Errorf("%w: %q", ErrPathTraversal, SafeDisplayName(rawName))
		}
		if strings.ContainsRune(p, ':') {
			return "", fmt.Errorf("%w: colon in path segment %q", ErrPathTraversal, SafeDisplayName(rawName))
		}
		// On Windows, replace filename characters forbidden by NTFS/FAT (< > " | ? *)
		// so legitimate Classic Mac / Unix archive entries (e.g. "What's New?", "2.2->2.3")
		// extract cleanly while preserving NTFS ADS colon rejection above.
		if runtime.GOOS == "windows" {
			p = strings.Map(func(r rune) rune {
				switch r {
				case '<', '>', '"', '|', '?', '*':
					return '_'
				default:
					return r
				}
			}, p)
		}
		// Reject dot/space-only segments and strip trailing dots/spaces to prevent Windows Win32 aliasing.
		p = strings.TrimRight(p, " .")
		if p == "" {
			return "", fmt.Errorf("%w: invalid dot/space segment %q", ErrPathTraversal, SafeDisplayName(rawName))
		}
		if p == "." || p == ".." {
			return "", fmt.Errorf("%w: %q", ErrPathTraversal, SafeDisplayName(rawName))
		}
		if isWindowsReservedName(p) {
			p = "_" + p
		}
		cleanParts = append(cleanParts, p)
	}

	if len(cleanParts) == 0 {
		return "", fmt.Errorf("%w: empty entry name %q", ErrPathTraversal, SafeDisplayName(rawName))
	}

	if flatten {
		cleanParts = []string{cleanParts[len(cleanParts)-1]}
	}

	rel := filepath.Join(cleanParts...)
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" {
		return "", fmt.Errorf("%w: %q", ErrPathTraversal, SafeDisplayName(rawName))
	}
	return rel, nil
}

// SanitizePath validates and cleans an archive entry path relative to destDir,
// returning the resolved absolute path guaranteed to stay beneath destDir.
func SanitizePath(destDir, rawName string, flatten bool) (string, error) {
	rel, err := SanitizeRelPath(rawName, flatten)
	if err != nil {
		return "", err
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", err
	}
	target := filepath.Join(absDest, rel)

	// Final containment check using filepath.Rel.
	relCheck, err := filepath.Rel(absDest, target)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", fmt.Errorf("%w: %q", ErrPathTraversal, SafeDisplayName(rawName))
	}

	return target, nil
}

// checkNoSymlinksRoot verifies via root.Lstat that no existing path component
// inside root along rel is a symbolic link or irregular reparse point (e.g. Windows NTFS junction).
func checkNoSymlinksRoot(root *os.Root, rel string) error {
	var cur string
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			// os.Root itself rejects escapes through external symlinks/reparse points.
			return fmt.Errorf("%w: %v", ErrPathTraversal, err)
		}
		if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return fmt.Errorf("%w: symlink or reparse component %q", ErrPathTraversal, cur)
		}
	}
	return nil
}

func createRootTemp(root *os.Root, parentRel string) (*os.File, string, error) {
	var rnd [8]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		name := ".goextract-" + hex.EncodeToString(rnd[:])
		tmpRel := name
		if parentRel != "" && parentRel != "." {
			tmpRel = filepath.Join(parentRel, name)
		}
		f, err := root.OpenFile(tmpRel, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, tmpRel, nil
		}
		if !os.IsExist(err) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("could not allocate unique temp file")
}

func (s *SafeSink) copyBounded(dst io.Writer, src io.Reader, displayName string) (int64, error) {
	if src == nil {
		return 0, nil
	}
	limit := s.effectiveMaxEntryBytes()
	if maxTotal := s.effectiveMaxTotalBytes(); maxTotal > 0 {
		rem := maxTotal - s.Result.Bytes
		if rem < 0 {
			rem = 0
		}
		if limit == 0 || rem < limit {
			limit = rem
		}
	}
	if limit <= 0 {
		return io.Copy(dst, src)
	}
	n, err := io.Copy(dst, io.LimitReader(src, limit+1))
	if err != nil {
		return n, err
	}
	if n > limit {
		return n, fmt.Errorf("%w: %q exceeds limit (%d bytes)", ErrExtractionLimitExceeded, displayName, limit)
	}
	return n, nil
}

// WriteEntry writes a single archive entry safely to disk (or drains into io.Discard in TestOnly mode).
func (s *SafeSink) WriteEntry(entry format.Entry, r io.Reader) error {
	displayName := SafeDisplayName(entry.Name)
	rel, err := SanitizeRelPath(entry.Name, s.Flatten)
	if err != nil {
		return err
	}
	if _, err := SanitizePath(s.DestDir, entry.Name, s.Flatten); err != nil {
		return err
	}

	s.entries++
	if maxEntries := s.effectiveMaxEntries(); maxEntries > 0 && s.entries > maxEntries {
		return fmt.Errorf("%w: entry count exceeds %d", ErrExtractionLimitExceeded, maxEntries)
	}

	if s.TestOnly {
		var n int64
		if r != nil && !entry.IsDir {
			n, err = s.copyBounded(io.Discard, r, displayName)
			if err != nil {
				return fmt.Errorf("test %q: %w", displayName, err)
			}
		}
		s.Result.Extracted++
		s.Result.Bytes += n
		if !s.Quiet && s.Verbose {
			fmt.Fprintf(s.LogOut, "  OK: %s (%d bytes)\n", displayName, n)
		}
		return nil
	}

	root, err := s.ensureRoot()
	if err != nil {
		return err
	}

	if err := checkNoSymlinksRoot(root, rel); err != nil {
		return err
	}

	if entry.IsDir {
		if err := root.MkdirAll(rel, 0o755); err != nil {
			return fmt.Errorf("create dir %q: %w", displayName, err)
		}
		return nil
	}

	if !s.Overwrite {
		if _, err := root.Lstat(rel); err == nil {
			// Still drain reader if caller is streaming a solid archive (bounded).
			if r != nil {
				if _, derr := s.copyBounded(io.Discard, r, displayName); derr != nil {
					return derr
				}
			}
			s.Result.Skipped++
			if !s.Quiet {
				fmt.Fprintf(s.LogOut, "  Skipping existing file: %s\n", displayName)
			}
			return nil
		}
	}

	parentRel := filepath.Dir(rel)
	if parentRel != "" && parentRel != "." {
		if err := root.MkdirAll(parentRel, 0o755); err != nil {
			return fmt.Errorf("create parent dir for %q: %w", displayName, err)
		}
	}

	// Write to a sibling temp file inside root first and rename into place only on clean completion,
	// so mid-stream decompression/CRC errors never leave partial files or clobber existing ones.
	tmpFile, tmpRel, err := createRootTemp(root, parentRel)
	if err != nil {
		return fmt.Errorf("create temp file for %q: %w", displayName, err)
	}

	n, copyErr := s.copyBounded(tmpFile, r, displayName)
	closeErr := tmpFile.Close()
	if copyErr != nil {
		_ = root.Remove(tmpRel)
		return fmt.Errorf("write %q: %w", displayName, copyErr)
	}
	if closeErr != nil {
		_ = root.Remove(tmpRel)
		return fmt.Errorf("close %q: %w", displayName, closeErr)
	}

	if err := root.Rename(tmpRel, rel); err != nil {
		if s.Overwrite {
			// Only chmod existing regular files (never symlinks or directories).
			if fi, lerr := root.Lstat(rel); lerr == nil && fi.Mode().IsRegular() {
				_ = root.Chmod(rel, 0o644)
				err = root.Rename(tmpRel, rel)
			}
		}
		if err != nil {
			_ = root.Remove(tmpRel)
			return fmt.Errorf("commit %q: %w", displayName, err)
		}
	}

	if !entry.ModTime.IsZero() {
		_ = root.Chtimes(rel, entry.ModTime, entry.ModTime)
	}

	s.Result.Extracted++
	s.Result.Bytes += n
	if !s.Quiet {
		fmt.Fprintf(s.LogOut, "  Extracted: %s (%d bytes)\n", displayName, n)
	}
	return nil
}
