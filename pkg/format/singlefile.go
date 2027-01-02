package format

import (
	"path/filepath"
	"strings"
)

// DeriveSingleFileName chooses an output filename for single-file compression
// streams (such as MWSqueeze or LZWCOM) that do not store an internal filename.
func DeriveSingleFileName(originalName string, knownExts []string) string {
	base := filepath.Base(strings.TrimSpace(originalName))
	if base == "" || base == "." || base == string(filepath.Separator) {
		return "output"
	}

	ext := filepath.Ext(base)
	if ext != "" {
		lowerExt := strings.ToLower(strings.TrimPrefix(ext, "."))
		for _, k := range knownExts {
			if strings.ToLower(strings.TrimPrefix(k, ".")) == lowerExt {
				stem := strings.TrimSuffix(base, ext)
				if strings.TrimRight(stem, " .") != "" && stem != "." && stem != ".." {
					return stem
				}
			}
		}
		// Strip any arbitrary single extension if present and leaves a safe stem.
		stem := strings.TrimSuffix(base, ext)
		if strings.TrimRight(stem, " .") != "" && stem != "." && stem != ".." {
			return stem
		}
	}
	if strings.TrimRight(base, " .") == "" || base == "." || base == ".." {
		return "output"
	}
	return base + ".out"
}

func cleanBaseName(origName string) (string, bool) {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "", false
	}
	return base, true
}

// DeriveStreamName derives an output filename for single-file compressed streams:
// if origName is empty it returns fallback; if origName ends with any suffix in
// stripExts (case-insensitive, e.g. ".bz", ".rnc") it strips that suffix;
// otherwise it appends ".out".
func DeriveStreamName(origName string, stripExts []string, fallback string) string {
	base, ok := cleanBaseName(origName)
	if !ok {
		return fallback
	}
	low := strings.ToLower(base)
	for _, suf := range stripExts {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

// DeriveImageName derives a disk-image output filename ending with targetExt
// (e.g. ".adf", ".st", ".ima", ".img"). When stripExts is non-empty, only matching
// suffixes are replaced; when stripExts is empty, any trailing extension is replaced.
func DeriveImageName(origName string, stripExts []string, targetExt, fallback string) string {
	base, ok := cleanBaseName(origName)
	if !ok {
		return fallback
	}
	if len(stripExts) == 0 {
		ext := filepath.Ext(base)
		if ext != "" && len(base) > len(ext) {
			return strings.TrimSuffix(base, ext) + targetExt
		}
		return base + targetExt
	}
	low := strings.ToLower(base)
	for _, suf := range stripExts {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)] + targetExt
		}
	}
	return base + targetExt
}

// DeriveUnpackedExeName derives an output filename for unpacked DOS executables
// (e.g. "prog.exe" -> "prog.unpacked.exe", "" -> "unpacked.exe").
func DeriveUnpackedExeName(origName, ext string) string {
	base, ok := cleanBaseName(origName)
	if !ok {
		return "unpacked" + ext
	}
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if stem == "" {
		stem = "unpacked"
	}
	return stem + ".unpacked" + ext
}
