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
				if stem != "" {
					return stem
				}
			}
		}
		// Strip any arbitrary single extension if present and leaves a stem.
		stem := strings.TrimSuffix(base, ext)
		if stem != "" {
			return stem
		}
	}
	return base + ".out"
}
