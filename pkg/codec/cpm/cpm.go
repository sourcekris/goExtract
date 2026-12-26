// Package cpm provides shared CP/M filename parsing and 8.3 FCB formatting
// helpers used by Squeeze, Crunch, CrLZH, and LBR archive decoders.
package cpm

import (
	"bytes"
	"fmt"
	"io"
	"strings"
)

// CleanHeaderName parses a CP/M single-file compressor header filename field
// (used by Squeeze, Crunch v1/v2, and CrLZH v1/v2). It strips high attribute
// bits, stops at the 0x01 date/stamp marker, strips optional `[comment]`
// annotations, caps extensions to 3 characters, rejects control bytes, and
// trims trailing spaces or lone trailing dots.
func CleanHeaderName(raw []byte) string {
	var b strings.Builder
	foundDot := false
	extChars := 0
	inComment := false
	for _, c := range raw {
		c &= 0x7f
		if c == 0x01 {
			break
		}
		if inComment {
			if c == ']' {
				inComment = false
			}
			continue
		}
		if c == '[' {
			inComment = true
			continue
		}
		if foundDot && extChars >= 3 {
			continue
		}
		if c < 0x20 || c > 0x7e {
			return ""
		}
		b.WriteByte(c)
		if foundDot {
			extChars++
		} else if c == '.' {
			foundDot = true
		}
	}
	name := strings.TrimRight(b.String(), " ")
	if strings.HasSuffix(name, ".") && !strings.HasSuffix(name, "..") {
		name = strings.TrimSuffix(name, ".")
	}
	return name
}

// ReadHeaderNameField reads a NUL-terminated CP/M header name field starting at
// off (scanning at most maxScan bytes) and returns the cleaned filename and
// consumed byte count (including the NUL terminator).
func ReadHeaderNameField(r io.ReaderAt, size, off int64, maxScan int) (string, int64, error) {
	scan := int64(maxScan)
	if size-off < scan {
		scan = size - off
	}
	if scan <= 0 {
		return "", 0, fmt.Errorf("cpm: truncated filename")
	}
	buf := make([]byte, scan)
	if _, err := r.ReadAt(buf, off); err != nil {
		return "", 0, err
	}
	nul := bytes.IndexByte(buf, 0)
	if nul < 0 {
		return "", 0, fmt.Errorf("cpm: unterminated filename")
	}
	name := CleanHeaderName(buf[:nul])
	if name == "" {
		return "", 0, fmt.Errorf("cpm: empty or invalid filename")
	}
	return name, int64(nul + 1), nil
}

// FormatFCB83 formats a CP/M 8-byte name + 3-byte extension FCB directory entry
// (stripping high attribute bits and space padding) into a lowercase filename.
func FormatFCB83(nameField, extField []byte) string {
	var nb strings.Builder
	for _, b := range nameField {
		b &= 0x7f
		if b == ' ' || b == 0 {
			break
		}
		if b < 0x20 || b > 0x7e {
			return ""
		}
		nb.WriteByte(b)
	}
	var eb strings.Builder
	for _, b := range extField {
		b &= 0x7f
		if b == ' ' || b == 0 {
			break
		}
		if b < 0x20 || b > 0x7e {
			return ""
		}
		eb.WriteByte(b)
	}

	name := strings.ToLower(nb.String())
	ext := strings.ToLower(eb.String())
	if name == "" {
		return ""
	}
	if ext != "" {
		return name + "." + ext
	}
	return name
}
