package hrx

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	maxHRXBytes   = 64 << 20
	maxHRXEntries = 65535
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for HRX (Human Readable Archive, .hrx)
// text-based archives defined by the <===> boundary specification.
type Format struct{}

func (f *Format) ID() string           { return "hrx" }
func (f *Format) Name() string         { return "Human Readable Archive (HRX)" }
func (f *Format) Extensions() []string { return []string{"hrx"} }
func (f *Format) Headerless() bool     { return false }

type hrxEntry struct {
	name  string
	isDir bool
	data  []byte
}

// detectBoundary parses the leading "<==...==>" delimiter on line 1 (requiring
// at least 2 '=' characters so HTML/XML tags like "<=>" cannot false-match).
func detectBoundary(data []byte) ([]byte, error) {
	if len(data) < 5 || data[0] != '<' {
		return nil, errors.New("hrx: missing opening '<'")
	}
	i := 1
	for i < len(data) && data[i] == '=' {
		i++
	}
	if i-1 < 2 || i >= len(data) || data[i] != '>' {
		return nil, errors.New("hrx: invalid boundary delimiter")
	}
	boundary := data[:i+1]
	// Immediately after boundary must be newline (comment) or single space + path.
	if i+1 >= len(data) {
		return nil, errors.New("hrx: truncated boundary line")
	}
	next := data[i+1]
	if next != ' ' && next != '\n' && next != '\r' {
		return nil, errors.New("hrx: invalid character after boundary")
	}
	return boundary, nil
}

func parseHRX(r io.ReaderAt, size int64) ([]hrxEntry, error) {
	if size < 6 || size > maxHRXBytes {
		return nil, errors.New("hrx: size out of range")
	}
	// Quick prefix check before reading whole file.
	headLen := size
	if headLen > 256 {
		headLen = 256
	}
	head := make([]byte, int(headLen))
	if _, err := r.ReadAt(head, 0); err != nil {
		return nil, err
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return nil, errors.New("hrx: binary NUL byte detected")
	}
	boundary, err := detectBoundary(head)
	if err != nil {
		return nil, err
	}

	raw, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return nil, err
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("hrx: binary NUL byte detected")
	}

	// Normalize CRLF -> LF for clean boundary splitting while preserving line content.
	text := string(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")))
	delim := string(boundary)
	lines := strings.Split(text, "\n")

	var entries []hrxEntry
	inEntry := false
	inComment := false
	var curName string
	var curIsDir bool
	var curLines []string

	flush := func() error {
		if !inEntry || inComment {
			return nil
		}
		if curIsDir {
			entries = append(entries, hrxEntry{name: curName, isDir: true})
			return nil
		}
		body := strings.Join(curLines, "\n")
		entries = append(entries, hrxEntry{name: curName, data: []byte(body)})
		return nil
	}

	for idx, line := range lines {
		// Ignore trailing empty element from final newline at EOF.
		if idx == len(lines)-1 && line == "" {
			break
		}
		if strings.HasPrefix(line, delim) {
			rest := line[len(delim):]
			if rest == "" {
				// Comment block
				if err := flush(); err != nil {
					return nil, err
				}
				inEntry = true
				inComment = true
				curName = ""
				curIsDir = false
				curLines = nil
				continue
			}
			if !strings.HasPrefix(rest, " ") {
				return nil, fmt.Errorf("hrx: malformed boundary line %d", idx+1)
			}
			rawPath := rest[1:]
			if rawPath == "" || strings.HasPrefix(rawPath, "/") || strings.Contains(rawPath, "//") {
				return nil, fmt.Errorf("hrx: invalid path %q on line %d", rawPath, idx+1)
			}
			if err := flush(); err != nil {
				return nil, err
			}
			if len(entries) >= maxHRXEntries {
				return nil, errors.New("hrx: entry limit exceeded")
			}
			isDir := strings.HasSuffix(rawPath, "/")
			cleanPath := strings.TrimSuffix(rawPath, "/")
			if cleanPath == "" || cleanPath == "." || cleanPath == ".." {
				return nil, fmt.Errorf("hrx: invalid path %q", rawPath)
			}
			inEntry = true
			inComment = false
			curName = cleanPath
			curIsDir = isDir
			curLines = nil
			continue
		}
		if !inEntry {
			return nil, errors.New("hrx: content before first boundary")
		}
		if !inComment {
			if curIsDir && line != "" {
				return nil, fmt.Errorf("hrx: directory %q cannot have body content", curName)
			}
			if !curIsDir {
				curLines = append(curLines, line)
			}
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, errors.New("hrx: no file or directory entries found")
	}
	return entries, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHRX(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "HRX"}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	ents, err := parseHRX(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(ents))
	for i, e := range ents {
		out[i] = format.Entry{
			Name:           e.name,
			Size:           int64(len(e.data)),
			CompressedSize: int64(len(e.data)),
			IsDir:          e.isDir,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	ents, err := parseHRX(r, size)
	if err != nil {
		return err
	}
	for _, e := range ents {
		entry := format.Entry{
			Name:           e.name,
			Size:           int64(len(e.data)),
			CompressedSize: int64(len(e.data)),
			IsDir:          e.isDir,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(e.data)); err != nil {
			return err
		}
	}
	return nil
}
