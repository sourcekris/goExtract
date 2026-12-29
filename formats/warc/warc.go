package warc

import (
	"bufio"
	"fmt"
	"io"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements ISO 28500 Web Archive (.warc, WARC/1.0 and WARC/1.1) extraction.
type Format struct{}

func (f *Format) ID() string           { return "warc" }
func (f *Format) Name() string         { return "Web Archive (WARC)" }
func (f *Format) Extensions() []string { return []string{"warc"} }
func (f *Format) Headerless() bool     { return false }

type warcMember struct {
	entry      format.Entry
	dataOffset int64
}

func sanitizeSegment(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func deriveRecordName(idx int, warcType, targetURI, contentType string) string {
	wt := sanitizeSegment(strings.ToLower(warcType))
	if wt == "" {
		wt = "record"
	}
	var parts []string
	parts = append(parts, fmt.Sprintf("%04d", idx))
	parts = append(parts, wt)
	if targetURI != "" {
		if u, err := url.Parse(targetURI); err == nil {
			host := sanitizeSegment(u.Host)
			base := sanitizeSegment(path.Base(u.Path))
			if host != "" {
				parts = append(parts, host)
			}
			if base != "" && base != "." && base != "/" {
				parts = append(parts, base)
			}
		}
	}
	name := strings.Join(parts, "_")
	if !strings.Contains(name, ".") {
		ext := ".bin"
		ct := strings.ToLower(contentType)
		switch {
		case strings.Contains(ct, "warc-fields"):
			ext = ".txt"
		case strings.Contains(ct, "http/"):
			ext = ".http"
		case strings.Contains(ct, "text/html"):
			ext = ".html"
		case strings.Contains(ct, "text/plain"):
			ext = ".txt"
		case strings.Contains(ct, "application/json"):
			ext = ".json"
		}
		name += ext
	}
	clean, err := archiveutil.CleanName([]byte(name))
	if err != nil {
		return fmt.Sprintf("%04d_record.bin", idx)
	}
	return clean
}

func readLineAt(r io.ReaderAt, size, pos int64) (string, int64, error) {
	if pos >= size {
		return "", pos, io.EOF
	}
	sr := io.NewSectionReader(r, pos, size-pos)
	br := bufio.NewReaderSize(sr, 4096)
	line, err := br.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", pos, err
	}
	nextPos := pos + int64(len(line))
	line = strings.TrimRight(line, "\r\n")
	return line, nextPos, nil
}

func parseArchive(r io.ReaderAt, size int64) ([]warcMember, string, error) {
	if size < 16 {
		return nil, "", fmt.Errorf("warc: archive too small (%d bytes)", size)
	}
	var members []warcMember
	var firstVer string
	pos := int64(0)
	idx := 1

	for pos < size {
		// Skip blank record separator lines between records.
		var verLine string
		var err error
		for pos < size {
			verLine, pos, err = readLineAt(r, size, pos)
			if err != nil {
				if err == io.EOF && len(members) > 0 {
					return members, firstVer, nil
				}
				return nil, firstVer, fmt.Errorf("warc: read version line: %w", err)
			}
			if verLine != "" {
				break
			}
		}
		if verLine == "" {
			break
		}
		if verLine != "WARC/1.0" && verLine != "WARC/1.1" {
			return nil, firstVer, fmt.Errorf("warc: unsupported version line %q at %d", verLine, pos)
		}
		if firstVer == "" {
			firstVer = verLine
		}

		headers := make(map[string]string)
		for {
			line, nextPos, err := readLineAt(r, size, pos)
			if err != nil {
				return nil, firstVer, fmt.Errorf("warc: truncated headers in record %d: %w", idx, err)
			}
			pos = nextPos
			if line == "" {
				break
			}
			colon := strings.IndexByte(line, ':')
			if colon <= 0 {
				return nil, firstVer, fmt.Errorf("warc: malformed header line %q", line)
			}
			key := strings.ToLower(strings.TrimSpace(line[:colon]))
			val := strings.TrimSpace(line[colon+1:])
			headers[key] = val
		}

		clStr, ok := headers["content-length"]
		if !ok {
			return nil, firstVer, fmt.Errorf("warc: missing Content-Length in record %d", idx)
		}
		contentLen, err := strconv.ParseInt(clStr, 10, 64)
		if err != nil || contentLen < 0 || pos+contentLen > size {
			return nil, firstVer, fmt.Errorf("warc: invalid Content-Length %q in record %d", clStr, idx)
		}

		var mtime time.Time
		if ds := headers["warc-date"]; ds != "" {
			if t, err := time.Parse(time.RFC3339, ds); err == nil {
				mtime = t.UTC()
			}
		}

		warcType := headers["warc-type"]
		targetURI := headers["warc-target-uri"]
		contentType := headers["content-type"]
		name := deriveRecordName(idx, warcType, targetURI, contentType)

		members = append(members, warcMember{
			entry: format.Entry{
				Name:           name,
				Size:           contentLen,
				CompressedSize: contentLen,
				ModTime:        mtime,
				Method:         "WARC",
			},
			dataOffset: pos,
		})
		pos += contentLen
		idx++
	}

	if len(members) == 0 {
		return nil, firstVer, fmt.Errorf("warc: no records found")
	}
	return members, firstVer, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 16 {
		return format.ProbeResult{}
	}
	var head [10]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return format.ProbeResult{}
	}
	s := string(head[:])
	if !strings.HasPrefix(s, "WARC/1.0\r\n") && !strings.HasPrefix(s, "WARC/1.1\r\n") &&
		!strings.HasPrefix(s, "WARC/1.0\n") && !strings.HasPrefix(s, "WARC/1.1\n") {
		return format.ProbeResult{}
	}
	members, ver, err := parseArchive(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    ver,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		entries = append(entries, m.entry)
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		sr := io.NewSectionReader(r, m.dataOffset, m.entry.Size)
		if err := sink.WriteEntry(m.entry, sr); err != nil {
			return err
		}
	}
	return nil
}
