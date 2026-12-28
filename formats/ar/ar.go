package ar

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	arMagic      = "!<arch>\n"
	arHdrSize    = 60
	arMaxMembers = 200000
)

func init() {
	format.Register(&Format{})
}

// Format implements native Unix AR (.ar, .a, .deb) archive extraction,
// supporting standard SysV/GNU '/' filenames, GNU '//' long filename tables,
// and BSD '#1/<len>' extended filenames.
type Format struct{}

func (f *Format) ID() string           { return "ar" }
func (f *Format) Name() string         { return "Unix AR Archive" }
func (f *Format) Extensions() []string { return []string{"ar", "a", "deb"} }
func (f *Format) Headerless() bool     { return false }

type arMember struct {
	name    string
	size    int64
	modTime time.Time
	dataOff int64
}

func parseArchive(r io.ReaderAt, size int64) ([]arMember, string, error) {
	if size < int64(len(arMagic)) {
		return nil, "", fmt.Errorf("ar: archive too small (%d bytes)", size)
	}
	var magic [8]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return nil, "", err
	}
	if string(magic[:]) != arMagic {
		return nil, "", fmt.Errorf("ar: invalid magic %q", string(magic[:]))
	}

	var longNames []byte
	var members []arMember
	variant := "AR"
	off := int64(len(arMagic))
	var hdr [arHdrSize]byte

	for off < size {
		if len(members) >= arMaxMembers {
			break
		}
		if off+arHdrSize > size {
			return nil, "", fmt.Errorf("ar: truncated member header at offset %d", off)
		}
		if _, err := r.ReadAt(hdr[:], off); err != nil {
			return nil, "", err
		}
		if hdr[58] != '`' || hdr[59] != '\n' {
			return nil, "", fmt.Errorf("ar: invalid header trailer at offset %d", off)
		}

		rawName := string(hdr[0:16])
		mtimeStr := strings.TrimSpace(string(hdr[16:28]))
		sizeStr := strings.TrimSpace(string(hdr[48:58]))

		mSize, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil || mSize < 0 {
			return nil, "", fmt.Errorf("ar: invalid member size %q at offset %d", sizeStr, off)
		}
		dataOff := off + arHdrSize
		if dataOff+mSize > size {
			return nil, "", fmt.Errorf("ar: member %q exceeds archive bounds", strings.TrimSpace(rawName))
		}

		var modTime time.Time
		if ts, err := strconv.ParseInt(mtimeStr, 10, 64); err == nil && ts > 0 {
			modTime = time.Unix(ts, 0).UTC()
		}

		nextOff := dataOff + mSize
		if nextOff%2 == 1 && nextOff < size {
			nextOff++
		}

		trimmed := strings.TrimRight(rawName, " ")
		switch {
		case trimmed == "/" || trimmed == "/SYM64/" || strings.HasPrefix(trimmed, "__.SYMDEF"):
			// Symbol table metadata — skip.
			off = nextOff
			continue
		case trimmed == "//":
			// GNU extended filename table.
			if mSize > 16<<20 {
				return nil, "", fmt.Errorf("ar: GNU filename table too large (%d bytes)", mSize)
			}
			longNames = make([]byte, mSize)
			if _, err := r.ReadAt(longNames, dataOff); err != nil {
				return nil, "", err
			}
			off = nextOff
			continue
		}

		name := trimmed
		memDataOff := dataOff
		memSize := mSize

		if strings.HasPrefix(trimmed, "#1/") {
			// BSD extended filename stored at start of member payload.
			nlen, err := strconv.ParseInt(trimmed[3:], 10, 64)
			if err != nil || nlen <= 0 || nlen > mSize || nlen > 4096 {
				return nil, "", fmt.Errorf("ar: invalid BSD filename length %q", trimmed)
			}
			nbuf := make([]byte, nlen)
			if _, err := r.ReadAt(nbuf, dataOff); err != nil {
				return nil, "", err
			}
			if nul := bytes.IndexByte(nbuf, 0); nul >= 0 {
				nbuf = nbuf[:nul]
			}
			name = string(nbuf)
			memDataOff += nlen
			memSize -= nlen
		} else if strings.HasPrefix(trimmed, "/") && len(trimmed) > 1 {
			// GNU extended filename table reference ("/<decimal offset>").
			nameOff, err := strconv.ParseInt(trimmed[1:], 10, 64)
			if err != nil || nameOff < 0 || nameOff >= int64(len(longNames)) {
				return nil, "", fmt.Errorf("ar: invalid GNU long filename reference %q", trimmed)
			}
			rest := longNames[nameOff:]
			if end := bytes.IndexAny(rest, "/\n\x00"); end >= 0 {
				rest = rest[:end]
			}
			name = string(rest)
		} else {
			name = strings.TrimSuffix(trimmed, "/")
		}

		if name == "debian-binary" {
			variant = "DEB"
		}
		if name != "" {
			members = append(members, arMember{
				name:    name,
				size:    memSize,
				modTime: modTime,
				dataOff: memDataOff,
			})
		}
		off = nextOff
	}

	return members, variant, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	_, variant, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.size,
			CompressedSize: m.size,
			ModTime:        m.modTime,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		entry := format.Entry{
			Name:           m.name,
			Size:           m.size,
			CompressedSize: m.size,
			ModTime:        m.modTime,
			Method:         "Store",
		}
		sr := io.NewSectionReader(r, m.dataOff, m.size)
		if err := sink.WriteEntry(entry, sr); err != nil {
			return err
		}
	}
	return nil
}
