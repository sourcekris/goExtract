package ar

import (
	"bytes"
	"encoding/binary"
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
	if magic[0] == 0xff && magic[1] == 0x65 {
		return parseOldAR(r, size, true)
	}
	if magic[0] == 0x65 && magic[1] == 0xff {
		return parseOldAR(r, size, false)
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

// parseOldAR parses classic pre-ASCII Unix V7 / Atari ST / Sozobon binary ar
// archives starting with 0xFF65 (BE, 28-byte header with 2B filler) or 0x65FF
// (LE, 26-byte header).
func parseOldAR(r io.ReaderAt, size int64, bigEndian bool) ([]arMember, string, error) {
	hdrSizes := []int64{28, 26}
	if !bigEndian {
		hdrSizes = []int64{26, 28}
	}
	for _, hdrSize := range hdrSizes {
		members, ok := tryParseOldAR(r, size, bigEndian, hdrSize)
		if ok && len(members) > 0 {
			variant := "AR (Old Binary BE)"
			if !bigEndian {
				variant = "AR (Old Binary LE)"
			}
			return members, variant, nil
		}
	}
	return nil, "", fmt.Errorf("ar: invalid old binary archive")
}

func tryParseOldAR(r io.ReaderAt, size int64, bigEndian bool, hdrSize int64) ([]arMember, bool) {
	var members []arMember
	off := int64(2)
	var hdr [28]byte

	for off < size {
		if len(members) >= arMaxMembers {
			return nil, false
		}
		rem := size - off
		// Atari/Sozobon archives often end with a 2- or 4-byte zero sentinel.
		if rem <= 4 {
			var tail [4]byte
			if _, err := r.ReadAt(tail[:rem], off); err != nil {
				return nil, false
			}
			allZero := true
			for _, b := range tail[:rem] {
				if b != 0 {
					allZero = false
					break
				}
			}
			if allZero && len(members) > 0 {
				return members, true
			}
			return nil, false
		}
		if rem < hdrSize {
			return nil, false
		}
		if _, err := r.ReadAt(hdr[:hdrSize], off); err != nil {
			return nil, false
		}
		// Extract NUL-terminated 14-byte name.
		rawName := hdr[0:14]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		if len(rawName) == 0 {
			// All-zero end marker before trailing padding.
			if len(members) > 0 {
				allZero := true
				for _, b := range hdr[:hdrSize] {
					if b != 0 {
						allZero = false
						break
					}
				}
				if allZero {
					return members, true
				}
			}
			return nil, false
		}
		for _, b := range rawName {
			if b < 0x20 || b > 0x7e {
				return nil, false
			}
		}

		var ts uint32
		var mSize int64
		if bigEndian {
			ts = binary.BigEndian.Uint32(hdr[14:18])
			mSize = int64(binary.BigEndian.Uint32(hdr[22:26]))
		} else {
			ts = binary.LittleEndian.Uint32(hdr[14:18])
			mSize = int64(binary.LittleEndian.Uint32(hdr[22:26]))
		}
		dataOff := off + hdrSize
		if mSize < 0 || dataOff+mSize > size {
			return nil, false
		}
		var modTime time.Time
		if ts > 0 && ts < 0x7fffffff {
			modTime = time.Unix(int64(ts), 0).UTC()
		}
		members = append(members, arMember{
			name:    string(rawName),
			size:    mSize,
			modTime: modTime,
			dataOff: dataOff,
		})
		off = dataOff + mSize
		if off%2 == 1 && off < size {
			off++
		}
	}
	return members, len(members) > 0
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
