package hap

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	hapArcHdrSize    = 15 // 4B magic "\x913HF" + 11 reserved bytes
	hapMemberHdrSize = 40 // 4B magic + 4B comp + 9B res + 1B attr + 2B time + 2B date + 4B orig + 13B name + 1B method

	hapMethodStored  byte = 0x15
	hapMethodLearned byte = 0x16
)

var (
	hapArcMagic    = []byte{0x91, '3', 'H', 'F'}
	hapMemberMagic = []byte{0x8E, 'h', 'J', 'W'}
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Harald Feldmann's Hamarsoft HAP 3.00
// (.hap) archives, supporting Stored (0x15) and Learned (0x16, order-4 PPM
// arithmetic coding) members.
type Format struct{}

func (f *Format) ID() string           { return "hap" }
func (f *Format) Name() string         { return "Hamarsoft HAP 3.00 Archive" }
func (f *Format) Extensions() []string { return []string{"hap"} }
func (f *Format) Headerless() bool     { return false }

type hapEntry struct {
	name     string
	compSize uint32
	origSize uint32
	modTime  time.Time
	attr     byte
	method   byte
	dataOff  int64
}

func methodName(m byte) string {
	switch m {
	case hapMethodStored:
		return "Stored"
	case hapMethodLearned:
		return "Learned"
	default:
		return fmt.Sprintf("Unknown(0x%02X)", m)
	}
}

func parseArchive(r io.ReaderAt, size int64) ([]hapEntry, error) {
	if size < hapArcHdrSize {
		return nil, fmt.Errorf("hap: archive too small (%d bytes)", size)
	}
	var ahdr [hapArcHdrSize]byte
	if _, err := r.ReadAt(ahdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(ahdr[:4], hapArcMagic) {
		return nil, fmt.Errorf("hap: invalid archive signature")
	}

	var entries []hapEntry
	pos := int64(hapArcHdrSize)
	var mhdr [hapMemberHdrSize]byte

	for pos < size {
		if pos+hapMemberHdrSize > size {
			return nil, fmt.Errorf("hap: truncated member header at offset %d", pos)
		}
		if _, err := r.ReadAt(mhdr[:], pos); err != nil {
			return nil, err
		}
		if !bytes.Equal(mhdr[:4], hapMemberMagic) {
			return nil, fmt.Errorf("hap: invalid member signature at offset %d", pos)
		}
		compSize := binary.LittleEndian.Uint32(mhdr[4:8])
		attr := mhdr[17]
		dosTime := binary.LittleEndian.Uint16(mhdr[18:20])
		dosDate := binary.LittleEndian.Uint16(mhdr[20:22])
		origSize := binary.LittleEndian.Uint32(mhdr[22:26])

		nameRaw := mhdr[26:39]
		if nul := bytes.IndexByte(nameRaw, 0); nul >= 0 {
			nameRaw = nameRaw[:nul]
		}
		if len(nameRaw) == 0 {
			return nil, fmt.Errorf("hap: empty member filename at offset %d", pos)
		}
		name := string(nameRaw)

		method := mhdr[39]
		if method != hapMethodStored && method != hapMethodLearned {
			return nil, fmt.Errorf("hap: unsupported method 0x%02X for %q", method, name)
		}
		dataOff := pos + hapMemberHdrSize
		nextPos := dataOff + int64(compSize)
		if nextPos > size {
			return nil, fmt.Errorf("hap: member %q payload exceeds archive bounds", name)
		}
		if method == hapMethodStored && compSize != origSize {
			return nil, fmt.Errorf("hap: stored member %q size mismatch (%d != %d)", name, compSize, origSize)
		}

		entries = append(entries, hapEntry{
			name:     name,
			compSize: compSize,
			origSize: origSize,
			modTime:  archtime.FromDOSParts(dosDate, dosTime),
			attr:     attr,
			method:   method,
			dataOff:  dataOff,
		})
		pos = nextPos
	}

	return entries, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	entries, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{Confidence: format.ConfidenceNone}
	}
	_ = entries
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "HAP 3.00",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(items))
	for _, it := range items {
		out = append(out, format.Entry{
			Name:           it.name,
			Size:           int64(it.origSize),
			CompressedSize: int64(it.compSize),
			ModTime:        it.modTime,
			Method:         methodName(it.method),
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	items, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		cdata := make([]byte, it.compSize)
		if it.compSize > 0 {
			if _, err := r.ReadAt(cdata, it.dataOff); err != nil {
				return fmt.Errorf("hap: read %q: %w", it.name, err)
			}
		}

		var plain []byte
		switch it.method {
		case hapMethodStored:
			plain = cdata
		case hapMethodLearned:
			plain, err = decodeLearned(cdata, it.origSize)
			if err != nil {
				return fmt.Errorf("hap: decode %q: %w", it.name, err)
			}
		default:
			return fmt.Errorf("hap: unsupported method 0x%02X for %q", it.method, it.name)
		}

		entry := format.Entry{
			Name:           it.name,
			Size:           int64(it.origSize),
			CompressedSize: int64(it.compSize),
			ModTime:        it.modTime,
			Method:         methodName(it.method),
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(plain)); err != nil {
			return err
		}
	}
	return nil
}
