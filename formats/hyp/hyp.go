package hyp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	hypMagic       byte = 0x1A
	hypFixedHdrLen      = 22 // 1B 0x1A + 2B method + 1B ver + 4B comp + 4B orig + 4B dosTimeDate + 4B cksum + 1B attr + 1B nameLen

	hypMethodMC = 0
	hypMethodQC = 1
	hypMethodST = 2
	hypMethodNM = 3
	hypMethodHP = 4
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Peter Sawatzki & Klaus Peter Nischke's
// Hyper (.hyp) archives, supporting Stored ("ST") and compressed ("HP", "NM",
// "QC", "MC") grammar-coded members plus Hyper 2.6 checksum verification.
type Format struct{}

func (f *Format) ID() string           { return "hyp" }
func (f *Format) Name() string         { return "Hyper Archive (HYP)" }
func (f *Format) Extensions() []string { return []string{"hyp"} }
func (f *Format) Headerless() bool     { return false }

type hypEntry struct {
	name       string
	methodTag  string
	methodCode int
	version    byte
	compSize   uint32
	origSize   uint32
	modTime    time.Time
	checksum   uint32
	attr       byte
	dataOff    int64
}

func parseMethod(tag [2]byte) (int, bool) {
	switch string(tag[:]) {
	case "MC":
		return hypMethodMC, true
	case "QC":
		return hypMethodQC, true
	case "ST":
		return hypMethodST, true
	case "NM":
		return hypMethodNM, true
	case "HP":
		return hypMethodHP, true
	default:
		return -1, false
	}
}

func parseArchive(r io.ReaderAt, size int64) ([]hypEntry, error) {
	if size < hypFixedHdrLen+1 {
		return nil, fmt.Errorf("hyp: archive too small (%d bytes)", size)
	}

	var entries []hypEntry
	pos := int64(0)
	var hdr [hypFixedHdrLen]byte

	for pos < size {
		if pos+hypFixedHdrLen > size {
			return nil, fmt.Errorf("hyp: truncated member header at offset %d", pos)
		}
		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, err
		}
		if hdr[0] != hypMagic {
			return nil, fmt.Errorf("hyp: invalid member marker 0x%02X at offset %d", hdr[0], pos)
		}
		methodCode, ok := parseMethod([2]byte{hdr[1], hdr[2]})
		if !ok {
			return nil, fmt.Errorf("hyp: unknown method %q at offset %d", string(hdr[1:3]), pos)
		}
		ver := hdr[3]
		compSize := binary.LittleEndian.Uint32(hdr[4:8])
		origSize := binary.LittleEndian.Uint32(hdr[8:12])
		dosTime := binary.LittleEndian.Uint16(hdr[12:14])
		dosDate := binary.LittleEndian.Uint16(hdr[14:16])
		cksum := binary.LittleEndian.Uint32(hdr[16:20])
		attr := hdr[20]
		nameLen := int(hdr[21])
		if nameLen == 0 {
			return nil, fmt.Errorf("hyp: empty filename at offset %d", pos)
		}
		nameOff := pos + hypFixedHdrLen
		dataOff := nameOff + int64(nameLen)
		nextPos := dataOff + int64(compSize)
		if nextPos > size {
			return nil, fmt.Errorf("hyp: member payload exceeds archive bounds at offset %d", pos)
		}
		if methodCode == hypMethodST && compSize != origSize {
			return nil, fmt.Errorf("hyp: stored member size mismatch (%d != %d)", compSize, origSize)
		}

		nameBytes := make([]byte, nameLen)
		if _, err := r.ReadAt(nameBytes, nameOff); err != nil {
			return nil, err
		}
		for _, b := range nameBytes {
			if b < 0x20 || b == 0x7F {
				return nil, fmt.Errorf("hyp: invalid filename byte 0x%02X at offset %d", b, pos)
			}
		}
		name := strings.ReplaceAll(string(nameBytes), "\\", "/")

		entries = append(entries, hypEntry{
			name:       name,
			methodTag:  string(hdr[1:3]),
			methodCode: methodCode,
			version:    ver,
			compSize:   compSize,
			origSize:   origSize,
			modTime:    archtime.FromDOSParts(dosDate, dosTime),
			checksum:   cksum,
			attr:       attr,
			dataOff:    dataOff,
		})
		pos = nextPos
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("hyp: empty archive")
	}
	return entries, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	entries, err := parseArchive(r, size)
	if err != nil || len(entries) == 0 {
		return format.ProbeResult{Confidence: format.ConfidenceNone}
	}
	ver := entries[0].version
	variant := fmt.Sprintf("Hyper %d.%d", ver>>4, ver&0x0F)
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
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
			Method:         it.methodTag,
			CRC:            it.checksum,
			HasCRC:         it.version == 0x26,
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
				return fmt.Errorf("hyp: read %q: %w", it.name, err)
			}
		}
		if it.version == 0x26 {
			if got := hyperChecksum(cdata); got != it.checksum {
				return fmt.Errorf("hyp: checksum mismatch for %q: got 0x%08X, want 0x%08X", it.name, got, it.checksum)
			}
		}

		var plain []byte
		if it.methodCode == hypMethodST {
			plain = cdata
		} else {
			plain, err = decodeHyper(it.methodCode, cdata, it.origSize)
			if err != nil {
				return fmt.Errorf("hyp: decode %q: %w", it.name, err)
			}
		}

		entry := format.Entry{
			Name:           it.name,
			Size:           int64(it.origSize),
			CompressedSize: int64(it.compSize),
			ModTime:        it.modTime,
			Method:         it.methodTag,
			CRC:            it.checksum,
			HasCRC:         it.version == 0x26,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(plain)); err != nil {
			return err
		}
	}
	return nil
}
