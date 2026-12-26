package cpz

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headerSize      = 8
	memberEntrySize = 32
)

func init() {
	format.Register(&Format{})
}

// Format implements CP Shrink (.cpz) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "cpz" }
func (f *Format) Name() string         { return "CP Shrink (CPZ)" }
func (f *Format) Extensions() []string { return []string{"cpz"} }
func (f *Format) Headerless() bool     { return false }

type cpzEntry struct {
	name       string
	method     byte
	origLen    int64
	cmprLen    int64
	dataOffset int64
	cdataCRC32 uint32
	modTime    time.Time
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	// Header table carries a verified IEEE CRC-32 over all member headers.
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseArchive(r io.ReaderAt, size int64) ([]cpzEntry, error) {
	if size < headerSize+memberEntrySize {
		return nil, fmt.Errorf("cpz: archive too small (%d bytes)", size)
	}
	var hdr [headerSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("cpz: read header: %w", err)
	}
	numMembers := binary.LittleEndian.Uint32(hdr[0:4])
	if numMembers < 1 || numMembers > 0xffff {
		return nil, fmt.Errorf("cpz: invalid member count %d", numMembers)
	}
	hdrCRCReported := binary.LittleEndian.Uint32(hdr[4:8])

	hdrsLen := int64(numMembers) * memberEntrySize
	if headerSize+hdrsLen > size {
		return nil, fmt.Errorf("cpz: member header table exceeds archive size")
	}

	hdrTable := make([]byte, hdrsLen)
	if _, err := r.ReadAt(hdrTable, headerSize); err != nil {
		return nil, fmt.Errorf("cpz: read header table: %w", err)
	}
	if got := crc32.ChecksumIEEE(hdrTable); got != hdrCRCReported {
		return nil, fmt.Errorf("cpz: header table CRC-32 mismatch (expected %08X, got %08X)", hdrCRCReported, got)
	}

	dataPos := headerSize + hdrsLen
	entries := make([]cpzEntry, 0, numMembers)
	for i := uint32(0); i < numMembers; i++ {
		rec := hdrTable[int(i)*memberEntrySize : int(i+1)*memberEntrySize]
		cdataCRC := binary.LittleEndian.Uint32(rec[0:4])

		nameRaw := rec[4:19]
		if idx := bytes.IndexByte(nameRaw, 0); idx >= 0 {
			nameRaw = nameRaw[:idx]
		}
		name := string(nameRaw)
		if name == "" {
			return nil, fmt.Errorf("cpz: empty filename at member %d", i)
		}

		method := rec[19]
		if method > 2 {
			return nil, fmt.Errorf("cpz: unsupported method %d for %q", method, name)
		}

		origLen := int64(binary.LittleEndian.Uint32(rec[20:24]))
		cmprLen := int64(binary.LittleEndian.Uint32(rec[24:28]))
		// DOS date in low 16 bits, DOS time in high 16 bits.
		dosDate := binary.LittleEndian.Uint16(rec[28:30])
		dosTime := binary.LittleEndian.Uint16(rec[30:32])

		if dataPos+cmprLen > size {
			return nil, fmt.Errorf("cpz: member %q data exceeds archive bounds", name)
		}

		entries = append(entries, cpzEntry{
			name:       name,
			method:     method,
			origLen:    origLen,
			cmprLen:    cmprLen,
			dataOffset: dataPos,
			cdataCRC32: cdataCRC,
			modTime:    archtime.FromDOSParts(dosDate, dosTime),
		})
		dataPos += cmprLen
	}

	return entries, nil
}

func methodName(m byte) string {
	switch m {
	case 0, 1:
		return "DCL Implode"
	case 2:
		return "Store"
	default:
		return fmt.Sprintf("Method %d", m)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.origLen,
			CompressedSize: it.cmprLen,
			ModTime:        it.modTime,
			Method:         methodName(it.method),
			CRC:            it.cdataCRC32,
			HasCRC:         true,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, err := parseArchive(r, size)
	if err != nil {
		return err
	}

	for _, it := range items {
		if _, err := archiveutil.CheckOutputSize(it.origLen, 0); err != nil {
			return fmt.Errorf("cpz: %q: %w", it.name, err)
		}
		cdata, err := archiveutil.ReadSlice(r, size, it.dataOffset, it.cmprLen)
		if err != nil {
			return fmt.Errorf("cpz: read %q: %w", it.name, err)
		}
		if got := crc32.ChecksumIEEE(cdata); got != it.cdataCRC32 {
			return fmt.Errorf("cpz: compressed CRC-32 mismatch for %q (expected %08X, got %08X)", it.name, it.cdataCRC32, got)
		}

		var raw []byte
		switch it.method {
		case 0, 1:
			dr, err := dcl.NewReader(bytes.NewReader(cdata))
			if err != nil {
				return fmt.Errorf("cpz: init dcl reader %q: %w", it.name, err)
			}
			raw, err = io.ReadAll(io.LimitReader(dr, it.origLen+1))
			closeErr := dr.Close()
			if err != nil {
				return fmt.Errorf("cpz: decompress %q: %w", it.name, err)
			}
			if closeErr != nil {
				return fmt.Errorf("cpz: close dcl reader %q: %w", it.name, closeErr)
			}
		case 2:
			if it.cmprLen != it.origLen {
				return fmt.Errorf("cpz: stored size mismatch for %q (%d != %d)", it.name, it.cmprLen, it.origLen)
			}
			raw = cdata
		default:
			return fmt.Errorf("cpz: unsupported method %d for %q", it.method, it.name)
		}

		if int64(len(raw)) != it.origLen {
			return fmt.Errorf("cpz: decoded size mismatch for %q (got %d, want %d)", it.name, len(raw), it.origLen)
		}

		entry := format.Entry{
			Name:           it.name,
			Size:           int64(len(raw)),
			CompressedSize: it.cmprLen,
			ModTime:        it.modTime,
			Method:         methodName(it.method),
			CRC:            it.cdataCRC32,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}

	return nil
}
