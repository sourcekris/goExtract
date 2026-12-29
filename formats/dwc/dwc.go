package dwc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	trailerMinSize = 27
	minFileHdrSize = 30
	methodLZW      = 1
	methodStore    = 2
)

func init() {
	format.Register(&Format{})
}

// Format implements Dean W. Cooper's DWC (.dwc) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "dwc" }
func (f *Format) Name() string         { return "DWC Archive" }
func (f *Format) Extensions() []string { return []string{"dwc"} }
func (f *Format) Headerless() bool     { return false }

type dwcEntry struct {
	name        string
	origLen     int64
	cmprLen     int64
	cmprPos     int64
	method      byte
	isEncrypted bool
	modTime     time.Time
	cdataCRC16  uint16
	hasCRC      bool
}

type dwcArchive struct {
	trailerLen int64
	fhSize     int64
	entries    []dwcEntry
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	arc, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	if arc.trailerLen == 27 && arc.fhSize == 34 {
		return format.ProbeResult{Confidence: format.ConfidenceExact}
	}
	return format.ProbeResult{Confidence: format.ConfidenceHeuristic}
}

func trimNul(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}

func parseArchive(r io.ReaderAt, size int64) (*dwcArchive, error) {
	if size < trailerMinSize {
		return nil, fmt.Errorf("dwc: archive too small (%d bytes)", size)
	}
	// DWC SFX executables often have zero-padding (sector/paragraph alignment)
	// appended after the "DWC" trailer signature. Strip trailing NUL bytes up
	// to 4096 bytes if the exact EOF doesn't end in "DWC".
	effSize := size
	var trailer [trailerMinSize]byte
	if _, err := r.ReadAt(trailer[:], effSize-trailerMinSize); err != nil {
		return nil, fmt.Errorf("dwc: read trailer: %w", err)
	}
	if !bytes.Equal(trailer[24:27], []byte("DWC")) {
		scanLen := int64(4096)
		if scanLen > size {
			scanLen = size
		}
		tail := make([]byte, int(scanLen))
		if _, err := r.ReadAt(tail, size-scanLen); err != nil {
			return nil, fmt.Errorf("dwc: read tail: %w", err)
		}
		trimmed := len(tail)
		for trimmed > 0 && tail[trimmed-1] == 0 {
			trimmed--
		}
		effSize = size - int64(len(tail)-trimmed)
		if effSize < trailerMinSize {
			return nil, fmt.Errorf("dwc: missing DWC trailer signature")
		}
		if _, err := r.ReadAt(trailer[:], effSize-trailerMinSize); err != nil {
			return nil, fmt.Errorf("dwc: read trailer: %w", err)
		}
		if !bytes.Equal(trailer[24:27], []byte("DWC")) {
			return nil, fmt.Errorf("dwc: missing DWC trailer signature")
		}
	}

	trailerLen := int64(binary.LittleEndian.Uint16(trailer[0:2]))
	if trailerLen < trailerMinSize || trailerLen > effSize {
		return nil, fmt.Errorf("dwc: invalid trailer length %d", trailerLen)
	}
	fhSize := int64(trailer[2])
	if fhSize < minFileHdrSize {
		return nil, fmt.Errorf("dwc: invalid member header size %d", fhSize)
	}
	nMembers := int64(binary.LittleEndian.Uint16(trailer[20:22]))

	dirPos := (effSize - trailerLen) - fhSize*nMembers
	if dirPos < 0 {
		return nil, fmt.Errorf("dwc: member directory precedes start of file")
	}

	dirRaw := make([]byte, fhSize*nMembers)
	if len(dirRaw) > 0 {
		if _, err := r.ReadAt(dirRaw, dirPos); err != nil {
			return nil, fmt.Errorf("dwc: read member directory: %w", err)
		}
	}

	entries := make([]dwcEntry, 0, nMembers)
	for i := int64(0); i < nMembers; i++ {
		rec := dirRaw[i*fhSize : (i+1)*fhSize]
		baseName := trimNul(rec[0:12])
		baseName = strings.ReplaceAll(baseName, "/", "_")
		if baseName == "" {
			return nil, fmt.Errorf("dwc: empty filename at member %d", i)
		}

		origLen := int64(binary.LittleEndian.Uint32(rec[13:17]))
		unixTime := int64(binary.LittleEndian.Uint32(rec[17:21]))
		cmprLen := int64(binary.LittleEndian.Uint32(rec[21:25]))
		cmprPos := int64(binary.LittleEndian.Uint32(rec[25:29]))
		b := rec[29]
		method := b & 0x0f
		flags := b >> 4

		var pathLen int64
		var cdataCRC uint16
		hasCRC := false
		if fhSize >= 32 {
			pathLen = int64(rec[31])
		}
		if fhSize >= 34 {
			cdataCRC = binary.LittleEndian.Uint16(rec[32:34])
			hasCRC = true
		}

		if cmprPos+cmprLen > size {
			return nil, fmt.Errorf("dwc: member %q data exceeds archive bounds", baseName)
		}

		fullName := baseName
		if pathLen > 1 && cmprPos+cmprLen+pathLen-1 <= size {
			pbuf := make([]byte, pathLen-1)
			if _, err := r.ReadAt(pbuf, cmprPos+cmprLen); err == nil {
				pathStr := strings.ReplaceAll(trimNul(pbuf), "\\", "/")
				pathStr = strings.Trim(pathStr, "/")
				if pathStr != "" {
					fullName = pathStr + "/" + baseName
				}
			}
		}

		var modTime time.Time
		if unixTime > 0 {
			modTime = time.Unix(unixTime, 0).UTC()
		}

		entries = append(entries, dwcEntry{
			name:        fullName,
			origLen:     origLen,
			cmprLen:     cmprLen,
			cmprPos:     cmprPos,
			method:      method,
			isEncrypted: (flags & 0x4) != 0,
			modTime:     modTime,
			cdataCRC16:  cdataCRC,
			hasCRC:      hasCRC,
		})
	}

	return &dwcArchive{
		trailerLen: trailerLen,
		fhSize:     fhSize,
		entries:    entries,
	}, nil
}

func methodName(m byte) string {
	switch m {
	case methodLZW:
		return "LZW (DWC)"
	case methodStore:
		return "Store"
	default:
		return fmt.Sprintf("Method %d", m)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arc.entries))
	for i, it := range arc.entries {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.origLen,
			CompressedSize: it.cmprLen,
			ModTime:        it.modTime,
			Method:         methodName(it.method),
			CRC:            uint32(it.cdataCRC16),
			HasCRC:         it.hasCRC,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseArchive(r, size)
	if err != nil {
		return err
	}

	for _, it := range arc.entries {
		if it.isEncrypted {
			return fmt.Errorf("dwc: encrypted entry %q is not supported", it.name)
		}

		cdata := make([]byte, it.cmprLen)
		if it.cmprLen > 0 {
			if _, err := r.ReadAt(cdata, it.cmprPos); err != nil {
				return fmt.Errorf("dwc: read %q: %w", it.name, err)
			}
		}
		if it.hasCRC {
			if got := crc16.ChecksumARC(cdata); got != it.cdataCRC16 {
				return fmt.Errorf("dwc: compressed CRC-16 mismatch for %q (expected %04X, got %04X)", it.name, it.cdataCRC16, got)
			}
		}

		var raw []byte
		switch it.method {
		case methodStore:
			raw = cdata
		case methodLZW:
			var out bytes.Buffer
			if err := lzwstd.Decode(bytes.NewReader(cdata), &out, lzwstd.DWCConfig(it.origLen)); err != nil {
				return fmt.Errorf("dwc: lzw decode %q: %w", it.name, err)
			}
			raw = out.Bytes()
		default:
			return fmt.Errorf("dwc: unsupported compression method %d for %q", it.method, it.name)
		}

		entry := format.Entry{
			Name:           it.name,
			Size:           int64(len(raw)),
			CompressedSize: it.cmprLen,
			ModTime:        it.modTime,
			Method:         methodName(it.method),
			CRC:            uint32(it.cdataCRC16),
			HasCRC:         it.hasCRC,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}

	return nil
}
