package mar

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	marMagic = "MAr0"

	algStore = 0
	algLZH   = 1
	algBWT   = 2
	algPPM   = 3
)

func init() {
	format.Register(&Format{})
}

// Format implements Melting Pot Archiver (.mar) extraction (Store, LZH, BWT, PPM + Delta).
type Format struct{}

func (f *Format) ID() string           { return "mar" }
func (f *Format) Name() string         { return "Melting Pot Archiver (MAr)" }
func (f *Format) Extensions() []string { return []string{"mar"} }
func (f *Format) Headerless() bool     { return false }

type marHeader struct {
	headerSize   uint16
	arcSize      uint32
	fileNameSize uint16
	fileName     string
	fileSize     uint32
	algorithm    uint8
	delta        uint8
	fileCRC      uint32
	headerCRC    uint32
	dataOffset   int64
}

func algorithmName(no uint8) string {
	switch no {
	case algStore:
		return "Store"
	case algLZH:
		return "LZH"
	case algBWT:
		return "BWT"
	case algPPM:
		return "PPM"
	default:
		return fmt.Sprintf("Unknown(%d)", no)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 4 {
		return format.ProbeResult{}
	}
	var magic [4]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(magic[:], []byte(marMagic)) {
		return format.ProbeResult{}
	}
	if _, err := parseHeaders(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseHeaders(r io.ReaderAt, size int64) ([]marHeader, error) {
	if size < 4 {
		return nil, fmt.Errorf("mar: archive too small (%d bytes)", size)
	}
	var magic [4]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return nil, fmt.Errorf("mar: read magic: %w", err)
	}
	if !bytes.Equal(magic[:], []byte(marMagic)) {
		return nil, fmt.Errorf("mar: invalid magic %q", magic[:])
	}

	var headers []marHeader
	off := int64(4)
	for off < size {
		if off+8 > size {
			return nil, fmt.Errorf("mar: truncated entry header at offset %d", off)
		}
		var prefix [8]byte
		if _, err := r.ReadAt(prefix[:], off); err != nil {
			return nil, fmt.Errorf("mar: read entry prefix: %w", err)
		}
		h := marHeader{
			headerSize:   binary.BigEndian.Uint16(prefix[0:2]),
			arcSize:      binary.BigEndian.Uint32(prefix[2:6]),
			fileNameSize: binary.BigEndian.Uint16(prefix[6:8]),
		}
		off += 8

		if h.fileNameSize == 0 || off+int64(h.fileNameSize)+14 > size {
			return nil, fmt.Errorf("mar: invalid or truncated entry filename at offset %d", off)
		}
		nameBuf := make([]byte, h.fileNameSize)
		if _, err := r.ReadAt(nameBuf, off); err != nil {
			return nil, fmt.Errorf("mar: read filename: %w", err)
		}
		h.fileName = string(nameBuf)
		off += int64(h.fileNameSize)

		var tail [14]byte
		if _, err := r.ReadAt(tail[:], off); err != nil {
			return nil, fmt.Errorf("mar: read entry footer: %w", err)
		}
		h.fileSize = binary.BigEndian.Uint32(tail[0:4])
		h.algorithm = tail[4]
		h.delta = tail[5]
		h.fileCRC = binary.BigEndian.Uint32(tail[6:10])
		h.headerCRC = binary.BigEndian.Uint32(tail[10:14])
		off += 14

		if off+int64(h.arcSize) > size {
			return nil, fmt.Errorf("mar: entry %q data exceeds archive bounds", h.fileName)
		}
		h.dataOffset = off
		headers = append(headers, h)
		off += int64(h.arcSize)
	}

	return headers, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	headers, err := parseHeaders(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(headers))
	for i, h := range headers {
		method := algorithmName(h.algorithm)
		if h.delta != 0 {
			method = fmt.Sprintf("%s+Delta(%d)", method, h.delta)
		}
		out[i] = format.Entry{
			Name:           h.fileName,
			Size:           int64(h.fileSize),
			CompressedSize: int64(h.arcSize),
			Method:         method,
			CRC:            h.fileCRC,
			HasCRC:         true,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	headers, err := parseHeaders(r, size)
	if err != nil {
		return err
	}

	for _, h := range headers {
		sr := io.NewSectionReader(r, h.dataOffset, int64(h.arcSize))
		data, err := archiveutil.AllocOutput(int64(h.fileSize))
		if err != nil {
			return fmt.Errorf("mar: %q: %w", h.fileName, err)
		}

		switch h.algorithm {
		case algStore:
			if h.arcSize != h.fileSize {
				return fmt.Errorf("mar: stored size mismatch for %q (%d != %d)", h.fileName, h.arcSize, h.fileSize)
			}
			if _, err := io.ReadFull(sr, data); err != nil {
				return fmt.Errorf("mar: read stored %q: %w", h.fileName, err)
			}
		case algLZH:
			br := newBitReader(sr)
			if err := decodeLZ77(br, data); err != nil {
				return fmt.Errorf("mar: decode LZH %q: %w", h.fileName, err)
			}
			if h.delta != 0 {
				archiveutil.UndoDelta(data, int(h.delta))
			}
		case algBWT:
			br := newBitReader(sr)
			if err := decodeBWT(br, data); err != nil {
				return fmt.Errorf("mar: decode BWT %q: %w", h.fileName, err)
			}
			if h.delta != 0 {
				archiveutil.UndoDelta(data, int(h.delta))
			}
		case algPPM:
			br := newBitReader(sr)
			if err := decodePPM(br, data); err != nil {
				return fmt.Errorf("mar: decode PPM %q: %w", h.fileName, err)
			}
			if h.delta != 0 {
				archiveutil.UndoDelta(data, int(h.delta))
			}
		default:
			return fmt.Errorf("mar: unsupported algorithm %d for %q", h.algorithm, h.fileName)
		}

		if got := adler32.Checksum(data); got != h.fileCRC {
			return fmt.Errorf("mar: checksum mismatch for %q (expected %08X, got %08X)", h.fileName, h.fileCRC, got)
		}

		method := algorithmName(h.algorithm)
		if h.delta != 0 {
			method = fmt.Sprintf("%s+Delta(%d)", method, h.delta)
		}
		entry := format.Entry{
			Name:           h.fileName,
			Size:           int64(len(data)),
			CompressedSize: int64(h.arcSize),
			Method:         method,
			CRC:            h.fileCRC,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}

	return nil
}
