package spark

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/formats/gsarc"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const sparkMaxDepth = 32

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for David Pilling's Acorn RISC OS Spark
// (.spk / .arc) archives, supporting ARC-derived methods 0x81..0x89, Spark
// method 0xFF (Unix compress LZW), 12-byte RISC OS attributes/timestamps, and
// recursive 0xDDC subdirectory sub-archives.
type Format struct{}

func (f *Format) ID() string           { return "spark" }
func (f *Format) Name() string         { return "Acorn Spark Archive" }
func (f *Format) Extensions() []string { return []string{"spk", "arc"} }
func (f *Format) Headerless() bool     { return false }

type sparkMember struct {
	name       string
	method     byte
	packedSize int64
	origSize   int64
	modTime    time.Time
	crc16      uint16
	dataOffset int64
	isDir      bool
}

func sparkMethodLabel(m byte) string {
	switch m {
	case 0x81:
		return "Store (old)"
	case 0x82:
		return "Store"
	case 0x83:
		return "Packed (RLE90)"
	case 0x84:
		return "Squeezed"
	case 0x85:
		return "Crunched-5"
	case 0x86:
		return "Crunched-6"
	case 0x87:
		return "Crunched-7"
	case 0x88:
		return "Crunched-8 (LZW)"
	case 0x89:
		return "Squashed (LZW13)"
	case 0xFF:
		return "Compressed (LZW)"
	default:
		return fmt.Sprintf("Spark-0x%02X", m)
	}
}

func isValidSparkMethod(m byte) bool {
	if m == 0xFF {
		return true
	}
	return (m&0x80) != 0 && (m&0x7F) >= 1 && (m&0x7F) <= 9
}

func parseRange(r io.ReaderAt, start, end int64, prefix string, depth int) ([]sparkMember, error) {
	if depth > sparkMaxDepth {
		return nil, errors.New("spark: subdirectory nesting exceeds limit")
	}
	var members []sparkMember
	pos := start

	for pos < end {
		if pos+2 > end {
			if len(members) == 0 {
				return nil, fmt.Errorf("spark: truncated header at offset %d", pos)
			}
			break
		}
		var lead [2]byte
		if _, err := r.ReadAt(lead[:], pos); err != nil {
			return nil, err
		}
		if lead[0] != 0x1A {
			if len(members) == 0 {
				return nil, fmt.Errorf("spark: missing 0x1A marker at offset %d", pos)
			}
			return nil, fmt.Errorf("spark: unexpected marker 0x%02X at offset %d", lead[0], pos)
		}
		method := lead[1]
		if method == 0x80 || method == 0x00 {
			break
		}
		if !isValidSparkMethod(method) {
			return nil, fmt.Errorf("spark: unsupported method 0x%02X at offset %d", method, pos)
		}

		base := method & 0x7F
		hdrLen := int64(41) // 29 ARC header + 12 RISC OS metadata
		if base == 1 {
			hdrLen = 37 // 25 old-ARC header + 12 RISC OS metadata
		}
		if pos+hdrLen > end {
			return nil, fmt.Errorf("spark: truncated member header at offset %d", pos)
		}
		var hdr [41]byte
		if _, err := r.ReadAt(hdr[:hdrLen], pos); err != nil {
			return nil, err
		}

		rawName := hdr[2:15]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		rawName = bytes.TrimRight(rawName, " ")
		if len(rawName) == 0 {
			return nil, fmt.Errorf("spark: empty member filename at offset %d", pos)
		}
		for _, c := range rawName {
			if c < 0x20 || c > 0x7E {
				return nil, fmt.Errorf("spark: invalid filename byte 0x%02X at offset %d", c, pos)
			}
		}
		baseName := string(rawName)
		packed := int64(binary.LittleEndian.Uint32(hdr[15:19]))
		dosDate := binary.LittleEndian.Uint16(hdr[19:21])
		dosTime := binary.LittleEndian.Uint16(hdr[21:23])
		crcVal := binary.LittleEndian.Uint16(hdr[23:25])

		var orig int64
		metaOff := 25
		if base == 1 {
			orig = packed
		} else {
			orig = int64(binary.LittleEndian.Uint32(hdr[25:29]))
			metaOff = 29
		}
		if (method == 0x81 || method == 0x82) && packed != orig {
			return nil, fmt.Errorf("spark: stored member %q size mismatch (%d != %d)", baseName, packed, orig)
		}

		loadAddr := binary.LittleEndian.Uint32(hdr[metaOff : metaOff+4])
		execAddr := binary.LittleEndian.Uint32(hdr[metaOff+4 : metaOff+8])
		modTime := archtime.FromRISCOS(loadAddr, execAddr)
		if modTime.IsZero() {
			modTime = archtime.FromDOSParts(dosDate, dosTime)
		}

		dataOff := pos + hdrLen
		if dataOff+packed > end {
			return nil, fmt.Errorf("spark: member %q payload exceeds archive bounds", baseName)
		}

		fullName := baseName
		if prefix != "" {
			fullName = prefix + "/" + baseName
		}

		// Spark stores subdirectories as stored (0x82) nested Spark archives with RISC OS filetype 0xDDC.
		isSubdir := false
		if method == 0x82 && (loadAddr&0xFFF00000) == 0xFFF00000 && ((loadAddr>>8)&0xFFF) == 0xDDC && packed >= 2 {
			var peek [1]byte
			if _, err := r.ReadAt(peek[:], dataOff); err == nil && peek[0] == 0x1A {
				isSubdir = true
			}
		}

		if isSubdir {
			members = append(members, sparkMember{
				name:    fullName,
				method:  method,
				modTime: modTime,
				isDir:   true,
			})
			subMembers, err := parseRange(r, dataOff, dataOff+packed, fullName, depth+1)
			if err != nil {
				return nil, err
			}
			members = append(members, subMembers...)
		} else {
			members = append(members, sparkMember{
				name:       fullName,
				method:     method,
				packedSize: packed,
				origSize:   orig,
				modTime:    modTime,
				crc16:      crcVal,
				dataOffset: dataOff,
			})
		}
		pos = dataOff + packed
	}

	if depth == 0 && len(members) == 0 {
		return nil, errors.New("spark: no members found")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 39 {
		return format.ProbeResult{}
	}
	var lead [2]byte
	if _, err := r.ReadAt(lead[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if lead[0] != 0x1A || !isValidSparkMethod(lead[1]) {
		return format.ProbeResult{}
	}
	members, err := parseRange(r, 0, size, "", 0)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "Spark",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseRange(r, 0, size, "", 0)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		method := sparkMethodLabel(m.method)
		if m.isDir {
			method = "Dir"
		}
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.packedSize,
			ModTime:        m.modTime,
			IsDir:          m.isDir,
			Method:         method,
			CRC:            uint32(m.crc16),
			HasCRC:         !m.isDir,
		}
	}
	return out, nil
}

func decodeSparkCompressed(r io.Reader, origLen int64) ([]byte, error) {
	initCap, err := archiveutil.CheckOutputSize(origLen, 0)
	if err != nil {
		return nil, err
	}
	var hdr [1]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("spark/0xff: read maxBits: %w", err)
	}
	maxBits := int(hdr[0])
	if maxBits < 9 || maxBits > 16 {
		return nil, fmt.Errorf("spark/0xff: invalid maxBits %d", maxBits)
	}
	var out bytes.Buffer
	if initCap > 0 {
		out.Grow(initCap)
	}
	if err := lzwstd.Decode(r, &out, lzwstd.UnixCompressConfig(maxBits, origLen)); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseRange(r, 0, size, "", 0)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    m.name,
				ModTime: m.modTime,
				IsDir:   true,
				Method:  "Dir",
			}, nil); err != nil {
				return err
			}
			continue
		}

		sr := io.NewSectionReader(r, m.dataOffset, m.packedSize)
		var raw []byte
		if m.method == 0xFF {
			raw, err = decodeSparkCompressed(sr, m.origSize)
		} else {
			raw, err = gsarc.DecodeARCMethod(m.method&0x7F, sr, m.origSize)
		}
		if err != nil {
			return fmt.Errorf("spark: decompress %q (%s): %w", m.name, sparkMethodLabel(m.method), err)
		}
		if int64(len(raw)) != m.origSize {
			return fmt.Errorf("spark: size mismatch for %q (got %d, want %d)", m.name, len(raw), m.origSize)
		}
		if gotCRC := crc16.ChecksumARC(raw); gotCRC != m.crc16 {
			return fmt.Errorf("spark: CRC-16 mismatch for %q (expected %04X, got %04X)", m.name, m.crc16, gotCRC)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(raw)),
			CompressedSize: m.packedSize,
			ModTime:        m.modTime,
			Method:         sparkMethodLabel(m.method),
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
