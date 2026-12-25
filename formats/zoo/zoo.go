package zoo

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	zooSignature uint32 = 0xfdc4a7dc

	methodStored byte = 0
	methodLZD    byte = 1
	methodLH5    byte = 2
)

func init() {
	format.Register(&Format{})
}

// Format implements Rahul Dhesi's ZOO (.zoo) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "zoo" }
func (f *Format) Name() string         { return "ZOO Archive" }
func (f *Format) Extensions() []string { return []string{"zoo"} }
func (f *Format) Headerless() bool     { return false }

type zooEntry struct {
	name       string
	method     byte
	origLen    int64
	cmprLen    int64
	dataOffset int64
	crc16      uint16
	modTime    time.Time
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 34 {
		return format.ProbeResult{}
	}
	var hdr [34]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if binary.LittleEndian.Uint32(hdr[20:24]) != zooSignature {
		return format.ProbeResult{}
	}
	firstPos := binary.LittleEndian.Uint32(hdr[24:28])
	zooMinus := binary.LittleEndian.Uint32(hdr[28:32])
	if (^firstPos + 1) != zooMinus {
		return format.ProbeResult{}
	}
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func trimNul(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}

func parseArchive(r io.ReaderAt, size int64) ([]zooEntry, error) {
	if size < 34 {
		return nil, fmt.Errorf("zoo: archive too small (%d bytes)", size)
	}
	var ghdr [34]byte
	if _, err := r.ReadAt(ghdr[:], 0); err != nil {
		return nil, fmt.Errorf("zoo: read global header: %w", err)
	}
	if binary.LittleEndian.Uint32(ghdr[20:24]) != zooSignature {
		return nil, fmt.Errorf("zoo: invalid global signature")
	}

	pos := int64(binary.LittleEndian.Uint32(ghdr[24:28]))
	seen := make(map[int64]bool)
	var entries []zooEntry

	for pos != 0 {
		if seen[pos] {
			return nil, fmt.Errorf("zoo: cyclic member header offset %d", pos)
		}
		seen[pos] = true

		if pos < 0 || pos+10 > size {
			return nil, fmt.Errorf("zoo: truncated member header at offset %d", pos)
		}
		var lead [10]byte
		if _, err := r.ReadAt(lead[:], pos); err != nil {
			return nil, fmt.Errorf("zoo: read member lead at %d: %w", pos, err)
		}
		if binary.LittleEndian.Uint32(lead[0:4]) != zooSignature {
			return nil, fmt.Errorf("zoo: invalid member signature at offset %d", pos)
		}

		hdrType := lead[4]
		method := lead[5]
		nextPos := int64(binary.LittleEndian.Uint32(lead[6:10]))
		if nextPos == 0 {
			// Trailer record marks end of archive.
			break
		}

		if pos+51 > size {
			return nil, fmt.Errorf("zoo: truncated member record at offset %d", pos)
		}
		var mhdr [51]byte
		if _, err := r.ReadAt(mhdr[:], pos); err != nil {
			return nil, fmt.Errorf("zoo: read member header at %d: %w", pos, err)
		}

		dataPos := int64(binary.LittleEndian.Uint32(mhdr[10:14]))
		dosDate := binary.LittleEndian.Uint16(mhdr[14:16])
		dosTime := binary.LittleEndian.Uint16(mhdr[16:18])
		crcVal := binary.LittleEndian.Uint16(mhdr[18:20])
		origLen := int64(binary.LittleEndian.Uint32(mhdr[20:24]))
		cmprLen := int64(binary.LittleEndian.Uint32(mhdr[24:28]))
		isDeleted := mhdr[30]
		shortName := trimNul(mhdr[38:51])

		modTime := archtime.FromDOSParts(dosDate, dosTime)
		longName := ""
		dirName := ""

		if hdrType == 2 && pos+56 <= size {
			var ext [5]byte
			if _, err := r.ReadAt(ext[:], pos+51); err != nil {
				return nil, fmt.Errorf("zoo: read type-2 extension: %w", err)
			}
			lvar := int64(binary.LittleEndian.Uint16(ext[0:2]))
			tz := ext[2]
			if !modTime.IsZero() && tz != 127 {
				var offsetMin int
				if tz < 127 {
					offsetMin = 15 * int(tz)
				} else {
					offsetMin = 15 * (int(tz) - 256)
				}
				modTime = modTime.Add(time.Duration(offsetMin) * time.Minute)
			}

			if lvar >= 2 && pos+56+lvar <= size {
				varPart := make([]byte, lvar)
				if _, err := r.ReadAt(varPart, pos+56); err != nil {
					return nil, fmt.Errorf("zoo: read type-2 variable part: %w", err)
				}
				lnamu := int(varPart[0])
				ldiru := int(varPart[1])
				vp := 2
				if lnamu > 0 && vp+lnamu <= len(varPart) {
					longName = trimNul(varPart[vp : vp+lnamu])
				}
				vp += lnamu
				if ldiru > 0 && vp+ldiru <= len(varPart) {
					dirName = trimNul(varPart[vp : vp+ldiru])
				}
			}
		}

		if isDeleted == 0 {
			if dataPos < 0 || dataPos+cmprLen > size {
				return nil, fmt.Errorf("zoo: member data [%d..%d] exceeds archive size %d", dataPos, dataPos+cmprLen, size)
			}
			base := shortName
			if longName != "" {
				base = longName
			}
			if base == "" {
				base = "_"
			}
			fullName := base
			if dirName != "" {
				dirClean := strings.TrimRight(strings.ReplaceAll(dirName, "\\", "/"), "/")
				if dirClean != "" {
					fullName = dirClean + "/" + base
				}
			}

			entries = append(entries, zooEntry{
				name:       fullName,
				method:     method,
				origLen:    origLen,
				cmprLen:    cmprLen,
				dataOffset: dataPos,
				crc16:      crcVal,
				modTime:    modTime,
			})
		}

		pos = nextPos
	}

	return entries, nil
}

func methodName(m byte) string {
	switch m {
	case methodStored:
		return "Store"
	case methodLZD:
		return "LZD"
	case methodLH5:
		return "LH5"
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
			CRC:            uint32(it.crc16),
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
		sr := io.NewSectionReader(r, it.dataOffset, it.cmprLen)
		var out bytes.Buffer

		switch it.method {
		case methodStored:
			if _, err := io.Copy(&out, sr); err != nil {
				return fmt.Errorf("zoo: copy %q: %w", it.name, err)
			}
		case methodLZD:
			if err := lzwstd.Decode(sr, &out, lzwstd.ZooLZDConfig(it.origLen)); err != nil {
				return fmt.Errorf("zoo: lzd decode %q: %w", it.name, err)
			}
		case methodLH5:
			if err := lzhuf.DecodeLH5x(sr, &out, it.origLen, lzhuf.VariantLH5, 0x00, true); err != nil {
				return fmt.Errorf("zoo: lh5 decode %q: %w", it.name, err)
			}
		default:
			return fmt.Errorf("zoo: unsupported compression method %d for %q", it.method, it.name)
		}

		raw := out.Bytes()
		if got := crc16.ChecksumARC(raw); got != it.crc16 {
			return fmt.Errorf("zoo: CRC-16 mismatch for %q (expected %04X, got %04X)", it.name, it.crc16, got)
		}

		entry := format.Entry{
			Name:           it.name,
			Size:           int64(len(raw)),
			CompressedSize: it.cmprLen,
			ModTime:        it.modTime,
			Method:         methodName(it.method),
			CRC:            uint32(it.crc16),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}

	return nil
}
