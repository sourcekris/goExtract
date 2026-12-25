package lhark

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
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements LHARK and standard LHA/LZH archive extraction
// (-lh0-, -lh4-, -lh5-, -lh6-, -lh7-, -lhd-, and LHARK's custom 64 KiB -lh7-).
type Format struct{}

func (f *Format) ID() string           { return "lhark" }
func (f *Format) Name() string         { return "LHARK / LHA (-lh0-..-lh7-)" }
func (f *Format) Extensions() []string { return []string{"lzh", "lha"} }
func (f *Format) Headerless() bool     { return false }

type lhaMember struct {
	name       string
	method     string
	packedSize int64
	origSize   int64
	modTime    time.Time
	crc16      uint16
	osID       byte
	level      byte
	isDir      bool
	dataOffset int64
}

func isSupportedMethod(m string) bool {
	switch m {
	case "-lh0-", "-lh4-", "-lh5-", "-lh6-", "-lh7-", "-lhd-":
		return true
	default:
		return false
	}
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func cleanExtPath(raw []byte) string {
	var sb strings.Builder
	for _, b := range raw {
		if b == 0xff || b == '\\' {
			sb.WriteByte('/')
		} else if b >= 0x20 && b <= 0x7e {
			sb.WriteByte(b)
		}
	}
	return strings.Trim(sb.String(), "/")
}

func parseExtendedHeaders(r io.ReaderAt, size int64, startOff int64, firstSize uint16, maxEnd int64) (extBytes int64, extFile, extDir string, extTime time.Time, err error) {
	pos := startOff
	nextSize := int64(firstSize)
	for nextSize > 0 {
		if nextSize < 3 || pos+nextSize > maxEnd || pos+nextSize > size {
			return 0, "", "", time.Time{}, fmt.Errorf("lhark: truncated extended header at offset %d", pos)
		}
		buf := make([]byte, nextSize)
		if _, err := r.ReadAt(buf, pos); err != nil {
			return 0, "", "", time.Time{}, err
		}
		extType := buf[0]
		payload := buf[1 : nextSize-2]
		switch extType {
		case 0x01: // filename
			extFile = strings.TrimSpace(string(bytes.TrimRight(payload, "\x00")))
		case 0x02: // directory
			extDir = cleanExtPath(payload)
		case 0x54: // UNIX timestamp
			if len(payload) >= 4 {
				ts := binary.LittleEndian.Uint32(payload[0:4])
				if ts > 0 {
					extTime = time.Unix(int64(ts), 0).UTC()
				}
			}
		}
		extBytes += nextSize
		pos += nextSize
		nextSize = int64(binary.LittleEndian.Uint16(buf[nextSize-2:]))
	}
	return extBytes, extFile, extDir, extTime, nil
}

func parseMembers(r io.ReaderAt, size int64) ([]lhaMember, error) {
	var members []lhaMember
	var off int64

	for off < size {
		var peek [26]byte
		rem := size - off
		if rem == 0 {
			break
		}
		if rem == 1 {
			if _, err := r.ReadAt(peek[:1], off); err != nil {
				break
			}
			if peek[0] == 0 {
				break
			}
			return nil, fmt.Errorf("lhark: trailing byte 0x%02x at offset %d", peek[0], off)
		}
		toRead := int64(len(peek))
		if rem < toRead {
			toRead = rem
		}
		if _, err := r.ReadAt(peek[:toRead], off); err != nil {
			return nil, err
		}

		// Standard LHA archive terminator is a single 0x00 byte (or 0x00 0x00 for level 2).
		if peek[0] == 0 {
			if len(members) == 0 {
				return nil, fmt.Errorf("lhark: empty archive")
			}
			break
		}
		if toRead < 22 {
			return nil, fmt.Errorf("lhark: truncated header at offset %d", off)
		}

		method := string(peek[2:7])
		if !isSupportedMethod(method) {
			return nil, fmt.Errorf("lhark: unsupported method %q at offset %d", method, off)
		}

		level := peek[20]
		switch level {
		case 0, 1:
			hdrSize := int64(peek[0])
			wantSum := peek[1]
			if hdrSize < 22 || off+2+hdrSize > size {
				return nil, fmt.Errorf("lhark: invalid level-%d header size %d at offset %d", level, hdrSize, off)
			}
			hdr := make([]byte, hdrSize)
			if _, err := r.ReadAt(hdr, off+2); err != nil {
				return nil, err
			}
			var sum byte
			for _, b := range hdr {
				sum += b
			}
			if sum != wantSum {
				return nil, fmt.Errorf("lhark: header checksum mismatch at offset %d", off)
			}

			fnLen := int(hdr[19])
			if level == 0 {
				if fnLen == 0 || int64(22+fnLen) > hdrSize {
					return nil, fmt.Errorf("lhark: invalid level-0 filename length %d", fnLen)
				}
			} else {
				if int64(25+fnLen) > hdrSize {
					return nil, fmt.Errorf("lhark: invalid level-1 filename length %d", fnLen)
				}
			}

			fnBytes := hdr[20 : 20+fnLen]
			if !isPrintableASCII(fnBytes) {
				return nil, fmt.Errorf("lhark: non-printable filename at offset %d", off)
			}

			// Reject CAR headers (CAR stores 0x00 0x00 trailer at hdr[23+hdr[13]..24+hdr[13]]
			// and does not use LHA level-0/1 DOS date/time layout).
			if level == 0 && int64(22+fnLen) != hdrSize && int64(23+fnLen) != hdrSize && int64(24+fnLen) != hdrSize {
				// Level 0 headers only carry optional OS ID (+1) or OS ID + extra (+2).
				if int64(25+int(hdr[13])) == hdrSize && hdr[13] > 0 && hdr[23+int(hdr[13])] == 0 && hdr[24+int(hdr[13])] == 0 {
					return nil, fmt.Errorf("lhark: CAR header layout detected")
				}
			}

			skipSize := int64(binary.LittleEndian.Uint32(hdr[5:9]))
			origSize := int64(binary.LittleEndian.Uint32(hdr[9:13]))
			dosTime := binary.LittleEndian.Uint16(hdr[13:15])
			dosDate := binary.LittleEndian.Uint16(hdr[15:17])
			crcVal := binary.LittleEndian.Uint16(hdr[20+fnLen : 22+fnLen])

			var osID byte
			if 22+fnLen < len(hdr) {
				osID = hdr[22+fnLen]
			}
			modTime := archtime.FromDOSParts(dosDate, dosTime)
			name := strings.ReplaceAll(string(fnBytes), "\\", "/")

			dataOff := off + 2 + hdrSize
			packedSize := skipSize

			if level == 1 {
				nextExt := binary.LittleEndian.Uint16(hdr[hdrSize-2 : hdrSize])
				extLen, extFile, extDir, extTime, err := parseExtendedHeaders(r, size, dataOff, nextExt, size)
				if err != nil {
					return nil, err
				}
				if extLen > skipSize {
					return nil, fmt.Errorf("lhark: extended headers exceed skip size at offset %d", off)
				}
				dataOff += extLen
				packedSize = skipSize - extLen
				if extFile != "" {
					name = extFile
				}
				if extDir != "" {
					if name != "" {
						name = extDir + "/" + name
					} else {
						name = extDir
					}
				}
				if !extTime.IsZero() {
					modTime = extTime
				}
			}

			name = strings.Trim(name, "/")
			if name == "" {
				return nil, fmt.Errorf("lhark: empty filename at offset %d", off)
			}
			if dataOff+packedSize > size {
				return nil, fmt.Errorf("lhark: member %q exceeds archive bounds", name)
			}

			members = append(members, lhaMember{
				name:       name,
				method:     method,
				packedSize: packedSize,
				origSize:   origSize,
				modTime:    modTime,
				crc16:      crcVal,
				osID:       osID,
				level:      level,
				isDir:      method == "-lhd-",
				dataOffset: dataOff,
			})
			off = dataOff + packedSize

		case 2:
			if toRead < 26 {
				return nil, fmt.Errorf("lhark: truncated level-2 header at offset %d", off)
			}
			totalHdrSize := int64(binary.LittleEndian.Uint16(peek[0:2]))
			if totalHdrSize < 26 || off+totalHdrSize > size {
				return nil, fmt.Errorf("lhark: invalid level-2 header size %d at offset %d", totalHdrSize, off)
			}
			packedSize := int64(binary.LittleEndian.Uint32(peek[7:11]))
			origSize := int64(binary.LittleEndian.Uint32(peek[11:15]))
			unixTS := binary.LittleEndian.Uint32(peek[15:19])
			crcVal := binary.LittleEndian.Uint16(peek[21:23])
			osID := peek[23]
			nextExt := binary.LittleEndian.Uint16(peek[24:26])

			var modTime time.Time
			if unixTS > 0 {
				modTime = time.Unix(int64(unixTS), 0).UTC()
			}
			_, extFile, extDir, extTime, err := parseExtendedHeaders(r, size, off+26, nextExt, off+totalHdrSize)
			if err != nil {
				return nil, err
			}
			if !extTime.IsZero() {
				modTime = extTime
			}
			name := extFile
			if extDir != "" {
				if name != "" {
					name = extDir + "/" + name
				} else {
					name = extDir
				}
			}
			name = strings.Trim(name, "/")
			if name == "" {
				return nil, fmt.Errorf("lhark: empty level-2 filename at offset %d", off)
			}
			dataOff := off + totalHdrSize
			if dataOff+packedSize > size {
				return nil, fmt.Errorf("lhark: member %q exceeds archive bounds", name)
			}
			members = append(members, lhaMember{
				name:       name,
				method:     method,
				packedSize: packedSize,
				origSize:   origSize,
				modTime:    modTime,
				crc16:      crcVal,
				osID:       osID,
				level:      2,
				isDir:      method == "-lhd-",
				dataOffset: dataOff,
			})
			off = dataOff + packedSize

		default:
			return nil, fmt.Errorf("lhark: unsupported LHA header level %d at offset %d", level, off)
		}
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("lhark: no members found")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 24 {
		return format.ProbeResult{}
	}
	members, err := parseMembers(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	variant := "LHA"
	for _, m := range members {
		if m.osID == ' ' || m.method == "-lh7-" {
			variant = "LHARK"
			break
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseMembers(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.packedSize,
			ModTime:        m.modTime,
			IsDir:          m.isDir,
			Method:         m.method,
			CRC:            uint32(m.crc16),
			HasCRC:         !m.isDir,
		}
	}
	return out, nil
}

func decodeVariant(r io.ReaderAt, m lhaMember, variant lzhuf.LH5Variant) ([]byte, error) {
	sr := io.NewSectionReader(r, m.dataOffset, m.packedSize)
	var out bytes.Buffer
	if m.origSize > 0 && m.origSize <= 1<<20 {
		out.Grow(int(m.origSize))
	}
	if err := lzhuf.DecodeLH5x(sr, &out, m.origSize, variant, 0x20, false); err != nil {
		return nil, err
	}
	raw := out.Bytes()
	if int64(len(raw)) != m.origSize {
		return nil, fmt.Errorf("size mismatch (got %d, want %d)", len(raw), m.origSize)
	}
	if got := crc16.ChecksumARC(raw); got != m.crc16 {
		return nil, fmt.Errorf("CRC-16 mismatch (expected %04X, got %04X)", m.crc16, got)
	}
	return raw, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseMembers(r, size)
	if err != nil {
		return err
	}

	for _, m := range members {
		if m.isDir {
			entry := format.Entry{
				Name:    m.name,
				ModTime: m.modTime,
				IsDir:   true,
				Method:  m.method,
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}

		var raw []byte
		method := m.method

		switch m.method {
		case "-lh0-":
			sr := io.NewSectionReader(r, m.dataOffset, m.packedSize)
			raw = make([]byte, m.packedSize)
			if _, err := io.ReadFull(sr, raw); err != nil {
				return fmt.Errorf("lhark: read %q: %w", m.name, err)
			}
			if int64(len(raw)) != m.origSize {
				return fmt.Errorf("lhark: stored size mismatch for %q (%d != %d)", m.name, len(raw), m.origSize)
			}
			if got := crc16.ChecksumARC(raw); got != m.crc16 {
				return fmt.Errorf("lhark: CRC-16 mismatch for %q (expected %04X, got %04X)", m.name, m.crc16, got)
			}
		case "-lh4-":
			raw, err = decodeVariant(r, m, lzhuf.VariantLH4)
		case "-lh5-":
			raw, err = decodeVariant(r, m, lzhuf.VariantLH5)
		case "-lh6-":
			raw, err = decodeVariant(r, m, lzhuf.VariantLH6)
		case "-lh7-":
			// Autodetect LHARK's custom 64 KiB -lh7- vs standard LHA -lh7- via CRC-16 verification.
			preferLHARK := m.osID == ' ' || m.level <= 1
			if preferLHARK {
				raw, err = decodeVariant(r, m, lzhuf.VariantLHARK)
				if err == nil {
					method = "LHARK (-lh7-)"
				} else {
					if stdRaw, stdErr := decodeVariant(r, m, lzhuf.VariantLH7); stdErr == nil {
						raw = stdRaw
						err = nil
					}
				}
			} else {
				raw, err = decodeVariant(r, m, lzhuf.VariantLH7)
				if err != nil {
					if lkRaw, lkErr := decodeVariant(r, m, lzhuf.VariantLHARK); lkErr == nil {
						raw = lkRaw
						err = nil
						method = "LHARK (-lh7-)"
					}
				}
			}
		default:
			return fmt.Errorf("lhark: unsupported method %q for %q", m.method, m.name)
		}
		if err != nil {
			return fmt.Errorf("lhark: decompress %q (%s): %w", m.name, m.method, err)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(raw)),
			CompressedSize: m.packedSize,
			ModTime:        m.modTime,
			Method:         method,
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
