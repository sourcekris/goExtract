package lzhuf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

// Member describes a parsed LHA-family archive member (used by LArc, SAR, PUT, PMarc, LHARK/LHA).
type Member struct {
	Method      string
	Name        string
	PackedSize  int64
	OrigSize    int64
	ModTime     time.Time
	CRC16       uint16
	HasCRC      bool
	OSID        byte
	IsDir       bool
	DataOffset  int64
	HeaderLevel uint8
}

func isValidFilenameBytes(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// replacePathSeps converts DOS backslashes to forward slashes without splitting
// Shift-JIS double-byte characters whose second byte is 0x5C ('\').
func replacePathSeps(raw []byte) string {
	if utf8.Valid(raw) {
		return strings.ReplaceAll(string(raw), "\\", "/")
	}
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if ((b >= 0x81 && b <= 0x9f) || (b >= 0xe0 && b <= 0xfc)) && i+1 < len(raw) {
			b2 := raw[i+1]
			if b2 >= 0x40 && b2 <= 0xfc && b2 != 0x7f {
				out = append(out, b, b2)
				i++
				continue
			}
		}
		if b == '\\' {
			out = append(out, '/')
		} else {
			out = append(out, b)
		}
	}
	return string(out)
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
			return 0, "", "", time.Time{}, fmt.Errorf("lha: invalid extended header size %d at offset %d", nextSize, pos)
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

func parseExtendedHeaders32(r io.ReaderAt, size int64, startOff int64, firstSize uint32, maxEnd int64) (extBytes int64, extFile, extDir string, extTime time.Time, err error) {
	pos := startOff
	nextSize := int64(firstSize)
	for nextSize > 0 {
		if nextSize < 5 || pos+nextSize > maxEnd || pos+nextSize > size {
			return 0, "", "", time.Time{}, fmt.Errorf("lha: invalid level-3 extended header size %d at offset %d", nextSize, pos)
		}
		buf := make([]byte, nextSize)
		if _, err := r.ReadAt(buf, pos); err != nil {
			return 0, "", "", time.Time{}, err
		}
		extType := buf[0]
		payload := buf[1 : nextSize-4]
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
		nextSize = int64(binary.LittleEndian.Uint32(buf[nextSize-4:]))
	}
	return extBytes, extFile, extDir, extTime, nil
}

// ParseLHAMembers parses LHA-family level-0, level-1, level-2, and level-3
// member headers whose 5-byte method IDs are accepted by acceptMethod.
func ParseLHAMembers(r io.ReaderAt, size int64, acceptMethod func(string) bool) ([]Member, error) {
	var members []Member
	var off int64

	for off < size {
		var peek [26]byte
		rem := size - off
		if rem == 1 {
			if _, err := r.ReadAt(peek[:1], off); err != nil {
				break
			}
			if peek[0] == 0 {
				break
			}
			return nil, fmt.Errorf("lha: trailing byte 0x%02x at offset %d", peek[0], off)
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
			break
		}
		if toRead < 22 {
			return nil, fmt.Errorf("lha: truncated header at offset %d", off)
		}

		method := string(peek[2:7])
		if acceptMethod != nil && !acceptMethod(method) {
			return nil, fmt.Errorf("lha: unexpected method %q at offset %d", method, off)
		}

		hlev := peek[20]
		switch hlev {
		case 0, 1:
			hdrSize := int64(peek[0])
			wantSum := peek[1]
			if hdrSize < 20 || off+2+hdrSize > size {
				return nil, fmt.Errorf("lha: invalid level-%d header size %d at offset %d", hlev, hdrSize, off)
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
				return nil, fmt.Errorf("lha: header checksum mismatch at offset %d (got 0x%02x, want 0x%02x)", off, sum, wantSum)
			}

			fnLen := int(hdr[19])
			if hlev == 0 {
				if (fnLen == 0 && method != "-lhd-") || int64(20+fnLen) > hdrSize {
					return nil, fmt.Errorf("lha: invalid level-0 filename length %d", fnLen)
				}
			} else {
				if int64(25+fnLen) > hdrSize {
					return nil, fmt.Errorf("lha: invalid level-1 filename length %d", fnLen)
				}
			}

			// Amiga/MorphOS LhA stores a NUL-separated file comment inside the
			// filename field (filename\x00comment), so stop at the first NUL byte.
			fnBytes := hdr[20 : 20+fnLen]
			if nul := bytes.IndexByte(fnBytes, 0); nul >= 0 {
				fnBytes = fnBytes[:nul]
			}
			if !isValidFilenameBytes(fnBytes) {
				return nil, fmt.Errorf("lha: non-printable filename at offset %d", off)
			}

			// Reject CAR headers (CAR stores 0x00 0x00 trailer at hdr[23+hdr[13]..24+hdr[13]]
			// and does not use LHA level-0/1 DOS date/time layout).
			if hlev == 0 && int64(20+fnLen) != hdrSize && int64(22+fnLen) != hdrSize && int64(23+fnLen) != hdrSize && int64(24+fnLen) != hdrSize {
				if int64(25+int(hdr[13])) == hdrSize && hdr[13] > 0 && hdr[23+int(hdr[13])] == 0 && hdr[24+int(hdr[13])] == 0 {
					return nil, fmt.Errorf("lha: CAR header layout detected")
				}
			}

			packed := int64(binary.LittleEndian.Uint32(hdr[5:9]))
			orig := int64(binary.LittleEndian.Uint32(hdr[9:13]))
			dosTime := binary.LittleEndian.Uint16(hdr[13:15])
			dosDate := binary.LittleEndian.Uint16(hdr[15:17])
			modTime := archtime.FromDOSParts(dosDate, dosTime)

			var crcVal uint16
			hasCRC := false
			if 20+fnLen+2 <= len(hdr) {
				crcVal = binary.LittleEndian.Uint16(hdr[20+fnLen : 22+fnLen])
				hasCRC = true
			}
			var osID byte
			if 22+fnLen < len(hdr) {
				osID = hdr[22+fnLen]
			}

			name := replacePathSeps(fnBytes)
			dataOff := off + 2 + hdrSize

			if hlev == 1 {
				nextExt := binary.LittleEndian.Uint16(hdr[hdrSize-2 : hdrSize])
				extLen, extFile, extDir, extTime, err := parseExtendedHeaders(r, size, dataOff, nextExt, size)
				if err != nil {
					return nil, err
				}
				if extLen > packed {
					return nil, fmt.Errorf("lha: extended headers exceed skip size at offset %d", off)
				}
				dataOff += extLen
				packed -= extLen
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

			name = finalizeMemberName(name)
			if dataOff+packed > size {
				return nil, fmt.Errorf("lha: entry %q data exceeds archive bounds", name)
			}
			if name == "" {
				// OSK and Unix LHa 1.14i emit level-0 -lhd- headers with an empty
				// filename for the root directory; skip them cleanly.
				if hlev == 0 && method == "-lhd-" && packed == 0 {
					off = dataOff
					continue
				}
				return nil, fmt.Errorf("lha: empty filename at offset %d", off)
			}

			isDir := method == "-lhd-" || (hdr[17]&0x10) != 0
			members = append(members, Member{
				Method:      method,
				Name:        name,
				PackedSize:  packed,
				OrigSize:    orig,
				ModTime:     modTime,
				CRC16:       crcVal,
				HasCRC:      hasCRC && !isDir,
				OSID:        osID,
				IsDir:       isDir,
				DataOffset:  dataOff,
				HeaderLevel: hlev,
			})
			off = dataOff + packed

		case 2:
			if toRead < 26 {
				return nil, fmt.Errorf("lha: truncated level-2 header at offset %d", off)
			}
			totalHdrSize := int64(binary.LittleEndian.Uint16(peek[0:2]))
			osID := peek[23]
			// OS-9/68k LHa 2.01 writes the remainder length (excluding the 2-byte
			// header-size field itself), making totalHdrSize 2 bytes too short.
			if osID == 'K' {
				totalHdrSize += 2
			}
			if totalHdrSize < 26 || off+totalHdrSize > size {
				return nil, fmt.Errorf("lha: invalid level-2 header size %d at offset %d", totalHdrSize, off)
			}
			packed := int64(binary.LittleEndian.Uint32(peek[7:11]))
			orig := int64(binary.LittleEndian.Uint32(peek[11:15]))
			unixTS := binary.LittleEndian.Uint32(peek[15:19])
			crcVal := binary.LittleEndian.Uint16(peek[21:23])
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
			name = finalizeMemberName(name)
			if name == "" {
				return nil, fmt.Errorf("lha: empty level-2 filename at offset %d", off)
			}
			dataOff := off + totalHdrSize
			if dataOff+packed > size {
				return nil, fmt.Errorf("lha: entry %q data exceeds archive bounds", name)
			}

			isDir := method == "-lhd-"
			members = append(members, Member{
				Method:      method,
				Name:        name,
				PackedSize:  packed,
				OrigSize:    orig,
				ModTime:     modTime,
				CRC16:       crcVal,
				HasCRC:      !isDir,
				OSID:        osID,
				IsDir:       isDir,
				DataOffset:  dataOff,
				HeaderLevel: 2,
			})
			off = dataOff + packed

		case 3:
			if off+32 > size {
				return nil, fmt.Errorf("lha: truncated level-3 header at offset %d", off)
			}
			var base [32]byte
			if _, err := r.ReadAt(base[:], off); err != nil {
				return nil, err
			}
			if wordSize := binary.LittleEndian.Uint16(base[0:2]); wordSize != 4 {
				return nil, fmt.Errorf("lha: unsupported level-3 word size %d at offset %d", wordSize, off)
			}
			packed := int64(binary.LittleEndian.Uint32(base[7:11]))
			orig := int64(binary.LittleEndian.Uint32(base[11:15]))
			unixTS := binary.LittleEndian.Uint32(base[15:19])
			crcVal := binary.LittleEndian.Uint16(base[21:23])
			osID := base[23]
			totalHdrSize := int64(binary.LittleEndian.Uint32(base[24:28]))
			firstExt := binary.LittleEndian.Uint32(base[28:32])
			if totalHdrSize < 32 || totalHdrSize > 1<<20 || off+totalHdrSize > size {
				return nil, fmt.Errorf("lha: invalid level-3 header size %d at offset %d", totalHdrSize, off)
			}

			var modTime time.Time
			if unixTS > 0 {
				modTime = time.Unix(int64(unixTS), 0).UTC()
			}
			_, extFile, extDir, extTime, err := parseExtendedHeaders32(r, size, off+32, firstExt, off+totalHdrSize)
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
			name = finalizeMemberName(name)
			if name == "" {
				return nil, fmt.Errorf("lha: empty level-3 filename at offset %d", off)
			}
			dataOff := off + totalHdrSize
			if dataOff+packed > size {
				return nil, fmt.Errorf("lha: entry %q data exceeds archive bounds", name)
			}

			isDir := method == "-lhd-"
			members = append(members, Member{
				Method:      method,
				Name:        name,
				PackedSize:  packed,
				OrigSize:    orig,
				ModTime:     modTime,
				CRC16:       crcVal,
				HasCRC:      !isDir,
				OSID:        osID,
				IsDir:       isDir,
				DataOffset:  dataOff,
				HeaderLevel: 3,
			})
			off = dataOff + packed

		default:
			return nil, fmt.Errorf("lha: unsupported header level %d at offset %d", hlev, off)
		}
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("lha: no members found")
	}
	return members, nil
}

func finalizeMemberName(name string) string {
	name = replacePathSeps([]byte(name))
	// Strip Atari/DOS drive prefixes (e.g. "C:/DIR/FILE" in Atari AFX) safely.
	if len(name) >= 2 && name[1] == ':' && ((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z')) {
		name = name[2:]
	}
	name = strings.Trim(name, "/")
	// Clean trailing dot from DOS empty-extension names (e.g. "0." in SAR).
	if strings.HasSuffix(name, ".") && !strings.HasSuffix(name, "..") {
		name = strings.TrimSuffix(name, ".")
	}
	return name
}

// MembersToEntries converts parsed LHA-family members to standard format.Entry values.
func MembersToEntries(members []Member) []format.Entry {
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.Name,
			Size:           m.OrigSize,
			CompressedSize: m.PackedSize,
			ModTime:        m.ModTime,
			IsDir:          m.IsDir,
			Method:         strings.TrimSpace(m.Method),
			CRC:            uint32(m.CRC16),
			HasCRC:         m.HasCRC && !m.IsDir,
		}
	}
	return out
}

// ProbeArchive probes a standard LHA-header-based archive format.
func ProbeArchive(r io.ReaderAt, size int64, acceptMethod func(string) bool) format.ProbeResult {
	if size < 22 {
		return format.ProbeResult{}
	}
	if _, err := ParseLHAMembers(r, size, acceptMethod); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

// ListArchive lists entries in an LHA-header-based archive format.
func ListArchive(r io.ReaderAt, size int64, acceptMethod func(string) bool) ([]format.Entry, error) {
	members, err := ParseLHAMembers(r, size, acceptMethod)
	if err != nil {
		return nil, err
	}
	return MembersToEntries(members), nil
}

// ExtractArchive parses and extracts all members of an LHA-header-based archive.
func ExtractArchive(r io.ReaderAt, size int64, sink format.EntrySink, acceptMethod func(string) bool) error {
	members, err := ParseLHAMembers(r, size, acceptMethod)
	if err != nil {
		return err
	}
	for _, m := range members {
		if err := ExtractMember(r, m, sink); err != nil {
			return err
		}
	}
	return nil
}

// ExtractMember decodes a single LHA-family member and verifies its size and CRC-16/ARC.
func ExtractMember(r io.ReaderAt, m Member, sink format.EntrySink) error {
	if m.IsDir {
		return sink.WriteEntry(format.Entry{
			Name:    m.Name,
			ModTime: m.ModTime,
			IsDir:   true,
			Method:  strings.TrimSpace(m.Method),
		}, nil)
	}

	initCap, err := archiveutil.CheckOutputSize(m.OrigSize, 0)
	if err != nil {
		return fmt.Errorf("lha: %q: %w", m.Name, err)
	}

	sr := io.NewSectionReader(r, m.DataOffset, m.PackedSize)
	var out bytes.Buffer
	if initCap > 0 {
		out.Grow(initCap)
	}

	switch m.Method {
	case "-lh0-", "-lz4-", "-lZ0-", " LH0 ", "-pm0-":
		if m.PackedSize != m.OrigSize {
			return fmt.Errorf("lha: stored size mismatch for %q (%d != %d)", m.Name, m.PackedSize, m.OrigSize)
		}
		if _, err := io.Copy(&out, sr); err != nil {
			return err
		}
	case "-lzs-":
		if err := DecodeLZS(sr, &out, m.OrigSize); err != nil {
			return err
		}
	case "-lz5-":
		if err := DecodeLZ5(sr, &out, m.OrigSize); err != nil {
			return err
		}
	case "-afx-":
		comp, err := io.ReadAll(sr)
		if err != nil {
			return err
		}
		br := bytes.NewReader(comp)
		if err := DecodeAFX(br, &out, m.OrigSize); err != nil {
			return err
		}
		consumed := int64(len(comp)) - int64(br.Len())
		if m.PackedSize > 2 && consumed < m.PackedSize-2 {
			return fmt.Errorf("lha: truncated/corrupt -afx- stream for %q (consumed %d of %d bytes)", m.Name, consumed, m.PackedSize)
		}
	case "-lh1-", "-lZ1-":
		if err := DecodeLH1(sr, &out, m.OrigSize); err != nil {
			return err
		}
	case "-lh2-":
		if err := DecodeLH2(sr, &out, m.OrigSize); err != nil {
			return err
		}
	case "-lh3-":
		if err := DecodeLH3(sr, &out, m.OrigSize); err != nil {
			return err
		}
	case "-lh4-":
		if err := DecodeLH5x(sr, &out, m.OrigSize, VariantLH4, 0x20, false); err != nil {
			return err
		}
	case "-lh5-", "-lZ5-", " LH5 ":
		if err := DecodeLH5x(sr, &out, m.OrigSize, VariantLH5, 0x20, false); err != nil {
			return err
		}
	case "-lh6-":
		if err := DecodeLH5x(sr, &out, m.OrigSize, VariantLH6, 0x20, false); err != nil {
			return err
		}
	case "-lh7-":
		if err := DecodeLH5x(sr, &out, m.OrigSize, VariantLH7, 0x20, false); err != nil {
			return err
		}
	case "-lhx-":
		if err := DecodeLH5x(sr, &out, m.OrigSize, VariantLHX, 0x20, false); err != nil {
			return err
		}
	default:
		return fmt.Errorf("lha: unsupported compression method %q", m.Method)
	}

	raw := out.Bytes()
	if int64(len(raw)) != m.OrigSize {
		return fmt.Errorf("lha: decoded size mismatch for %q (got %d, want %d)", m.Name, len(raw), m.OrigSize)
	}
	if m.HasCRC && m.Method != "-afx-" {
		// Some Atari ST AFX packers write an incorrect header CRC even when the
		// compressed stream decompresses bit-perfectly; skip hard CRC failure for -afx-.
		if got := crc16.ChecksumARC(raw); got != m.CRC16 {
			return fmt.Errorf("lha: CRC-16 mismatch for %q (expected %04X, got %04X)", m.Name, m.CRC16, got)
		}
	}

	entry := format.Entry{
		Name:           m.Name,
		Size:           int64(len(raw)),
		CompressedSize: m.PackedSize,
		ModTime:        m.ModTime,
		Method:         strings.TrimSpace(m.Method),
		CRC:            uint32(m.CRC16),
		HasCRC:         m.HasCRC,
	}
	return sink.WriteEntry(entry, bytes.NewReader(raw))
}
