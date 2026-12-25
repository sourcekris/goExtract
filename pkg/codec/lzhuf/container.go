package lzhuf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

// Member describes a parsed LHA-style archive member (used by LArc, SAR, PUT, etc.).
type Member struct {
	Method      string
	Name        string
	PackedSize  int64
	OrigSize    int64
	ModTime     time.Time
	CRC16       uint16
	HasCRC      bool
	DataOffset  int64
	HeaderLevel uint8
}

// ParseLHAMembers parses standard LHA level-0 and level-1 member headers whose
// 5-byte method IDs are accepted by acceptMethod.
func ParseLHAMembers(r io.ReaderAt, size int64, acceptMethod func(string) bool) ([]Member, error) {
	var members []Member
	var off int64

	for off < size {
		var lead [2]byte
		if _, err := r.ReadAt(lead[:1], off); err != nil {
			break
		}
		hdrSize := int64(lead[0])
		if hdrSize == 0 {
			// Standard LHA end-of-archive marker.
			break
		}
		if off+2+hdrSize > size {
			return nil, fmt.Errorf("lha: truncated member header at offset %d", off)
		}
		if _, err := r.ReadAt(lead[:], off); err != nil {
			return nil, err
		}
		wantSum := lead[1]

		hdr := make([]byte, hdrSize)
		if _, err := r.ReadAt(hdr, off+2); err != nil {
			return nil, err
		}
		if len(hdr) < 20 {
			return nil, fmt.Errorf("lha: member header too short (%d bytes)", len(hdr))
		}

		// Verify 8-bit header checksum (level 0 & level 1).
		hlev := hdr[18]
		if hlev > 1 {
			return nil, fmt.Errorf("lha: unsupported header level %d", hlev)
		}
		var sum byte
		for _, b := range hdr {
			sum += b
		}
		if sum != wantSum {
			return nil, fmt.Errorf("lha: header checksum mismatch at offset %d (got 0x%02x, want 0x%02x)", off, sum, wantSum)
		}

		method := string(hdr[0:5])
		if acceptMethod != nil && !acceptMethod(method) {
			return nil, fmt.Errorf("lha: unexpected method %q", method)
		}

		packed := int64(binary.LittleEndian.Uint32(hdr[5:9]))
		orig := int64(binary.LittleEndian.Uint32(hdr[9:13]))
		// LHA stores DOS time in low 16 bits, DOS date in high 16 bits.
		dosTime := binary.LittleEndian.Uint16(hdr[13:15])
		dosDate := binary.LittleEndian.Uint16(hdr[15:17])
		modTime := archtime.FromDOSParts(dosDate, dosTime)

		fnLen := int(hdr[19])
		if 20+fnLen > len(hdr) {
			return nil, fmt.Errorf("lha: filename length %d exceeds header", fnLen)
		}
		name := string(bytes.TrimRight(hdr[20:20+fnLen], "\x00"))
		var crcVal uint16
		hasCRC := false
		if 20+fnLen+2 <= len(hdr) {
			crcVal = binary.LittleEndian.Uint16(hdr[20+fnLen : 22+fnLen])
			hasCRC = true
		}

		dataOff := off + 2 + hdrSize
		if hlev == 1 {
			// Walk chained extended headers; in level-1, packed includes extended header bytes.
			if 20+fnLen+5 > len(hdr) {
				return nil, fmt.Errorf("lha: truncated level-1 header")
			}
			extSize := int64(binary.LittleEndian.Uint16(hdr[len(hdr)-2:]))
			var dirName, extFileName string
			for extSize > 0 {
				if extSize < 3 || dataOff+extSize > size || packed < extSize {
					return nil, fmt.Errorf("lha: invalid extended header size %d", extSize)
				}
				extBuf := make([]byte, extSize)
				if _, err := r.ReadAt(extBuf, dataOff); err != nil {
					return nil, err
				}
				extType := extBuf[0]
				payload := extBuf[1 : len(extBuf)-2]
				switch extType {
				case 0x01:
					extFileName = string(bytes.TrimRight(payload, "\x00"))
				case 0x02:
					dirName = strings.ReplaceAll(string(payload), "\xff", "/")
				}
				dataOff += extSize
				packed -= extSize
				extSize = int64(binary.LittleEndian.Uint16(extBuf[len(extBuf)-2:]))
			}
			if extFileName != "" {
				name = extFileName
			}
			if dirName != "" {
				name = strings.TrimRight(dirName, "/") + "/" + name
			}
		}

		// Clean trailing dot from DOS empty-extension names (e.g. "0." in SAR).
		if strings.HasSuffix(name, ".") && !strings.HasSuffix(name, "..") {
			name = strings.TrimSuffix(name, ".")
		}

		if dataOff+packed > size {
			return nil, fmt.Errorf("lha: entry %q data exceeds archive bounds", name)
		}

		members = append(members, Member{
			Method:      method,
			Name:        name,
			PackedSize:  packed,
			OrigSize:    orig,
			ModTime:     modTime,
			CRC16:       crcVal,
			HasCRC:      hasCRC,
			DataOffset:  dataOff,
			HeaderLevel: hlev,
		})
		off = dataOff + packed
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("lha: no members found")
	}
	return members, nil
}

// ExtractMember decodes a single LHA-family member and verifies its CRC-16/ARC.
func ExtractMember(r io.ReaderAt, m Member, sink format.EntrySink) error {
	sr := io.NewSectionReader(r, m.DataOffset, m.PackedSize)
	var out bytes.Buffer

	switch m.Method {
	case "-lh0-", "-lz4-", "-lZ0-", " LH0 ", "-pm0-":
		if _, err := io.Copy(&out, sr); err != nil {
			return err
		}
	case "-lz5-":
		if err := DecodeLZ5(sr, &out, m.OrigSize); err != nil {
			return err
		}
	case "-lh1-", "-lZ1-":
		if err := DecodeLH1(sr, &out, m.OrigSize); err != nil {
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
	default:
		return fmt.Errorf("lha: unsupported compression method %q", m.Method)
	}

	raw := out.Bytes()
	if m.HasCRC {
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
