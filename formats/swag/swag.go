// Package swag implements extraction for SWAG (SourceWare Archival Group)
// Pascal snippet packet archives (.swg), which use an LHA level-0 derived
// header with 165 bytes of SWAG metadata and -sw0- (Store) / -sw1- (-lh1-)
// compression.
package swag

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	swagMetaLen = 165 // 4B BufCRC + 13B Swag + 41B Subject + 36B Contrib + 71B Keys
	maxMembers  = 50000
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for SWAG Pascal Packet archives (.swg).
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "swag" }
func (f *Format) Name() string         { return "SWAG Pascal Packet" }
func (f *Format) Extensions() []string { return []string{"swg"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	method  string
	cmprPos int64
	cmprLen int64
	origLen int64
	crc16   uint16
	modTime time.Time
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < 26+swagMetaLen {
		return nil, fmt.Errorf("swag: archive too short")
	}
	var members []member
	seenNames := make(map[string]int)
	var pos int64

	for pos < size {
		var lead [2]byte
		if _, err := r.ReadAt(lead[:], pos); err != nil {
			break
		}
		hdrLen := int64(lead[0])
		hdrSum := lead[1]
		if hdrLen == 0 {
			break
		}
		if hdrLen < 22+swagMetaLen || pos+2+hdrLen > size {
			if len(members) > 0 {
				break
			}
			return nil, fmt.Errorf("swag: invalid header size %d at %d", hdrLen, pos)
		}
		hdr := make([]byte, hdrLen)
		if _, err := r.ReadAt(hdr, pos+2); err != nil {
			return nil, err
		}

		// Verify 8-bit additive LHA header checksum.
		var sum byte
		for _, b := range hdr {
			sum += b
		}
		if sum != hdrSum {
			if len(members) > 0 {
				break
			}
			return nil, fmt.Errorf("swag: header checksum mismatch (got 0x%02x, want 0x%02x)", sum, hdrSum)
		}

		method := string(hdr[0:5])
		if method != "-sw0-" && method != "-sw1-" {
			if len(members) > 0 {
				break
			}
			return nil, fmt.Errorf("swag: unsupported method %q", method)
		}

		cmprLen := int64(binary.LittleEndian.Uint32(hdr[5:9]))
		origLen := int64(binary.LittleEndian.Uint32(hdr[9:13]))
		dosTime := binary.LittleEndian.Uint16(hdr[13:15])
		dosDate := binary.LittleEndian.Uint16(hdr[15:17])
		// hdr[17:19] is attr (2B), hdr[19:19+165] is SWAG metadata.
		fnLenPos := 19 + swagMetaLen
		if fnLenPos >= len(hdr) {
			return nil, fmt.Errorf("swag: truncated filename length")
		}
		fnLen := int(hdr[fnLenPos])
		fnStart := fnLenPos + 1
		if fnStart+fnLen+2 > len(hdr) {
			return nil, fmt.Errorf("swag: truncated filename/CRC")
		}
		rawName := string(hdr[fnStart : fnStart+fnLen])
		rawName = strings.TrimSpace(strings.ReplaceAll(rawName, "\\", "/"))
		crcVal := binary.LittleEndian.Uint16(hdr[fnStart+fnLen : fnStart+fnLen+2])

		dataPos := pos + 2 + hdrLen
		if cmprLen < 0 || dataPos+cmprLen > size {
			return nil, fmt.Errorf("swag: member data exceeds archive bounds")
		}

		// Clean and disambiguate names (SWAG packets often reuse "0001.PAS" or empty names).
		name, err := archiveutil.CleanName([]byte(rawName))
		if err != nil || name == "" {
			name = fmt.Sprintf("snippet_%04d.pas", len(members)+1)
		}
		low := strings.ToLower(name)
		if count := seenNames[low]; count > 0 {
			name = fmt.Sprintf("%04d_%s", len(members)+1, name)
		}
		seenNames[low]++

		members = append(members, member{
			name:    name,
			method:  method,
			cmprPos: dataPos,
			cmprLen: cmprLen,
			origLen: origLen,
			crc16:   crcVal,
			modTime: archtime.FromDOSParts(dosDate, dosTime),
		})
		if len(members) > maxMembers {
			return nil, fmt.Errorf("swag: too many members")
		}
		pos = dataPos + cmprLen
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("swag: no members found")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	members, err := parseArchive(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: members[0].method}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         m.method,
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		capHint, err := archiveutil.CheckOutputSize(m.origLen, 0)
		if err != nil {
			return fmt.Errorf("swag: %s: %w", m.name, err)
		}
		var raw []byte
		switch m.method {
		case "-sw0-":
			raw, err = archiveutil.ReadSlice(r, size, m.cmprPos, m.cmprLen)
			if err != nil {
				return fmt.Errorf("swag: %s: %w", m.name, err)
			}
		case "-sw1-":
			sr := io.NewSectionReader(r, m.cmprPos, m.cmprLen)
			var buf bytes.Buffer
			if capHint > 0 {
				buf.Grow(capHint)
			}
			if err := lzhuf.DecodeLH1(sr, &buf, m.origLen); err != nil {
				return fmt.Errorf("swag: %s: %w", m.name, err)
			}
			raw = buf.Bytes()
		default:
			return fmt.Errorf("swag: unsupported method %q", m.method)
		}
		if int64(len(raw)) != m.origLen {
			return fmt.Errorf("swag: %s: size mismatch (got %d, want %d)", m.name, len(raw), m.origLen)
		}
		if gotCRC := crc16.ChecksumARC(raw); gotCRC != m.crc16 {
			return fmt.Errorf("swag: %s: CRC-16 mismatch (got 0x%04x, want 0x%04x)", m.name, gotCRC, m.crc16)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         m.method,
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
