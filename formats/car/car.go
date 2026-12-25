package car

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements MylesHi! CAR (.car) LHA-variant archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "car" }
func (f *Format) Name() string         { return "MylesHi! CAR" }
func (f *Format) Extensions() []string { return []string{"car"} }
func (f *Format) Headerless() bool     { return false }

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 28 {
		return format.ProbeResult{}
	}
	if _, err := parseMembers(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseMembers(r io.ReaderAt, size int64) ([]lzhuf.Member, error) {
	var members []lzhuf.Member
	var off int64

	for off < size {
		var lead [2]byte
		if _, err := r.ReadAt(lead[:1], off); err != nil {
			break
		}
		hdrSize := int64(lead[0])
		if hdrSize == 0 {
			break
		}
		if hdrSize < 26 || off+2+hdrSize > size {
			return nil, fmt.Errorf("car: invalid member header size %d at offset %d", hdrSize, off)
		}
		if _, err := r.ReadAt(lead[:], off); err != nil {
			return nil, err
		}
		wantSum := lead[1]

		hdr := make([]byte, hdrSize)
		if _, err := r.ReadAt(hdr, off+2); err != nil {
			return nil, err
		}

		var sum byte
		for _, b := range hdr {
			sum += b
		}
		if sum != wantSum {
			return nil, fmt.Errorf("car: header checksum mismatch at offset %d", off)
		}

		// CAR header layout (hdr starts at off+2):
		//  0..5: method ("-lh0-" or "-lh5-")
		//  5..9: packed size (LE)
		//  9..13: orig size (LE)
		//  13: fnLen
		//  14..14+fnLen: filename
		//  14+fnLen..16+fnLen: CRC-16/ARC (LE)
		//  16+fnLen..18+fnLen: DOS attr (LE)
		//  18+fnLen..20+fnLen: DOS time (LE)
		//  20+fnLen..22+fnLen: DOS date (LE)
		//  22+fnLen..25+fnLen: 3 extra bytes (typically 0x20, 0x00, 0x00)
		method := string(hdr[0:5])
		if method != "-lh0-" && method != "-lh5-" {
			return nil, fmt.Errorf("car: unsupported method %q", method)
		}

		fnLen := int(hdr[13])
		if fnLen == 0 || int64(25+fnLen) != hdrSize {
			return nil, fmt.Errorf("car: unexpected header/filename geometry (hdrSize=%d, fnLen=%d)", hdrSize, fnLen)
		}

		// CAR trailing marker distinguishes CAR headers from standard LHA level-0 headers.
		if hdr[23+fnLen] != 0x00 || hdr[24+fnLen] != 0x00 {
			return nil, fmt.Errorf("car: invalid CAR trailer bytes in header")
		}

		packed := int64(binary.LittleEndian.Uint32(hdr[5:9]))
		orig := int64(binary.LittleEndian.Uint32(hdr[9:13]))

		fnBytes := bytes.TrimRight(hdr[14:14+fnLen], "\x00")
		for _, b := range fnBytes {
			if b < 0x20 || b > 0x7e {
				return nil, fmt.Errorf("car: non-printable filename byte 0x%02x", b)
			}
		}
		name := strings.ReplaceAll(string(fnBytes), "\\", "/")
		if name == "" {
			return nil, fmt.Errorf("car: empty filename")
		}

		crcVal := binary.LittleEndian.Uint16(hdr[14+fnLen : 16+fnLen])
		dosTime := binary.LittleEndian.Uint16(hdr[18+fnLen : 20+fnLen])
		dosDate := binary.LittleEndian.Uint16(hdr[20+fnLen : 22+fnLen])

		dataOff := off + 2 + hdrSize
		if dataOff+packed > size {
			return nil, fmt.Errorf("car: member %q data exceeds archive bounds", name)
		}

		members = append(members, lzhuf.Member{
			Method:     method,
			Name:       name,
			PackedSize: packed,
			OrigSize:   orig,
			ModTime:    archtime.FromDOSParts(dosDate, dosTime),
			CRC16:      crcVal,
			HasCRC:     true,
			DataOffset: dataOff,
		})
		off = dataOff + packed
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("car: no members found")
	}
	return members, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseMembers(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.Name,
			Size:           m.OrigSize,
			CompressedSize: m.PackedSize,
			ModTime:        m.ModTime,
			Method:         m.Method,
			CRC:            uint32(m.CRC16),
			HasCRC:         m.HasCRC,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseMembers(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if err := lzhuf.ExtractMember(r, m, sink); err != nil {
			return err
		}
	}
	return nil
}
