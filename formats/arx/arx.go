package arx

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

func init() {
	format.Register(&Format{})
}

// Format implements ARX (.arx) LHA-variant archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "arx" }
func (f *Format) Name() string         { return "ARX Archive" }
func (f *Format) Extensions() []string { return []string{"arx"} }
func (f *Format) Headerless() bool     { return false }

type arxMember struct {
	name           string
	uncompressed   bool
	packedSize     int64
	origSize       int64
	modTime        time.Time
	crcLowReported byte
	dataOffset     int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 25 {
		return format.ProbeResult{}
	}
	if _, err := parseMembers(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseMembers(r io.ReaderAt, size int64) ([]arxMember, error) {
	var members []arxMember
	var off int64

	for off < size {
		var lead [2]byte
		if _, err := r.ReadAt(lead[:1], off); err != nil {
			break
		}
		hdrSize := int64(lead[0])
		if hdrSize == 0 {
			// ARX terminates member list with 0x00 (may have trailing slack bytes).
			break
		}
		if hdrSize < 23 || off+2+hdrSize > size {
			return nil, fmt.Errorf("arx: invalid member header size %d at offset %d", hdrSize, off)
		}
		if _, err := r.ReadAt(lead[:], off); err != nil {
			return nil, err
		}

		hdr := make([]byte, hdrSize)
		if _, err := r.ReadAt(hdr, off+2); err != nil {
			return nil, err
		}
		// ARX writes either 0x00 or the standard LHA 8-bit header sum in lead[1].
		if lead[1] != 0x00 {
			var sum byte
			for _, b := range hdr {
				sum += b
			}
			if sum != lead[1] {
				return nil, fmt.Errorf("arx: header checksum mismatch (got 0x%02x, want 0x%02x)", sum, lead[1])
			}
		}

		// ARX header layout (hdr starts at off+2):
		//  0..5: method ("-lh1-")
		//  5: extra byte (0x00, discarded)
		//  6..10: reported packed size (0 => stored uncompressed with length origSize)
		//  10..14: orig size (LE)
		//  14..16: DOS time (LE), 16..18: DOS date (LE)
		//  18: DOS attr, 19: header level (0)
		//  20: fnLen
		//  21..21+fnLen: filename
		//  21+fnLen: low byte of CRC-16/ARC (only valid when compressed)
		if string(hdr[0:5]) != "-lh1-" {
			return nil, fmt.Errorf("arx: unexpected method %q", string(hdr[0:5]))
		}
		if hdr[5] != 0x00 || hdr[19] != 0x00 {
			return nil, fmt.Errorf("arx: invalid ARX header markers")
		}

		fnLen := int(hdr[20])
		if fnLen == 0 || int64(22+fnLen) != hdrSize {
			return nil, fmt.Errorf("arx: unexpected header/filename geometry (hdrSize=%d, fnLen=%d)", hdrSize, fnLen)
		}

		fnBytes := bytes.TrimRight(hdr[21:21+fnLen], "\x00")
		for _, b := range fnBytes {
			if b < 0x20 || b > 0x7e {
				return nil, fmt.Errorf("arx: non-printable filename byte 0x%02x", b)
			}
		}
		name := strings.ReplaceAll(string(fnBytes), "\\", "/")
		if name == "" {
			return nil, fmt.Errorf("arx: empty filename")
		}

		cmprReported := int64(binary.LittleEndian.Uint32(hdr[6:10]))
		orig := int64(binary.LittleEndian.Uint32(hdr[10:14]))
		dosTime := binary.LittleEndian.Uint16(hdr[14:16])
		dosDate := binary.LittleEndian.Uint16(hdr[16:18])
		crcLow := hdr[21+fnLen]

		uncompressed := cmprReported == 0
		packed := cmprReported
		if uncompressed {
			packed = orig
		}

		dataOff := off + 2 + hdrSize
		if dataOff+packed > size {
			return nil, fmt.Errorf("arx: member %q data exceeds archive bounds", name)
		}

		members = append(members, arxMember{
			name:           name,
			uncompressed:   uncompressed,
			packedSize:     packed,
			origSize:       orig,
			modTime:        archtime.FromDOSParts(dosDate, dosTime),
			crcLowReported: crcLow,
			dataOffset:     dataOff,
		})
		off = dataOff + packed
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("arx: no members found")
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
		method := "-lh1-"
		if m.uncompressed {
			method = "Store"
		}
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.packedSize,
			ModTime:        m.modTime,
			Method:         method,
			CRC:            uint32(m.crcLowReported),
			HasCRC:         !m.uncompressed,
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
		initCap, err := archiveutil.CheckOutputSize(m.origSize, 0)
		if err != nil {
			return fmt.Errorf("arx: %q: %w", m.name, err)
		}
		sr := io.NewSectionReader(r, m.dataOffset, m.packedSize)
		var out bytes.Buffer
		if initCap > 0 {
			out.Grow(initCap)
		}
		method := "-lh1-"

		if m.uncompressed {
			method = "Store"
			if _, err := io.Copy(&out, sr); err != nil {
				return fmt.Errorf("arx: copy %q: %w", m.name, err)
			}
		} else {
			if err := lzhuf.DecodeLH1(sr, &out, m.origSize); err != nil {
				return fmt.Errorf("arx: lh1 decode %q: %w", m.name, err)
			}
		}

		raw := out.Bytes()
		if int64(len(raw)) != m.origSize {
			return fmt.Errorf("arx: decoded size mismatch for %q (got %d, want %d)", m.name, len(raw), m.origSize)
		}
		calcCRC := crc16.ChecksumARC(raw)
		if !m.uncompressed && byte(calcCRC&0xff) != m.crcLowReported {
			return fmt.Errorf("arx: CRC-16 low-byte mismatch for %q (expected 0x%02X, got 0x%02X)", m.name, m.crcLowReported, byte(calcCRC&0xff))
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(raw)),
			CompressedSize: m.packedSize,
			ModTime:        m.modTime,
			Method:         method,
			CRC:            uint32(calcCRC),
			HasCRC:         !m.uncompressed,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}

	return nil
}
