// Package red implements extraction for Knowledge Dynamics Corp. RED
// installer archives ("RR\x01\x29") using Store (method 1) and segmented
// LH5 (method 11) with CRC-16/IBM-3740 verification.
package red

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	segTotalSize = 4096
	segDataSize  = 4094
	maxMembers   = 50000
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Knowledge Dynamics RED archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "red" }
func (f *Format) Name() string         { return "Knowledge Dynamics RED Archive" }
func (f *Format) Extensions() []string { return []string{"red"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name      string
	method    uint16
	cmprPos   int64
	cmprLen   int64
	origLen   int64
	crcOrig   uint16
	segNum    uint16
	isLastSeg uint16
	modTime   time.Time
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < 39 {
		return nil, fmt.Errorf("red: archive too short")
	}
	var members []member
	seenNames := make(map[string]int)
	var pos int64

	for pos < size {
		if pos+4 > size {
			return nil, fmt.Errorf("red: truncated member header at %d", pos)
		}
		var lead [4]byte
		if _, err := r.ReadAt(lead[:], pos); err != nil {
			return nil, err
		}
		if lead[0] != 'R' || lead[1] != 'R' || lead[2] != 0x01 {
			return nil, fmt.Errorf("red: invalid member signature at %d", pos)
		}
		hdrSize := int64(lead[3])
		if hdrSize < 39 || pos+hdrSize > size {
			return nil, fmt.Errorf("red: invalid header size %d at %d", hdrSize, pos)
		}
		hdr, err := archiveutil.ReadSlice(r, size, pos, hdrSize)
		if err != nil {
			return nil, err
		}

		wantHdrCRC := binary.BigEndian.Uint16(hdr[hdrSize-2 : hdrSize])
		gotHdrCRC := crc16.ChecksumIBM3740(hdr[2 : hdrSize-2])
		if gotHdrCRC != wantHdrCRC {
			return nil, fmt.Errorf("red: header CRC mismatch at %d (got 0x%04x, want 0x%04x)", pos, gotHdrCRC, wantHdrCRC)
		}

		dosTime := binary.LittleEndian.Uint16(hdr[4:6])
		dosDate := binary.LittleEndian.Uint16(hdr[6:8])
		cmprLen := int64(binary.LittleEndian.Uint32(hdr[8:12]))
		origLen := int64(binary.LittleEndian.Uint32(hdr[12:16]))
		crcOrig := binary.LittleEndian.Uint16(hdr[18:20])
		segNum := binary.LittleEndian.Uint16(hdr[20:22])
		isLastSeg := binary.LittleEndian.Uint16(hdr[22:24])
		method := binary.LittleEndian.Uint16(hdr[24:26])

		rawName := hdr[26:39]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		name, err := archiveutil.CleanName(rawName)
		if err != nil || name == "" {
			name = fmt.Sprintf("member_%04d.bin", len(members))
		}
		if n := seenNames[name]; n > 0 {
			name = fmt.Sprintf("%s_%d", name, n)
		}
		seenNames[name]++

		dataPos := pos + hdrSize
		if cmprLen < 0 || dataPos+cmprLen > size {
			return nil, fmt.Errorf("red: member %q exceeds archive bounds", name)
		}
		members = append(members, member{
			name:      name,
			method:    method,
			cmprPos:   dataPos,
			cmprLen:   cmprLen,
			origLen:   origLen,
			crcOrig:   crcOrig,
			segNum:    segNum,
			isLastSeg: isLastSeg,
			modTime:   archtime.FromDOSParts(dosDate, dosTime),
		})
		if len(members) > maxMembers {
			return nil, fmt.Errorf("red: too many members")
		}
		pos = dataPos + cmprLen
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("red: empty archive")
	}
	return members, nil
}

// desegmentLH5 strips the 2-byte big-endian CRC-16/IBM-3740 suffix appended
// after each 4094-byte chunk of scheme-11 compressed data.
func desegmentLH5(src []byte) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(src))
	pos := 0
	for pos < len(src) {
		rem := len(src) - pos
		if rem >= segTotalSize {
			chunk := src[pos : pos+segDataSize]
			want := binary.BigEndian.Uint16(src[pos+segDataSize : pos+segTotalSize])
			if got := crc16.ChecksumIBM3740(chunk); got != want {
				return nil, fmt.Errorf("segment CRC mismatch (got 0x%04x, want 0x%04x)", got, want)
			}
			out.Write(chunk)
			pos += segTotalSize
		} else {
			if rem > 2 {
				chunk := src[pos : pos+rem-2]
				want := binary.BigEndian.Uint16(src[pos+rem-2 : pos+rem])
				if got := crc16.ChecksumIBM3740(chunk); got != want {
					return nil, fmt.Errorf("final segment CRC mismatch (got 0x%04x, want 0x%04x)", got, want)
				}
				out.Write(chunk)
			}
			pos += rem
		}
	}
	return out.Bytes(), nil
}

func methodName(m uint16) string {
	switch m {
	case 1:
		return "Store"
	case 11:
		return "RED-LH5"
	default:
		return fmt.Sprintf("Method-%d", m)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 39 {
		return format.ProbeResult{}
	}
	var lead [4]byte
	if _, err := r.ReadAt(lead[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if lead[0] != 'R' || lead[1] != 'R' || lead[2] != 0x01 {
		return format.ProbeResult{}
	}
	hdrSize := int64(lead[3])
	if hdrSize < 39 || hdrSize > size {
		return format.ProbeResult{}
	}
	hdr, err := archiveutil.ReadSlice(r, size, 0, hdrSize)
	if err != nil {
		return format.ProbeResult{}
	}
	wantHdrCRC := binary.BigEndian.Uint16(hdr[hdrSize-2 : hdrSize])
	if crc16.ChecksumIBM3740(hdr[2:hdrSize-2]) != wantHdrCRC {
		return format.ProbeResult{}
	}
	method := binary.LittleEndian.Uint16(hdr[24:26])
	if method != 1 && method != 11 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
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
			Method:         methodName(m.method),
			CRC:            uint32(m.crcOrig),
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
		if m.segNum > 1 || m.isLastSeg == 0 {
			return fmt.Errorf("red: %s: split multi-volume fragment (part %d) requires all volumes", m.name, m.segNum)
		}
		if _, err := archiveutil.CheckOutputSize(m.origLen, 0); err != nil {
			return fmt.Errorf("red: %s: %w", m.name, err)
		}
		comp, err := archiveutil.ReadSlice(r, size, m.cmprPos, m.cmprLen)
		if err != nil {
			return fmt.Errorf("red: %s: %w", m.name, err)
		}
		var raw []byte
		switch m.method {
		case 1:
			raw = comp
		case 11:
			lh5Bytes, err := desegmentLH5(comp)
			if err != nil {
				return fmt.Errorf("red: %s: %w", m.name, err)
			}
			var buf bytes.Buffer
			if m.origLen > 0 {
				buf.Grow(int(m.origLen))
			}
			if err := lzhuf.DecodeLH5x(bytes.NewReader(lh5Bytes), &buf, m.origLen, lzhuf.VariantLH5, ' ', false); err != nil {
				return fmt.Errorf("red: %s: lh5 decode: %w", m.name, err)
			}
			raw = buf.Bytes()
		default:
			return fmt.Errorf("red: %s: unsupported compression method %d", m.name, m.method)
		}
		if int64(len(raw)) != m.origLen {
			return fmt.Errorf("red: %s: size mismatch (got %d, want %d)", m.name, len(raw), m.origLen)
		}
		if gotCRC := crc16.ChecksumIBM3740(raw); gotCRC != m.crcOrig {
			return fmt.Errorf("red: %s: CRC-16 mismatch (got 0x%04x, want 0x%04x)", m.name, gotCRC, m.crcOrig)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         methodName(m.method),
			CRC:            uint32(m.crcOrig),
			HasCRC:         true,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
