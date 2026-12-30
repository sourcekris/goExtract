// Package tc implements extraction for TRS-80 "The Compressor" (.ARC/.TC)
// archives by John Lauro, supporting Store (method 0) and TC-RLE (method 1).
package tc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	memberHdrLen = 19
	maxMembers   = 255
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for TRS-80 "The Compressor" archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "tc" }
func (f *Format) Name() string         { return "TRS-80 The Compressor" }
func (f *Format) Extensions() []string { return []string{"arc", "tc"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	method  byte
	dataPos int64
	compLen int64
}

func decodeRLE(src []byte, maxOut int64) ([]byte, error) {
	if len(src) == 0 {
		return nil, nil
	}
	if maxOut <= 0 {
		maxOut = archiveutil.DefaultMaxMemberBytes
	}
	esc := src[0]
	pos := 1
	var out bytes.Buffer
	out.Grow(len(src))

	for pos < len(src) {
		b0 := src[pos]
		pos++
		if b0 != esc {
			if int64(out.Len())+1 > maxOut {
				return nil, fmt.Errorf("tc: decompressed size exceeds limit")
			}
			out.WriteByte(b0)
			continue
		}
		if pos >= len(src) {
			return nil, fmt.Errorf("tc: truncated RLE escape sequence")
		}
		b1 := src[pos]
		pos++
		var count int
		var val byte
		switch {
		case b1 == 0:
			count = 1
			val = esc
		case b1 == 1:
			if pos+2 > len(src) {
				return nil, fmt.Errorf("tc: truncated medium RLE run")
			}
			count = 256 + int(src[pos])
			val = src[pos+1]
			pos += 2
		case b1 == 2:
			if pos+3 > len(src) {
				return nil, fmt.Errorf("tc: truncated large RLE run")
			}
			count = 512 + int(binary.BigEndian.Uint16(src[pos:pos+2]))
			val = src[pos+2]
			pos += 3
		case b1 > 3:
			if pos >= len(src) {
				return nil, fmt.Errorf("tc: truncated small RLE run")
			}
			count = int(b1)
			val = src[pos]
			pos++
		default:
			return nil, fmt.Errorf("tc: invalid RLE control code 3")
		}
		if int64(out.Len())+int64(count) > maxOut {
			return nil, fmt.Errorf("tc: decompressed size exceeds limit")
		}
		for i := 0; i < count; i++ {
			out.WriteByte(val)
		}
	}
	return out.Bytes(), nil
}

func parseArchive(r io.ReaderAt, size int64, verifyRLE bool) ([]member, error) {
	if size < memberHdrLen+1 {
		return nil, fmt.Errorf("tc: archive too short")
	}
	var members []member
	seen := make(map[string]int)
	var pos int64
	seq := 0

	for {
		if pos >= size {
			return nil, fmt.Errorf("tc: missing end-of-archive marker")
		}
		var b [1]byte
		if _, err := r.ReadAt(b[:], pos); err != nil {
			return nil, err
		}
		if b[0] == 0 {
			break
		}
		if b[0] == 0xff && len(members) > 0 {
			// Some TRS-80 TC archives terminate with 0xFF/0x00 floppy-sector fill.
			rem := size - pos
			if rem <= 65536 {
				tail, err := archiveutil.ReadSlice(r, size, pos, rem)
				if err != nil {
					return nil, err
				}
				allFill := true
				for _, tb := range tail {
					if tb != 0xff && tb != 0x00 {
						allFill = false
						break
					}
				}
				if allFill {
					break
				}
			}
		}
		seq++
		if seq > maxMembers || int(b[0]) != seq {
			return nil, fmt.Errorf("tc: unexpected sequence number %d (want %d) at %d", b[0], seq, pos)
		}
		if pos+memberHdrLen > size {
			return nil, fmt.Errorf("tc: truncated member header at %d", pos)
		}
		var hdr [memberHdrLen]byte
		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, err
		}

		// Validate 8+3 printable ASCII filename.
		if hdr[1] <= 0x20 || hdr[1] > 0x7e {
			return nil, fmt.Errorf("tc: invalid filename start byte 0x%02x", hdr[1])
		}
		for i := 1; i < 12; i++ {
			if hdr[i] < 0x20 || hdr[i] > 0x7e {
				return nil, fmt.Errorf("tc: non-printable filename byte 0x%02x", hdr[i])
			}
		}
		aflag := hdr[13]
		if aflag != 0x00 && aflag != 0xff {
			return nil, fmt.Errorf("tc: invalid ascii flag 0x%02x", aflag)
		}
		ver := hdr[14]
		if ver != 1 {
			return nil, fmt.Errorf("tc: unsupported format version %d", ver)
		}
		compLen := (int64(hdr[15]) << 16) | (int64(hdr[16]) << 8) | int64(hdr[17])
		method := hdr[18]
		if method > 1 {
			return nil, fmt.Errorf("tc: unsupported compression method %d", method)
		}

		base := strings.TrimRight(string(hdr[1:9]), " ")
		ext := strings.TrimRight(string(hdr[9:12]), " ")
		rawName := base
		if ext != "" {
			rawName = base + "." + ext
		}
		name, err := archiveutil.CleanName([]byte(rawName))
		if err != nil || name == "" {
			return nil, fmt.Errorf("tc: invalid filename %q", rawName)
		}
		if n := seen[name]; n > 0 {
			name = fmt.Sprintf("%s_%d", name, n)
		}
		seen[name]++

		dataPos := pos + memberHdrLen
		if compLen < 0 || dataPos+compLen >= size {
			return nil, fmt.Errorf("tc: member %q exceeds archive bounds", name)
		}
		if verifyRLE && method == 1 && len(members) == 0 && compLen <= 4<<20 {
			comp, err := archiveutil.ReadSlice(r, size, dataPos, compLen)
			if err != nil {
				return nil, err
			}
			if _, err := decodeRLE(comp, 16<<20); err != nil {
				return nil, err
			}
		}
		members = append(members, member{
			name:    name,
			method:  method,
			dataPos: dataPos,
			compLen: compLen,
		})
		pos = dataPos + compLen
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("tc: empty archive")
	}
	return members, nil
}

func methodName(m byte) string {
	if m == 0 {
		return "Store"
	}
	return "TC-RLE"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size, true); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size, false)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		origLen := m.compLen
		if m.method == 1 {
			comp, err := archiveutil.ReadSlice(r, size, m.dataPos, m.compLen)
			if err != nil {
				return nil, err
			}
			dec, err := decodeRLE(comp, 0)
			if err != nil {
				return nil, fmt.Errorf("tc: %s: %w", m.name, err)
			}
			origLen = int64(len(dec))
		}
		out[i] = format.Entry{
			Name:           m.name,
			Size:           origLen,
			CompressedSize: m.compLen,
			Method:         methodName(m.method),
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size, false)
	if err != nil {
		return err
	}
	for _, m := range members {
		comp, err := archiveutil.ReadSlice(r, size, m.dataPos, m.compLen)
		if err != nil {
			return fmt.Errorf("tc: %s: %w", m.name, err)
		}
		raw := comp
		if m.method == 1 {
			raw, err = decodeRLE(comp, 0)
			if err != nil {
				return fmt.Errorf("tc: %s: %w", m.name, err)
			}
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(len(raw)),
			CompressedSize: m.compLen,
			Method:         methodName(m.method),
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
