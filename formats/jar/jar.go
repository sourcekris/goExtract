package jar

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	jarHeaderSize = 36  // 0x24 bytes
	jarMemberSize = 124 // 0x7C bytes
	jarVersion    = 3
	jarFlagSolid  = 1
)

var jarMagic = [6]byte{'J', 'A', 'R', 'C', 'S', 0}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Junichi Uekawa's JARCS v0.94 (.jar)
// archives (unrelated to Java JAR or Robert Jung's JAR), supporting distributed
// and solid archives, comments, JunCRC verification, and all 7 codecs
// (Store, Auto, SIXPACK, LZHUF, JUNRLE, JUNRLE-2, JSW003, JSW004A).
type Format struct{}

func (f *Format) ID() string           { return "jar" }
func (f *Format) Name() string         { return "JARCS Archive (JAR)" }
func (f *Format) Extensions() []string { return []string{"jar"} }
func (f *Format) Headerless() bool     { return false }

type jarHeader struct {
	version     uint32
	flags       uint32
	solidMethod int32
	solidCRC    uint32
	hasSolidCRC bool
	commentLen  uint32
	bodyOff     int64
}

type jarMember struct {
	name       string
	method     int32
	compSize   int64
	compCRC    uint32
	hasCompCRC bool
	origCRC    uint32
	hasOrigCRC bool
	dataOff    int64
}

func parseHeader(r io.ReaderAt, size int64) (jarHeader, error) {
	var h jarHeader
	if size < jarHeaderSize {
		return h, fmt.Errorf("jar: archive too small (%d bytes)", size)
	}
	var raw [jarHeaderSize]byte
	if _, err := r.ReadAt(raw[:], 0); err != nil {
		return h, err
	}
	if !bytes.Equal(raw[:6], jarMagic[:]) {
		return h, fmt.Errorf("jar: invalid magic")
	}
	h.version = binary.LittleEndian.Uint32(raw[8:12])
	if h.version != jarVersion {
		return h, fmt.Errorf("jar: unsupported version %d", h.version)
	}
	h.flags = binary.LittleEndian.Uint32(raw[12:16])
	h.solidMethod = int32(binary.LittleEndian.Uint32(raw[16:20]))
	h.solidCRC = binary.LittleEndian.Uint32(raw[24:28])
	h.hasSolidCRC = binary.LittleEndian.Uint32(raw[28:32]) != 0
	h.commentLen = binary.LittleEndian.Uint32(raw[32:36])

	h.bodyOff = int64(jarHeaderSize) + int64(h.commentLen)
	if h.bodyOff > size {
		return h, fmt.Errorf("jar: comment extends past end of archive")
	}
	if h.isSolid() && !isKnownMethod(h.solidMethod) {
		return h, fmt.Errorf("jar: invalid solid method %d", h.solidMethod)
	}
	return h, nil
}

func (h jarHeader) isSolid() bool {
	return (h.flags & jarFlagSolid) != 0
}

func parseMembers(r io.ReaderAt, start, end int64) ([]jarMember, error) {
	pos := start
	var members []jarMember
	var raw [jarMemberSize]byte

	for pos < end {
		if pos+jarMemberSize > end {
			return nil, fmt.Errorf("jar: truncated member header at offset %d", pos)
		}
		if _, err := r.ReadAt(raw[:], pos); err != nil {
			return nil, err
		}
		pos += jarMemberSize

		nul := bytes.IndexByte(raw[:96], 0)
		if nul <= 0 {
			return nil, fmt.Errorf("jar: invalid or empty member filename at offset %d", pos-jarMemberSize)
		}
		name := string(raw[:nul])
		method := int32(binary.LittleEndian.Uint32(raw[96:100]))
		if !isKnownMethod(method) {
			return nil, fmt.Errorf("jar: invalid compression method %d for %q", method, name)
		}
		compSize := int64(binary.LittleEndian.Uint32(raw[104:108]))
		if compSize < 0 || pos+compSize > end {
			return nil, fmt.Errorf("jar: payload for %q exceeds archive bounds (%d+%d > %d)", name, pos, compSize, end)
		}

		members = append(members, jarMember{
			name:       name,
			method:     method,
			compSize:   compSize,
			compCRC:    binary.LittleEndian.Uint32(raw[108:112]),
			hasCompCRC: binary.LittleEndian.Uint32(raw[112:116]) != 0,
			origCRC:    binary.LittleEndian.Uint32(raw[116:120]),
			hasOrigCRC: binary.LittleEndian.Uint32(raw[120:124]) != 0,
			dataOff:    pos,
		})
		pos += compSize
	}
	return members, nil
}

func resolveArchive(r io.ReaderAt, size int64) (jarHeader, io.ReaderAt, []jarMember, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return hdr, nil, nil, err
	}
	if !hdr.isSolid() {
		members, err := parseMembers(r, hdr.bodyOff, size)
		return hdr, r, members, err
	}

	bodyLen := size - hdr.bodyOff
	body := make([]byte, bodyLen)
	if bodyLen > 0 {
		if _, err := r.ReadAt(body, hdr.bodyOff); err != nil {
			return hdr, nil, nil, err
		}
	}
	if hdr.hasSolidCRC {
		if got := junCRC(body); got != hdr.solidCRC {
			return hdr, nil, nil, fmt.Errorf("jar: solid stream CRC mismatch: got 0x%08X, want 0x%08X", got, hdr.solidCRC)
		}
	}
	plain, err := decompress(hdr.solidMethod, body)
	if err != nil {
		return hdr, nil, nil, fmt.Errorf("jar: decompress solid stream (%s): %w", methodName(hdr.solidMethod), err)
	}
	ir := bytes.NewReader(plain)
	members, err := parseMembers(ir, 0, int64(len(plain)))
	if err != nil {
		return hdr, nil, nil, fmt.Errorf("jar: parse solid members: %w", err)
	}
	return hdr, ir, members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{Confidence: format.ConfidenceNone}
	}
	if !hdr.isSolid() {
		if _, err := parseMembers(r, hdr.bodyOff, size); err != nil {
			return format.ProbeResult{Confidence: format.ConfidenceNone}
		}
		return format.ProbeResult{
			Confidence: format.ConfidenceExact,
			Variant:    "JARCS v0.94 (distributed)",
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("JARCS v0.94 (solid/%s)", methodName(hdr.solidMethod)),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	hdr, _, members, err := resolveArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(members))
	for _, m := range members {
		origSize := int64(-1)
		compSize := m.compSize
		mtd := methodName(m.method)
		if m.method == methodStore {
			origSize = m.compSize
		}
		if hdr.isSolid() {
			compSize = -1
			mtd = "Solid/" + methodName(hdr.solidMethod)
		}
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           origSize,
			CompressedSize: compSize,
			Method:         mtd,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	hdr, srcR, members, err := resolveArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		raw := make([]byte, m.compSize)
		if m.compSize > 0 {
			if _, err := srcR.ReadAt(raw, m.dataOff); err != nil {
				return fmt.Errorf("jar: read %q: %w", m.name, err)
			}
		}
		if m.hasCompCRC {
			if got := junCRC(raw); got != m.compCRC {
				return fmt.Errorf("jar: compressed CRC mismatch for %q: got 0x%08X, want 0x%08X", m.name, got, m.compCRC)
			}
		}

		plain, err := decompress(m.method, raw)
		if err != nil {
			return fmt.Errorf("jar: decode %q (%s): %w", m.name, methodName(m.method), err)
		}
		if m.hasOrigCRC {
			if got := junCRC(plain); got != m.origCRC {
				return fmt.Errorf("jar: CRC mismatch for %q: got 0x%08X, want 0x%08X", m.name, got, m.origCRC)
			}
		}

		compSize := m.compSize
		mtd := methodName(m.method)
		if hdr.isSolid() {
			compSize = -1
			mtd = "Solid/" + methodName(hdr.solidMethod)
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(plain)),
			CompressedSize: compSize,
			Method:         mtd,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(plain)); err != nil {
			return err
		}
	}
	return nil
}
