// Package fiz implements extraction for Maximus BBS FIZ archives, supporting
// both the new streaming "FIZ\x1a" format (Store and LH5) and the old
// "ACOPY011a\x1a" directory format (Store and 13-bit LZW) with CRC-16/ARC verification.
package fiz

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
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	newMagic      = "FIZ\x1a"
	oldMagic      = "ACOPY011a\x1a"
	newHdrSize    = 20
	oldHdrSize    = 128
	oldRecSize    = 83 // "\r\n"(2) + method(1) + name(65) + meta(15)
	maxMembers    = 50000
	newMethodStor = 0
	newMethodLH5  = 1
	oldMethodStor = 1
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Maximus BBS FIZ / ACOPY archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "fiz" }
func (f *Format) Name() string         { return "Maximus BBS FIZ Archive" }
func (f *Format) Extensions() []string { return []string{"fiz"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	isOld   bool
	method  byte
	dataPos int64
	compLen int64
	origLen int64
	crc16   uint16
	modTime time.Time
}

func parseNewFIZ(r io.ReaderAt, size int64) ([]member, error) {
	var members []member
	seen := make(map[string]int)
	var pos int64

	for pos < size {
		if pos+newHdrSize > size {
			return nil, fmt.Errorf("fiz: truncated member header at %d", pos)
		}
		var hdr [newHdrSize]byte
		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, err
		}
		if string(hdr[0:4]) != newMagic {
			return nil, fmt.Errorf("fiz: invalid member signature at %d", pos)
		}
		method := hdr[4]
		if method != newMethodStor && method != newMethodLH5 {
			return nil, fmt.Errorf("fiz: unsupported method %d at %d", method, pos)
		}
		fnLen := int64(hdr[5])
		crcVal := binary.LittleEndian.Uint16(hdr[6:8])
		origLen := int64(binary.LittleEndian.Uint32(hdr[8:12]))
		compLen := int64(binary.LittleEndian.Uint32(hdr[12:16]))
		dosTime := binary.LittleEndian.Uint16(hdr[16:18])
		dosDate := binary.LittleEndian.Uint16(hdr[18:20])
		pos += newHdrSize

		if fnLen == 0 || pos+fnLen > size {
			return nil, fmt.Errorf("fiz: invalid filename length %d", fnLen)
		}
		rawName, err := archiveutil.ReadSlice(r, size, pos, fnLen)
		if err != nil {
			return nil, err
		}
		pos += fnLen

		name, err := archiveutil.CleanName(rawName)
		if err != nil || name == "" {
			return nil, fmt.Errorf("fiz: invalid filename %q", string(rawName))
		}
		if n := seen[name]; n > 0 {
			name = fmt.Sprintf("%s_%d", name, n)
		}
		seen[name]++

		if compLen < 0 || pos+compLen > size {
			return nil, fmt.Errorf("fiz: member %q exceeds archive bounds", name)
		}
		members = append(members, member{
			name:    name,
			isOld:   false,
			method:  method,
			dataPos: pos,
			compLen: compLen,
			origLen: origLen,
			crc16:   crcVal,
			modTime: archtime.FromDOSParts(dosDate, dosTime),
		})
		if len(members) > maxMembers {
			return nil, fmt.Errorf("fiz: too many members")
		}
		pos += compLen
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("fiz: empty archive")
	}
	return members, nil
}

func parseOldACOPY(r io.ReaderAt, size int64) ([]member, error) {
	if size < oldHdrSize {
		return nil, fmt.Errorf("fiz: ACOPY archive too short")
	}
	var head [12]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:10]) != oldMagic {
		return nil, fmt.Errorf("fiz: invalid ACOPY magic")
	}
	fileCount := int(binary.LittleEndian.Uint16(head[10:12]))
	if fileCount == 0 || fileCount > maxMembers {
		return nil, fmt.Errorf("fiz: invalid ACOPY file count %d", fileCount)
	}
	dirEnd := int64(oldHdrSize) + int64(fileCount)*oldRecSize
	if dirEnd > size {
		return nil, fmt.Errorf("fiz: truncated ACOPY directory")
	}

	dirBuf, err := archiveutil.ReadSlice(r, size, oldHdrSize, int64(fileCount)*oldRecSize)
	if err != nil {
		return nil, err
	}

	members := make([]member, 0, fileCount)
	seen := make(map[string]int)
	dataPos := dirEnd

	for i := 0; i < fileCount; i++ {
		rec := dirBuf[i*oldRecSize : (i+1)*oldRecSize]
		if rec[0] != '\r' || rec[1] != '\n' {
			return nil, fmt.Errorf("fiz: missing CRLF marker in ACOPY record %d", i)
		}
		method := rec[2]
		rawName := rec[3:68]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		name, err := archiveutil.CleanName(rawName)
		if err != nil || name == "" {
			return nil, fmt.Errorf("fiz: invalid filename in ACOPY record %d", i)
		}
		if n := seen[name]; n > 0 {
			name = fmt.Sprintf("%s_%d", name, n)
		}
		seen[name]++

		meta := rec[68:83]
		// meta[0] = DOS attribute
		dosTime := binary.LittleEndian.Uint16(meta[1:3])
		dosDate := binary.LittleEndian.Uint16(meta[3:5])
		origLen := int64(binary.LittleEndian.Uint32(meta[5:9]))
		compLen := int64(binary.LittleEndian.Uint32(meta[9:13]))
		crcVal := binary.LittleEndian.Uint16(meta[13:15])

		if compLen < 0 || dataPos+compLen > size {
			return nil, fmt.Errorf("fiz: ACOPY member %q exceeds archive bounds", name)
		}
		members = append(members, member{
			name:    name,
			isOld:   true,
			method:  method,
			dataPos: dataPos,
			compLen: compLen,
			origLen: origLen,
			crc16:   crcVal,
			modTime: archtime.FromDOSParts(dosDate, dosTime),
		})
		dataPos += compLen
	}
	return members, nil
}

func parseArchive(r io.ReaderAt, size int64) (string, []member, error) {
	if size < 10 {
		return "", nil, fmt.Errorf("fiz: archive too short")
	}
	var sig [10]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return "", nil, err
	}
	if string(sig[:]) == oldMagic {
		m, err := parseOldACOPY(r, size)
		return "ACOPY", m, err
	}
	if string(sig[0:4]) == newMagic {
		m, err := parseNewFIZ(r, size)
		return "FIZ", m, err
	}
	return "", nil, fmt.Errorf("fiz: invalid magic")
}

func methodName(m member) string {
	if m.isOld {
		if m.method == oldMethodStor {
			return "Store"
		}
		return "ACOPY-LZW"
	}
	if m.method == newMethodStor {
		return "Store"
	}
	return "FIZ-LH5"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	variant, _, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	_, members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.compLen,
			ModTime:        m.modTime,
			Method:         methodName(m),
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	_, members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if _, err := archiveutil.CheckOutputSize(m.origLen, 0); err != nil {
			return fmt.Errorf("fiz: %s: %w", m.name, err)
		}
		comp, err := archiveutil.ReadSlice(r, size, m.dataPos, m.compLen)
		if err != nil {
			return fmt.Errorf("fiz: %s: %w", m.name, err)
		}
		var raw []byte
		if m.isOld {
			if m.method == oldMethodStor {
				raw = comp
			} else {
				var buf bytes.Buffer
				if m.origLen > 0 {
					buf.Grow(int(m.origLen))
				}
				if err := lzwstd.Decode(bytes.NewReader(comp), &buf, lzwstd.ZooLZDConfig(m.origLen)); err != nil {
					return fmt.Errorf("fiz: %s: lzw decode: %w", m.name, err)
				}
				raw = buf.Bytes()
			}
		} else {
			if m.method == newMethodStor {
				raw = comp
			} else {
				var buf bytes.Buffer
				if m.origLen > 0 {
					buf.Grow(int(m.origLen))
				}
				if err := lzhuf.DecodeLH5x(bytes.NewReader(comp), &buf, m.origLen, lzhuf.VariantLH5, 0, false); err != nil {
					return fmt.Errorf("fiz: %s: lh5 decode: %w", m.name, err)
				}
				raw = buf.Bytes()
			}
		}
		if int64(len(raw)) != m.origLen {
			return fmt.Errorf("fiz: %s: size mismatch (got %d, want %d)", m.name, len(raw), m.origLen)
		}
		if gotCRC := crc16.ChecksumARC(raw); gotCRC != m.crc16 {
			return fmt.Errorf("fiz: %s: CRC-16 mismatch (got 0x%04x, want 0x%04x)", m.name, gotCRC, m.crc16)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.compLen,
			ModTime:        m.modTime,
			Method:         methodName(m),
			CRC:            uint32(m.crc16),
			HasCRC:         true,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
