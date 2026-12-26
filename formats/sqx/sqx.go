package sqx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	sqxMainHeaderSize = 25
	sqxRecordStubSize = 7
	sqxBodyMinSize    = 26
	sqxMaxMembers     = 200000
	sqxMaxDecoded     = 256 * 1024 * 1024

	// Main archive header flags (from sqx_h.h).
	sqxMainFlagEncHeads = 0x0002
	sqxMainFlagSolid    = 0x0004
	sqxMainFlagMultiVol = 0x0008

	// File record flags (from sqx_h.h).
	sqxFileFlagEncrypted = 0x0002
	sqxFileFlagSolid     = 0x0004
	sqxFileFlagPrevVol   = 0x0008
	sqxFileFlagNextVol   = 0x0010
	sqxFileFlagLarge     = 0x0080
	sqxFileFlagExtension = 0x8000

	sqxTypeFile = 'D'
	sqxTypeEndA = 'A'
	sqxTypeEndS = 'S'
	sqxTypeEndX = 'X'
)

var sqxMagic = [5]byte{'-', 's', 'q', 'x', '-'}

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Sven Ritter's SQX / Squeez 5 (.sqx)
// archives, supporting Store (method 0), SQX LZ77+Huffman (methods 1..4), and
// SQX PPMd (method 6), including solid archives, 64-bit sizes, and header &
// member CRC-32 verification.
type Format struct{}

func (f *Format) ID() string           { return "sqx" }
func (f *Format) Name() string         { return "SQX Archive (Squeez)" }
func (f *Format) Extensions() []string { return []string{"sqx"} }
func (f *Format) Headerless() bool     { return false }

type sqxMember struct {
	name     string
	dataOff  int64
	compSize int64
	origSize int64
	flags    uint16
	filter   byte
	exVer    byte
	method   byte
	crc32    uint32
	modTime  time.Time
	isDir    bool
}

type parsedSQX struct {
	version      byte
	archiveFlags uint16
	members      []sqxMember
}

func sqxCRC32(data []byte) uint32 {
	// SQX stores the running IEEE CRC-32 accumulator without final inversion.
	return ^crc32.ChecksumIEEE(data)
}

func sqxHeaderCRC16(parts ...[]byte) uint16 {
	var c uint32
	for _, p := range parts {
		c = crc32.Update(c, crc32.IEEETable, p)
	}
	return uint16((^c) & 0xFFFF)
}

func isSQXEndType(t byte) bool {
	return t == sqxTypeEndA || t == sqxTypeEndS || t == sqxTypeEndX
}

func skipExtensions(r io.ReaderAt, size, off int64, flags uint16) (int64, error) {
	var stub [sqxRecordStubSize]byte
	for (flags & sqxFileFlagExtension) != 0 {
		if off+sqxRecordStubSize > size {
			return off, errors.New("sqx: truncated extension header")
		}
		if _, err := r.ReadAt(stub[:], off); err != nil {
			return off, err
		}
		sz := int64(binary.LittleEndian.Uint16(stub[5:7]))
		if sz < sqxRecordStubSize || off+sz > size {
			return off, errors.New("sqx: invalid extension header size")
		}
		off += sz
		flags = binary.LittleEndian.Uint16(stub[3:5])
	}
	return off, nil
}

func parseSQX(r io.ReaderAt, size int64) (*parsedSQX, error) {
	if size < sqxMainHeaderSize {
		return nil, errors.New("sqx: archive too small")
	}
	var head [sqxMainHeaderSize]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if head[2] != 'R' || binary.LittleEndian.Uint16(head[5:7]) != sqxMainHeaderSize || !bytes.Equal(head[7:12], sqxMagic[:]) {
		return nil, errors.New("sqx: invalid main header signature")
	}
	wantMainCRC := binary.LittleEndian.Uint16(head[0:2])
	if sqxHeaderCRC16(head[2:]) != wantMainCRC {
		return nil, errors.New("sqx: main header CRC mismatch")
	}

	arcFlags := binary.LittleEndian.Uint16(head[3:5])
	if (arcFlags & sqxMainFlagEncHeads) != 0 {
		return nil, errors.New("sqx: encrypted archive headers are not supported")
	}
	if (arcFlags & sqxMainFlagMultiVol) != 0 {
		return nil, errors.New("sqx: multi-volume archives are not supported")
	}

	arc := &parsedSQX{
		version:      head[12],
		archiveFlags: arcFlags,
	}

	off := int64(sqxMainHeaderSize)
	var stub [sqxRecordStubSize]byte
	for off+sqxRecordStubSize <= size {
		if len(arc.members) >= sqxMaxMembers {
			break
		}
		if _, err := r.ReadAt(stub[:], off); err != nil {
			return nil, err
		}
		wantRecCRC := binary.LittleEndian.Uint16(stub[0:2])
		typ := stub[2]
		flags := binary.LittleEndian.Uint16(stub[3:5])
		hdrSize := int64(binary.LittleEndian.Uint16(stub[5:7]))

		if isSQXEndType(typ) {
			break
		}
		if hdrSize < sqxRecordStubSize || off+hdrSize > size {
			return nil, fmt.Errorf("sqx: invalid record size %d at offset %d", hdrSize, off)
		}

		if typ != sqxTypeFile {
			off += hdrSize
			var err error
			off, err = skipExtensions(r, size, off, flags)
			if err != nil {
				return nil, err
			}
			continue
		}

		if (flags & sqxFileFlagEncrypted) != 0 {
			return nil, errors.New("sqx: encrypted archives are not supported")
		}
		if (flags & (sqxFileFlagPrevVol | sqxFileFlagNextVol)) != 0 {
			return nil, errors.New("sqx: multi-volume archives are not supported")
		}

		bodySize := int(hdrSize - sqxRecordStubSize)
		if bodySize < sqxBodyMinSize {
			return nil, errors.New("sqx: file record header too short")
		}
		body := make([]byte, bodySize)
		if _, err := r.ReadAt(body, off+sqxRecordStubSize); err != nil {
			return nil, err
		}
		if sqxHeaderCRC16(stub[2:], body) != wantRecCRC {
			return nil, fmt.Errorf("sqx: file header CRC mismatch at offset %d", off)
		}

		filter := body[0]
		exVer := body[4]
		method := body[5]
		fileCRC := binary.LittleEndian.Uint32(body[6:10])
		attr := binary.LittleEndian.Uint32(body[10:14])
		ts := binary.LittleEndian.Uint32(body[14:18])
		packed := int64(binary.LittleEndian.Uint32(body[18:22]))
		unpacked := int64(binary.LittleEndian.Uint32(body[22:26]))

		cur := 26
		if (flags & sqxFileFlagLarge) != 0 {
			if cur+8 > bodySize {
				return nil, errors.New("sqx: truncated 64-bit size fields")
			}
			packed |= int64(binary.LittleEndian.Uint32(body[26:30])) << 32
			unpacked |= int64(binary.LittleEndian.Uint32(body[30:34])) << 32
			cur = 34
		}
		if cur+2 > bodySize {
			return nil, errors.New("sqx: truncated filename length")
		}
		nameLen := int(binary.LittleEndian.Uint16(body[cur : cur+2]))
		cur += 2
		if cur+nameLen > bodySize {
			nameLen = bodySize - cur
		}
		rawName := body[cur : cur+nameLen]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		for _, c := range rawName {
			if c < 0x20 || c == 0x7F {
				return nil, fmt.Errorf("sqx: invalid filename byte 0x%02X", c)
			}
		}
		name := strings.TrimLeft(strings.ReplaceAll(string(rawName), "\\", "/"), "/")
		if name == "" {
			name = fmt.Sprintf("MEMBER%d", len(arc.members))
		}

		off += hdrSize
		var err error
		off, err = skipExtensions(r, size, off, flags)
		if err != nil {
			return nil, err
		}

		if packed < 0 || unpacked < 0 || off+packed > size {
			return nil, fmt.Errorf("sqx: member %q exceeds archive bounds", name)
		}

		arc.members = append(arc.members, sqxMember{
			name:     name,
			dataOff:  off,
			compSize: packed,
			origSize: unpacked,
			flags:    flags,
			filter:   filter,
			exVer:    exVer,
			method:   method,
			crc32:    fileCRC,
			modTime:  archtime.FromDOSParts(uint16(ts>>16), uint16(ts&0xFFFF)),
			isDir:    (attr & 0x10) != 0,
		})
		off += packed
	}

	if len(arc.members) == 0 {
		return nil, errors.New("sqx: archive contains no file records")
	}
	return arc, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < sqxMainHeaderSize {
		return format.ProbeResult{}
	}
	var head [sqxMainHeaderSize]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if head[2] != 'R' || binary.LittleEndian.Uint16(head[5:7]) != sqxMainHeaderSize || !bytes.Equal(head[7:12], sqxMagic[:]) {
		return format.ProbeResult{}
	}
	if sqxHeaderCRC16(head[2:]) != binary.LittleEndian.Uint16(head[0:2]) {
		return format.ProbeResult{}
	}
	arcFlags := binary.LittleEndian.Uint16(head[3:5])
	if (arcFlags & (sqxMainFlagEncHeads | sqxMainFlagMultiVol)) != 0 {
		return format.ProbeResult{
			Confidence: format.ConfidenceHeuristic,
			Variant:    "SQX (encrypted/multi-volume)",
		}
	}
	arc, err := parseSQX(r, size)
	if err != nil {
		if strings.Contains(err.Error(), "encrypted") || strings.Contains(err.Error(), "multi-volume") {
			return format.ProbeResult{
				Confidence: format.ConfidenceHeuristic,
				Variant:    "SQX (encrypted/multi-volume)",
			}
		}
		return format.ProbeResult{}
	}
	maxVer := arc.version
	for _, m := range arc.members {
		if m.exVer > maxVer {
			maxVer = m.exVer
		}
	}
	variant := "SQX"
	if maxVer >= 20 {
		variant = "SQX 2.0"
	} else if maxVer >= 10 {
		variant = fmt.Sprintf("SQX %d.%d", maxVer/10, maxVer%10)
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func sqxMethodName(m byte) string {
	switch m {
	case 0:
		return "Store"
	case 1, 2, 3, 4:
		return fmt.Sprintf("SQX-LZ%d", m)
	case 6:
		return "SQX-PPMd"
	default:
		return fmt.Sprintf("SQX-M%d", m)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseSQX(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(arc.members))
	for _, m := range arc.members {
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         sqxMethodName(m.method),
			CRC:            ^m.crc32,
			HasCRC:         true,
			IsDir:          m.isDir,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	arc, err := parseSQX(r, size)
	if err != nil {
		return err
	}

	var dec *sqxDecoder
	for _, m := range arc.members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    m.name,
				ModTime: m.modTime,
				Method:  sqxMethodName(m.method),
				IsDir:   true,
			}, nil); err != nil {
				return err
			}
			continue
		}
		if m.origSize > sqxMaxDecoded {
			return fmt.Errorf("sqx: member %q exceeds maximum decoded size", m.name)
		}

		var plain []byte
		if m.method == 0 {
			if m.compSize != m.origSize {
				return fmt.Errorf("sqx: stored %s size mismatch (%d != %d)", m.name, m.compSize, m.origSize)
			}
			plain = make([]byte, m.origSize)
			if m.origSize > 0 {
				if _, err := r.ReadAt(plain, m.dataOff); err != nil {
					return fmt.Errorf("sqx: read %s: %w", m.name, err)
				}
			}
		} else if m.origSize == 0 && m.compSize == 0 {
			plain = nil
		} else if (m.method >= 1 && m.method <= 4) || m.method == 6 {
			if dec == nil {
				dec = newSQXDecoder()
			}
			packed := make([]byte, m.compSize)
			if _, err := r.ReadAt(packed, m.dataOff); err != nil {
				return fmt.Errorf("sqx: read %s: %w", m.name, err)
			}
			plain, err = dec.decode(packed, int(m.origSize), m.flags, m.filter, m.exVer, m.method)
			if err != nil {
				return fmt.Errorf("sqx: decode %s: %w", m.name, err)
			}
		} else {
			return fmt.Errorf("sqx: unsupported compression method %d for %q", m.method, m.name)
		}

		if gotCRC := sqxCRC32(plain); gotCRC != m.crc32 {
			return fmt.Errorf("sqx: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, gotCRC, m.crc32)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         sqxMethodName(m.method),
			CRC:            ^m.crc32,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(plain)); err != nil {
			return err
		}
	}
	return nil
}
