package pft

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	pftArchiveHeaderSize = 9

	pftTagFile      = 0x0A
	pftTagData      = 0x14
	pftTagEndMember = 0x1E
	pftTagDir       = 0x64
	pftTagEOF       = 0x00

	pftMethodStore = 0x00
	pftMethodDCL   = 0x01
)

var (
	pftMagicV2 = [4]byte{0x00, 'P', 0x00, 0x14}
	pftMagicV3 = [4]byte{0x00, 'P', 0x00, 0x1E}
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for ImagiSOFT's PACKER v2.0 (PFT, .pak)
// installer archives, supporting Store (method 0) and PKWARE DCL Implode
// (method 1) with MS-DOS timestamps and IEEE CRC-32 verification.
type Format struct{}

func (f *Format) ID() string           { return "pft" }
func (f *Format) Name() string         { return "ImagiSOFT PACKER Archive (PFT)" }
func (f *Format) Extensions() []string { return []string{"pak"} }
func (f *Format) Headerless() bool     { return false }

type pftMember struct {
	name     string
	isDir    bool
	origSize uint32
	compSize uint32
	modTime  time.Time
	crc32    uint32
	method   byte
	dataOff  int64
}

func parsePFT(r io.ReaderAt, size int64) ([]pftMember, error) {
	if size < pftArchiveHeaderSize+1 {
		return nil, errors.New("pft: archive too small")
	}
	var hdr [pftArchiveHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:4], pftMagicV2[:]) && !bytes.Equal(hdr[:4], pftMagicV3[:]) {
		return nil, errors.New("pft: invalid magic")
	}
	// Bytes 4..5 and 6..7 store a duplicated 16-bit archive ID; byte 8 is volume number (>= 1).
	if hdr[4] != hdr[6] || hdr[5] != hdr[7] || hdr[8] == 0 {
		return nil, errors.New("pft: invalid archive header")
	}

	var members []pftMember
	curDir := ""
	off := int64(pftArchiveHeaderSize)
	sawEOF := false

	for off < size {
		var tag [1]byte
		if _, err := r.ReadAt(tag[:], off); err != nil {
			return nil, err
		}
		off++
		if tag[0] == pftTagEOF {
			sawEOF = true
			break
		}
		if tag[0] == pftTagDir {
			if off+1 > size {
				return nil, errors.New("pft: truncated directory length")
			}
			var dlBuf [1]byte
			if _, err := r.ReadAt(dlBuf[:], off); err != nil {
				return nil, err
			}
			off++
			dirLen := int(dlBuf[0])
			if dirLen == 0 || off+int64(dirLen) > size {
				return nil, errors.New("pft: truncated directory name")
			}
			dirBuf := make([]byte, dirLen)
			if _, err := r.ReadAt(dirBuf, off); err != nil {
				return nil, err
			}
			off += int64(dirLen)
			for _, c := range dirBuf {
				if c < 0x20 || c > 0x7E {
					return nil, fmt.Errorf("pft: invalid directory character 0x%02X", c)
				}
			}
			curDir = strings.Trim(strings.ReplaceAll(strings.TrimSpace(string(dirBuf)), "\\", "/"), "/")
			if curDir != "" {
				members = append(members, pftMember{
					name:  curDir,
					isDir: true,
				})
			}
			continue
		}
		if tag[0] != pftTagFile {
			return nil, fmt.Errorf("pft: unexpected record tag 0x%02X at offset %d", tag[0], off-1)
		}
		if off+1 > size {
			return nil, errors.New("pft: truncated filename length")
		}
		var nlBuf [1]byte
		if _, err := r.ReadAt(nlBuf[:], off); err != nil {
			return nil, err
		}
		off++
		nameLen := int(nlBuf[0])
		if nameLen == 0 || off+int64(nameLen)+18 > size {
			return nil, errors.New("pft: truncated member header")
		}
		buf := make([]byte, nameLen+18)
		if _, err := r.ReadAt(buf, off); err != nil {
			return nil, err
		}
		off += int64(len(buf))

		rawName := buf[:nameLen]
		for _, c := range rawName {
			if c < 0x20 || c > 0x7E {
				return nil, fmt.Errorf("pft: invalid filename character 0x%02X", c)
			}
		}
		name := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(string(rawName)), "\\", "/"), "/")
		if name == "" {
			return nil, errors.New("pft: empty member filename")
		}
		if curDir != "" && !strings.Contains(name, "/") {
			name = curDir + "/" + name
		}

		meta := buf[nameLen:]
		origSize := binary.LittleEndian.Uint32(meta[0:4])
		dosDate := binary.LittleEndian.Uint16(meta[4:6])
		dosTime := binary.LittleEndian.Uint16(meta[6:8])
		wantCRC := binary.LittleEndian.Uint32(meta[8:12])
		method := meta[12]
		dataTag := meta[13]
		compSize := binary.LittleEndian.Uint32(meta[14:18])

		if dataTag != pftTagData {
			return nil, fmt.Errorf("pft: expected data tag 0x14 for %q, got 0x%02X", name, dataTag)
		}
		if method != pftMethodStore && method != pftMethodDCL {
			return nil, fmt.Errorf("pft: unsupported method %d for %q", method, name)
		}
		if method == pftMethodStore && compSize != origSize {
			return nil, fmt.Errorf("pft: stored member %q size mismatch (%d != %d)", name, compSize, origSize)
		}

		dataOff := off
		nextOff := dataOff + int64(compSize)
		if nextOff+1 > size {
			return nil, fmt.Errorf("pft: member %q exceeds archive bounds", name)
		}
		var endTag [1]byte
		if _, err := r.ReadAt(endTag[:], nextOff); err != nil {
			return nil, err
		}
		if endTag[0] != pftTagEndMember {
			return nil, fmt.Errorf("pft: expected member end tag 0x1E after %q, got 0x%02X", name, endTag[0])
		}
		off = nextOff + 1

		members = append(members, pftMember{
			name:     name,
			origSize: origSize,
			compSize: compSize,
			modTime:  archtime.FromDOSParts(dosDate, dosTime),
			crc32:    wantCRC,
			method:   method,
			dataOff:  dataOff,
		})
	}

	if !sawEOF || len(members) == 0 {
		return nil, errors.New("pft: missing EOF marker or empty archive")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parsePFT(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "PACKER 2.0",
	}
}

func pftMethodName(m byte) string {
	switch m {
	case pftMethodStore:
		return "Store"
	case pftMethodDCL:
		return "DCL-Implode"
	default:
		return fmt.Sprintf("PFT-M%d", m)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parsePFT(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(members))
	for _, m := range members {
		if m.isDir {
			out = append(out, format.Entry{
				Name:  m.name,
				IsDir: true,
			})
			continue
		}
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         pftMethodName(m.method),
			CRC:            m.crc32,
			HasCRC:         true,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parsePFT(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:  m.name,
				IsDir: true,
			}, nil); err != nil {
				return err
			}
			continue
		}
		if _, err := archiveutil.CheckOutputSize(int64(m.origSize), 0); err != nil {
			return fmt.Errorf("pft: %s: %w", m.name, err)
		}
		var data []byte
		switch m.method {
		case pftMethodStore:
			data, err = archiveutil.AllocOutput(int64(m.origSize))
			if err != nil {
				return fmt.Errorf("pft: %s: %w", m.name, err)
			}
			if m.origSize > 0 {
				if _, err := r.ReadAt(data, m.dataOff); err != nil {
					return fmt.Errorf("pft: read %s: %w", m.name, err)
				}
			}
		case pftMethodDCL:
			if m.origSize > 0 {
				sr := io.NewSectionReader(r, m.dataOff, int64(m.compSize))
				dr, err := dcl.NewReader(sr)
				if err != nil {
					return fmt.Errorf("pft: DCL init %s: %w", m.name, err)
				}
				data, err = io.ReadAll(io.LimitReader(dr, int64(m.origSize)+1))
				if err != nil {
					return fmt.Errorf("pft: DCL decode %s: %w", m.name, err)
				}
			}
		default:
			return fmt.Errorf("pft: unsupported method %d for %q", m.method, m.name)
		}

		if uint32(len(data)) != m.origSize {
			return fmt.Errorf("pft: %s decoded length %d != expected %d", m.name, len(data), m.origSize)
		}
		if gotCRC := crc32.ChecksumIEEE(data); gotCRC != m.crc32 {
			return fmt.Errorf("pft: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", m.name, gotCRC, m.crc32)
		}

		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(m.origSize),
			CompressedSize: int64(m.compSize),
			ModTime:        m.modTime,
			Method:         pftMethodName(m.method),
			CRC:            m.crc32,
			HasCRC:         true,
		}, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
