// Package blakhole implements extraction for ZipTV BlakHole (.bh) archives
// ("BH\x05\x07" local headers with Store and raw DEFLATE + IEEE CRC-32).
package blakhole

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic         = "BH\x05\x07"
	fixedHeadSize = 37
	methodStore   = 0
	methodDeflate = 8
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for BlakHole (.bh) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "blakhole" }
func (f *Format) Name() string         { return "BlakHole Archive" }
func (f *Format) Extensions() []string { return []string{"bh"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name      string
	method    uint8
	flags     uint16
	modTime   time.Time
	compSize  int64
	origSize  int64
	crc32     uint32
	isDir     bool
	dataOff   int64
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < fixedHeadSize {
		return nil, fmt.Errorf("blakhole: file too short")
	}
	var members []member
	var hdr [fixedHeadSize]byte
	pos := int64(0)

	for pos < size {
		if pos+fixedHeadSize > size {
			if len(members) > 0 && size-pos <= 4 {
				break
			}
			return nil, fmt.Errorf("blakhole: truncated header at %d", pos)
		}
		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, err
		}
		if string(hdr[0:4]) != magic {
			if len(members) > 0 && size-pos <= 4 {
				break
			}
			return nil, fmt.Errorf("blakhole: invalid magic at %d", pos)
		}
		hdrSize := int64(binary.LittleEndian.Uint16(hdr[4:6]))
		flags := binary.LittleEndian.Uint16(hdr[8:10])
		method := hdr[10]
		dosDateTime := binary.LittleEndian.Uint32(hdr[11:15])
		compSize := int64(binary.LittleEndian.Uint32(hdr[15:19]))
		origSize := int64(binary.LittleEndian.Uint32(hdr[19:23]))
		crcVal := binary.LittleEndian.Uint32(hdr[23:27])
		extAttr := binary.LittleEndian.Uint32(hdr[27:31])
		nameLen := int64(binary.LittleEndian.Uint16(hdr[33:35]))
		commentLen := int64(binary.LittleEndian.Uint16(hdr[35:37]))

		if hdrSize < fixedHeadSize+nameLen+commentLen || pos+hdrSize > size {
			return nil, fmt.Errorf("blakhole: invalid header size %d at %d", hdrSize, pos)
		}
		if method != methodStore && method != methodDeflate {
			return nil, fmt.Errorf("blakhole: unsupported compression method %d", method)
		}
		dataOff := pos + hdrSize
		if compSize < 0 || dataOff+compSize > size {
			return nil, fmt.Errorf("blakhole: entry payload exceeds archive bounds at %d", pos)
		}
		if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
			return nil, err
		}

		nameBuf, err := archiveutil.ReadSlice(r, size, pos+fixedHeadSize, nameLen)
		if err != nil {
			return nil, err
		}
		rawName := string(bytes.TrimRight(nameBuf, "\x00"))
		isDir := (extAttr&0x10) != 0 || strings.HasSuffix(rawName, "/") || strings.HasSuffix(rawName, `\`)
		clean, err := archiveutil.CleanName([]byte(rawName))
		if err != nil || clean == "" {
			return nil, fmt.Errorf("blakhole: invalid member name %q", rawName)
		}

		members = append(members, member{
			name:     clean,
			method:   method,
			flags:    flags,
			modTime:  archtime.FromDOS(dosDateTime),
			compSize: compSize,
			origSize: origSize,
			crc32:    crcVal,
			isDir:    isDir,
			dataOff:  dataOff,
		})
		pos = dataOff + compSize
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("blakhole: empty archive")
	}
	return members, nil
}

func methodName(m uint8) string {
	switch m {
	case methodStore:
		return "Store"
	case methodDeflate:
		return "Deflate"
	default:
		return fmt.Sprintf("Method-%d", m)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "BH",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		meth := methodName(m.method)
		if m.isDir {
			meth = "Dir"
		}
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         meth,
			CRC:            m.crc32,
			HasCRC:         !m.isDir,
			IsDir:          m.isDir,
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
		if m.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    m.name,
				ModTime: m.modTime,
				Method:  "Dir",
				IsDir:   true,
			}, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if (m.flags & 1) != 0 {
			return fmt.Errorf("blakhole: entry %q is password-encrypted", m.name)
		}
		comp, err := archiveutil.ReadSlice(r, size, m.dataOff, m.compSize)
		if err != nil {
			return err
		}
		var raw []byte
		switch m.method {
		case methodStore:
			if int64(len(comp)) != m.origSize {
				return fmt.Errorf("blakhole: %q store size mismatch (%d != %d)", m.name, len(comp), m.origSize)
			}
			raw = comp
		case methodDeflate:
			fr := flate.NewReader(bytes.NewReader(comp))
			raw, err = io.ReadAll(io.LimitReader(fr, m.origSize+1))
			_ = fr.Close()
			if err != nil {
				return fmt.Errorf("blakhole: %q deflate failed: %w", m.name, err)
			}
			if int64(len(raw)) != m.origSize {
				return fmt.Errorf("blakhole: %q size mismatch (got %d, want %d)", m.name, len(raw), m.origSize)
			}
		}
		if gotCRC := crc32.ChecksumIEEE(raw); gotCRC != m.crc32 {
			return fmt.Errorf("blakhole: %q CRC-32 mismatch (got 0x%08x, want 0x%08x)", m.name, gotCRC, m.crc32)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         methodName(m.method),
			CRC:            m.crc32,
			HasCRC:         true,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
