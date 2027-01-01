// Package gxlib implements native extraction for Genus Microprogramming's
// GX Library (.gxl / .gx) archive format.
package gxlib

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headerSize = 128 // 2(sig) + 50(copyright) + 2(ver) + 40(label) + 2(numMembers) + 32(unused)
	entrySize  = 26  // 1(method) + 13(name) + 4(pos) + 4(len) + 4(dosdt)
)

func init() {
	format.Register(&Format{})
}

type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "gxlib" }
func (f *Format) Name() string         { return "GX Library Archive" }
func (f *Format) Extensions() []string { return []string{"gxl", "gx"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	method  byte
	dataOff int64
	size    int64
	modTime time.Time
}

func parseDOSDateTime(dosDate, dosTime uint16) time.Time {
	if dosDate == 0 && dosTime == 0 {
		return time.Time{}
	}
	year := int((dosDate>>9)&0x7F) + 1980
	month := time.Month((dosDate >> 5) & 0x0F)
	day := int(dosDate & 0x1F)
	hour := int((dosTime >> 11) & 0x1F)
	minute := int((dosTime >> 5) & 0x3F)
	sec := int(dosTime&0x1F) * 2
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || sec > 59 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, sec, 0, time.UTC)
}

func parseGenusName(raw []byte) (string, error) {
	// 8-byte base name (NUL/space padded) + 4-byte extension including leading dot (NUL/space padded).
	base := raw[:8]
	if i := bytes.IndexByte(base, 0); i >= 0 {
		base = base[:i]
	}
	ext := raw[8:12]
	if i := bytes.IndexByte(ext, 0); i >= 0 {
		ext = ext[:i]
	}
	name := strings.TrimRight(string(base), " ")
	extStr := strings.TrimRight(string(ext), " ")
	if len(extStr) > 1 {
		name += extStr
	}
	return archiveutil.CleanName([]byte(name))
}

func parseArchive(r io.ReaderAt, size int64) ([]member, uint16, error) {
	if size < headerSize {
		return nil, 0, errors.New("gxlib: file too short")
	}
	hdr, err := archiveutil.ReadSlice(r, size, 0, headerSize)
	if err != nil {
		return nil, 0, err
	}
	if hdr[0] != 0x01 || hdr[1] != 0xCA {
		return nil, 0, errors.New("gxlib: invalid signature")
	}
	ver := binary.LittleEndian.Uint16(hdr[52:54])
	hasCopy := bytes.HasPrefix(hdr[2:52], []byte("Copyri"))
	if !hasCopy && ver != 100 {
		return nil, 0, errors.New("gxlib: missing copyright/version signature")
	}
	numMembers := int(binary.LittleEndian.Uint16(hdr[94:96]))
	if numMembers == 0 {
		return nil, 0, errors.New("gxlib: empty archive")
	}
	dirEnd := int64(headerSize) + int64(numMembers)*entrySize
	if dirEnd > size {
		return nil, 0, errors.New("gxlib: directory exceeds file size")
	}
	dirBuf, err := archiveutil.ReadSlice(r, size, headerSize, int64(numMembers)*entrySize)
	if err != nil {
		return nil, 0, err
	}

	members := make([]member, 0, numMembers)
	for i := 0; i < numMembers; i++ {
		e := dirBuf[i*entrySize : (i+1)*entrySize]
		meth := e[0]
		if meth != 0 {
			return nil, 0, fmt.Errorf("gxlib: unsupported compression method %d", meth)
		}
		name, err := parseGenusName(e[1:14])
		if err != nil {
			return nil, 0, fmt.Errorf("gxlib: member %d invalid name: %w", i, err)
		}
		dataOff := int64(binary.LittleEndian.Uint32(e[14:18]))
		dataLen := int64(binary.LittleEndian.Uint32(e[18:22]))
		dosDate := binary.LittleEndian.Uint16(e[22:24])
		dosTime := binary.LittleEndian.Uint16(e[24:26])
		if dataOff < dirEnd || dataOff+dataLen > size {
			return nil, 0, fmt.Errorf("gxlib: member %q out of bounds (%d+%d > %d)", name, dataOff, dataLen, size)
		}
		members = append(members, member{
			name:    name,
			method:  meth,
			dataOff: dataOff,
			size:    dataLen,
			modTime: parseDOSDateTime(dosDate, dosTime),
		})
	}
	return members, ver, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	members, ver, err := parseArchive(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("v%d", ver),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.size,
			CompressedSize: m.size,
			ModTime:        m.modTime,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.size > 0 {
			if _, err := archiveutil.CheckOutputSize(m.size, 0); err != nil {
				return fmt.Errorf("gxlib: %s: %w", m.name, err)
			}
		}
		data, err := archiveutil.ReadSlice(r, size, m.dataOff, m.size)
		if err != nil {
			return fmt.Errorf("gxlib: %s: %w", m.name, err)
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           m.size,
			CompressedSize: m.size,
			ModTime:        m.modTime,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
