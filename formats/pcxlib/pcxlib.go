// Package pcxlib implements native extraction for Genus Microprogramming's
// PCX Library (.pcl / .mgl / .gdl / .wbl) archive format.
package pcxlib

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
	magic           = "pcxLib\x00"
	headerSize      = 122 // 10(sig/hdr) + 50(copyright) + 2(ver) + 40(label) + 20(unused)
	memberHeaderLen = 84  // 1(0x01) + 13(name) + 4(len) + 4(dosdt) + 2(method) + 40(note) + 20(unused)
	maxMembers      = 65536
)

func init() {
	format.Register(&Format{})
}

type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "pcxlib" }
func (f *Format) Name() string         { return "PCX Library Archive" }
func (f *Format) Extensions() []string { return []string{"pcl"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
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
	if size < headerSize+memberHeaderLen {
		return nil, 0, errors.New("pcxlib: file too short")
	}
	hdr, err := archiveutil.ReadSlice(r, size, 0, headerSize)
	if err != nil {
		return nil, 0, err
	}
	if string(hdr[:len(magic)]) != magic {
		return nil, 0, errors.New("pcxlib: invalid magic")
	}
	ver := binary.LittleEndian.Uint16(hdr[60:62])

	var members []member
	var mhdr [memberHeaderLen]byte
	pos := int64(headerSize)
	for pos < size && len(members) < maxMembers {
		var lead [1]byte
		if _, err := r.ReadAt(lead[:], pos); err != nil {
			return nil, 0, err
		}
		if lead[0] != 0x01 {
			break
		}
		if pos+memberHeaderLen > size {
			return nil, 0, errors.New("pcxlib: truncated member header")
		}
		if _, err := r.ReadAt(mhdr[:], pos); err != nil {
			return nil, 0, err
		}
		name, err := parseGenusName(mhdr[1:14])
		if err != nil {
			return nil, 0, fmt.Errorf("pcxlib: invalid member name at %d: %w", pos, err)
		}
		dataLen := int64(binary.LittleEndian.Uint32(mhdr[14:18]))
		dosDate := binary.LittleEndian.Uint16(mhdr[18:20])
		dosTime := binary.LittleEndian.Uint16(mhdr[20:22])
		method := binary.LittleEndian.Uint16(mhdr[22:24])
		if method != 0 {
			return nil, 0, fmt.Errorf("pcxlib: unsupported compression method %d", method)
		}
		dataOff := pos + memberHeaderLen
		if dataOff+dataLen > size {
			return nil, 0, fmt.Errorf("pcxlib: member %q exceeds file size", name)
		}
		members = append(members, member{
			name:    name,
			dataOff: dataOff,
			size:    dataLen,
			modTime: parseDOSDateTime(dosDate, dosTime),
		})
		pos = dataOff + dataLen
	}
	if len(members) == 0 {
		return nil, 0, errors.New("pcxlib: empty archive")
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
				return fmt.Errorf("pcxlib: %s: %w", m.name, err)
			}
		}
		data, err := archiveutil.ReadSlice(r, size, m.dataOff, m.size)
		if err != nil {
			return fmt.Errorf("pcxlib: %s: %w", m.name, err)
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
