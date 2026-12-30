// Package rnca implements extraction for Rob Northen Pro-Pack RNCA ("RNCA")
// multi-file archives containing RNC0 (Store), RNC1, and RNC2 members.
package rnca

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	rncdec "github.com/sourcekris/goExtract/pkg/codec/rnc"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic      = "RNCA"
	maxMembers = 50000
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Rob Northen Pro-Pack RNCA archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "rnca" }
func (f *Format) Name() string         { return "Rob Northen Pro-Pack Archive (RNCA)" }
func (f *Format) Extensions() []string { return []string{"rnc"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	dataOff int64
	hdr     rncdec.Header
}

func cleanDirPrefix(raw string) string {
	norm := strings.ReplaceAll(raw, `\`, "/")
	var parts []string
	for _, p := range strings.Split(norm, "/") {
		p = strings.TrimSpace(p)
		if p == "" || p == "." || p == ".." {
			continue
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, "/")
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < 16 {
		return nil, fmt.Errorf("rnca: archive too short")
	}
	var head [8]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != magic {
		return nil, fmt.Errorf("rnca: invalid magic")
	}
	dirEnd := int64(binary.BigEndian.Uint16(head[4:6]))
	if dirEnd < 12 || dirEnd > size {
		return nil, fmt.Errorf("rnca: invalid directory end offset %d", dirEnd)
	}

	dirBuf, err := archiveutil.ReadSlice(r, size, 0, dirEnd)
	if err != nil {
		return nil, err
	}

	var members []member
	seen := make(map[string]int)
	pos := 8

	for pos < int(dirEnd) {
		if pos+2 > int(dirEnd) {
			return nil, fmt.Errorf("rnca: truncated directory section at %d", pos)
		}
		nextDir := int(binary.BigEndian.Uint16(dirBuf[pos : pos+2]))
		pos += 2
		if nextDir < pos || nextDir > int(dirEnd) {
			return nil, fmt.Errorf("rnca: invalid next directory offset %d", nextDir)
		}
		dirNul := bytes.IndexByte(dirBuf[pos:nextDir], 0)
		if dirNul < 0 {
			return nil, fmt.Errorf("rnca: unterminated directory path")
		}
		dirPrefix := cleanDirPrefix(string(dirBuf[pos : pos+dirNul]))
		pos += dirNul + 1

		for pos < nextDir && dirBuf[pos] != 0 {
			nameNul := bytes.IndexByte(dirBuf[pos:nextDir], 0)
			if nameNul <= 0 {
				return nil, fmt.Errorf("rnca: invalid member filename")
			}
			rawName := string(dirBuf[pos : pos+nameNul])
			pos += nameNul + 1
			if pos+4 > nextDir {
				return nil, fmt.Errorf("rnca: truncated member offset for %q", rawName)
			}
			dataOff := int64(binary.BigEndian.Uint32(dirBuf[pos : pos+4]))
			pos += 4
			if dataOff < dirEnd || dataOff+8 > size {
				return nil, fmt.Errorf("rnca: member %q offset %d out of bounds", rawName, dataOff)
			}

			fullRaw := rawName
			if dirPrefix != "" {
				fullRaw = dirPrefix + "/" + rawName
			}
			name, err := archiveutil.CleanName([]byte(fullRaw))
			if err != nil || name == "" {
				return nil, fmt.Errorf("rnca: invalid member name %q", fullRaw)
			}
			if n := seen[name]; n > 0 {
				name = fmt.Sprintf("%s_%d", name, n)
			}
			seen[name]++

			// Read RNC block header (8 bytes for RNC0, 18 bytes for RNC1/2).
			var bh [18]byte
			readLen := int64(18)
			if size-dataOff < readLen {
				readLen = size - dataOff
			}
			if _, err := r.ReadAt(bh[:readLen], dataOff); err != nil {
				return nil, err
			}
			if bh[0] != 'R' || bh[1] != 'N' || bh[2] != 'C' || bh[3] > 2 {
				return nil, fmt.Errorf("rnca: member %q missing RNC header at %d", name, dataOff)
			}
			var rh rncdec.Header
			if bh[3] == 0 {
				rawSize := binary.BigEndian.Uint32(bh[4:8])
				if dataOff+8+int64(rawSize) > size {
					return nil, fmt.Errorf("rnca: stored member %q exceeds archive bounds", name)
				}
				rh = rncdec.Header{
					Version:    rncdec.VersionStore,
					HeaderSize: 8,
					RawSize:    rawSize,
					PackedSize: rawSize,
				}
			} else {
				if readLen < 18 {
					return nil, fmt.Errorf("rnca: truncated RNC header for %q", name)
				}
				rawSize := binary.BigEndian.Uint32(bh[4:8])
				packedSize := binary.BigEndian.Uint32(bh[8:12])
				if dataOff+18+int64(packedSize) > size {
					return nil, fmt.Errorf("rnca: compressed member %q exceeds archive bounds", name)
				}
				ver := rncdec.Version1New
				if bh[3] == 2 {
					ver = rncdec.Version2New
				}
				rh = rncdec.Header{
					Version:    ver,
					HeaderSize: 18,
					RawSize:    rawSize,
					PackedSize: packedSize,
					RawCRC:     binary.BigEndian.Uint16(bh[12:14]),
					PackedCRC:  binary.BigEndian.Uint16(bh[14:16]),
					Chunks:     bh[17],
					HasCRC:     true,
				}
			}

			members = append(members, member{
				name:    name,
				dataOff: dataOff,
				hdr:     rh,
			})
			if len(members) > maxMembers {
				return nil, fmt.Errorf("rnca: too many members")
			}
		}
		if nextDir <= pos && nextDir < int(dirEnd) {
			return nil, fmt.Errorf("rnca: directory loop")
		}
		pos = nextDir
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("rnca: empty archive")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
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
			Size:           int64(m.hdr.RawSize),
			CompressedSize: int64(m.hdr.PackedSize),
			Method:         m.hdr.Version.String(),
			CRC:            uint32(m.hdr.RawCRC),
			HasCRC:         m.hdr.HasCRC,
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
		blockLen := int64(m.hdr.HeaderSize) + int64(m.hdr.PackedSize)
		block, err := archiveutil.ReadSlice(r, size, m.dataOff, blockLen)
		if err != nil {
			return fmt.Errorf("rnca: %s: %w", m.name, err)
		}
		raw, hdr, err := rncdec.Decode(block, true)
		if err != nil {
			return fmt.Errorf("rnca: %s: %w", m.name, err)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(len(raw)),
			CompressedSize: int64(hdr.PackedSize),
			Method:         hdr.Version.String(),
			CRC:            uint32(hdr.RawCRC),
			HasCRC:         hdr.HasCRC,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
