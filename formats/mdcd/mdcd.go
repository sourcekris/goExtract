package mdcd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic        = "MDmd"
	minHeaderLen = 54
)

func init() {
	format.Register(&Format{})
}

// Format implements MDCD (.md / .mdcd) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "mdcd" }
func (f *Format) Name() string         { return "MDCD Archive" }
func (f *Format) Extensions() []string { return []string{"md", "mdcd"} }
func (f *Format) Headerless() bool     { return false }

type mdcdEntry struct {
	name       string
	method     byte
	origLen    int64
	cmprLen    int64
	dataOffset int64
	crc16      uint16
	hasCRC     bool
	modTime    time.Time
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < minHeaderLen {
		return format.ProbeResult{}
	}
	var sig [4]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(sig[:], []byte(magic)) {
		return format.ProbeResult{}
	}
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseArchive(r io.ReaderAt, size int64) ([]mdcdEntry, error) {
	if size < minHeaderLen {
		return nil, fmt.Errorf("mdcd: archive too small (%d bytes)", size)
	}
	var entries []mdcdEntry
	var pos int64

	for pos+minHeaderLen <= size {
		var sig [4]byte
		if _, err := r.ReadAt(sig[:], pos); err != nil {
			break
		}
		if !bytes.Equal(sig[:], []byte(magic)) {
			if len(entries) == 0 {
				return nil, fmt.Errorf("mdcd: invalid magic %q at offset %d", sig[:], pos)
			}
			break
		}

		var lead [10]byte
		if _, err := r.ReadAt(lead[:], pos); err != nil {
			return nil, fmt.Errorf("mdcd: read header lead: %w", err)
		}
		// Detect big-endian MDCD v1.0 (used by Mac / Links Pro .CRS archives):
		// lead[5] is method (0=Store, 1=LZD), lead[6:8] == {0x01, 0x00}, and hdrLen is BE uint16 at lead[8:10].
		hdrLen := int64(binary.LittleEndian.Uint16(lead[6:8]))
		bigEndian := false
		if hdrLen < minHeaderLen {
			beLen := int64(binary.BigEndian.Uint16(lead[8:10]))
			if lead[5] <= 1 && lead[6] == 0x01 && lead[7] == 0x00 && beLen >= minHeaderLen && pos+beLen <= size {
				hdrLen = beLen
				bigEndian = true
			}
		}
		if !bigEndian && lead[5] != 1 {
			return nil, fmt.Errorf("mdcd: unsupported header type %d at offset %d", lead[5], pos)
		}
		if hdrLen < minHeaderLen || pos+hdrLen > size {
			return nil, fmt.Errorf("mdcd: invalid header length %d at offset %d", hdrLen, pos)
		}

		hdr := make([]byte, hdrLen)
		if _, err := r.ReadAt(hdr, pos); err != nil {
			return nil, fmt.Errorf("mdcd: read member header: %w", err)
		}

		var method byte
		var origLen, cmprLen int64
		var dosTime, dosDate, crcVal uint16
		var hasCRC bool
		var fullName string

		if bigEndian {
			// Big-endian MDCD v1.0 layout (e.g. Links 386/Mac .CRS):
			// 0..4: "MDmd", 4: ver(10), 5: method(0=Store,1=LZD), 6: hdrType(1), 7: 0
			// 8..10: BE hdrLen (typically 122), 24..28: BE origLen, 28..32: BE cmprLen
			// 38..40: BE crc16 (0 when unused), 40: nameLen, 41..41+nameLen: filename
			method = hdr[5]
			if method > 1 {
				return nil, fmt.Errorf("mdcd: unsupported compression method %d", method)
			}
			origLen = int64(binary.BigEndian.Uint32(hdr[24:28]))
			cmprLen = int64(binary.BigEndian.Uint32(hdr[28:32]))
			crcVal = binary.BigEndian.Uint16(hdr[38:40])
			hasCRC = crcVal != 0
			nameLen := int(hdr[40])
			if nameLen == 0 || nameLen > 12 || 41+nameLen > len(hdr) {
				return nil, fmt.Errorf("mdcd: invalid filename length %d", nameLen)
			}
			baseName := strings.TrimSpace(string(bytes.TrimRight(hdr[41:41+nameLen], "\x00")))
			if baseName == "" {
				return nil, fmt.Errorf("mdcd: empty filename at offset %d", pos)
			}
			fullName = baseName
		} else {
			// Standard DOS little-endian MDCD layout:
			// 0..4: "MDmd"
			// 4: version, 5: hdrType(1), 6..8: hdrLen
			// 8..24: 16 bytes reserved
			// 24: method (0=Store, 1=LZD)
			// 25..29: origLen, 29..33: cmprLen
			// 33..35: DOS attr
			// 35..37: DOS time, 37..39: DOS date
			// 39..41: CRC-16/XMODEM
			// 41: nameLen (<=12), 42..54: filename
			// 54: optional pathLen, 55..55+pathLen: path
			method = hdr[24]
			if method > 1 {
				return nil, fmt.Errorf("mdcd: unsupported compression method %d", method)
			}
			origLen = int64(binary.LittleEndian.Uint32(hdr[25:29]))
			cmprLen = int64(binary.LittleEndian.Uint32(hdr[29:33]))
			dosTime = binary.LittleEndian.Uint16(hdr[35:37])
			dosDate = binary.LittleEndian.Uint16(hdr[37:39])
			crcVal = binary.LittleEndian.Uint16(hdr[39:41])
			hasCRC = !(method == 0 && crcVal == 0)

			nameLen := int(hdr[41])
			if nameLen == 0 || nameLen > 12 {
				return nil, fmt.Errorf("mdcd: invalid filename length %d", nameLen)
			}
			baseName := string(bytes.TrimRight(hdr[42:42+nameLen], "\x00"))
			if baseName == "" {
				return nil, fmt.Errorf("mdcd: empty filename at offset %d", pos)
			}

			fullName = baseName
			if hdrLen >= 55 {
				pathLen := int(hdr[54])
				if 55+pathLen > len(hdr) {
					pathLen = len(hdr) - 55
				}
				if pathLen > 0 {
					pathStr := string(bytes.TrimRight(hdr[55:55+pathLen], "\x00"))
					// MDCD.EXE stores full DOS paths like "E:\DIR\SUB\"; strip drive letter
					// and leading/trailing slashes so relative subdirectories are preserved.
					if len(pathStr) >= 2 && pathStr[1] == ':' {
						pathStr = pathStr[2:]
					}
					pathStr = strings.ReplaceAll(pathStr, "\\", "/")
					pathStr = strings.Trim(pathStr, "/")
					if pathStr != "" {
						fullName = pathStr + "/" + baseName
					}
				}
			}
		}

		dataOff := pos + hdrLen
		if dataOff+cmprLen > size {
			return nil, fmt.Errorf("mdcd: entry %q data exceeds archive bounds", fullName)
		}

		entries = append(entries, mdcdEntry{
			name:       fullName,
			method:     method,
			origLen:    origLen,
			cmprLen:    cmprLen,
			dataOffset: dataOff,
			crc16:      crcVal,
			hasCRC:     hasCRC,
			modTime:    archtime.FromDOSParts(dosDate, dosTime),
		})
		pos = dataOff + cmprLen
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("mdcd: no entries found")
	}
	return entries, nil
}

func methodName(m byte) string {
	switch m {
	case 0:
		return "Store"
	case 1:
		return "LZW (LZD)"
	default:
		return fmt.Sprintf("Method %d", m)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.origLen,
			CompressedSize: it.cmprLen,
			ModTime:        it.modTime,
			Method:         methodName(it.method),
			CRC:            uint32(it.crc16),
			HasCRC:         it.hasCRC,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, err := parseArchive(r, size)
	if err != nil {
		return err
	}

	for _, it := range items {
		sr := io.NewSectionReader(r, it.dataOffset, it.cmprLen)
		var out bytes.Buffer

		switch it.method {
		case 0:
			if _, err := io.Copy(&out, sr); err != nil {
				return fmt.Errorf("mdcd: copy %q: %w", it.name, err)
			}
		case 1:
			if err := lzwstd.Decode(sr, &out, lzwstd.ZooLZDConfig(it.origLen)); err != nil {
				return fmt.Errorf("mdcd: lzw decode %q: %w", it.name, err)
			}
		default:
			return fmt.Errorf("mdcd: unsupported method %d for %q", it.method, it.name)
		}

		raw := out.Bytes()
		if int64(len(raw)) != it.origLen {
			return fmt.Errorf("mdcd: size mismatch for %q (got %d, want %d)", it.name, len(raw), it.origLen)
		}
		if it.hasCRC {
			if got := crc16.ChecksumXMODEM(raw); got != it.crc16 {
				return fmt.Errorf("mdcd: CRC-16 mismatch for %q (expected %04X, got %04X)", it.name, it.crc16, got)
			}
		}

		entry := format.Entry{
			Name:           it.name,
			Size:           int64(len(raw)),
			CompressedSize: it.cmprLen,
			ModTime:        it.modTime,
			Method:         methodName(it.method),
			CRC:            uint32(it.crc16),
			HasCRC:         it.hasCRC,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}

	return nil
}
