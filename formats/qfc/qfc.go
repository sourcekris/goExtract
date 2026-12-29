package qfc

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements George Lyapko's / Jason Hood's QuickFileCollection (.qfc)
// extraction, supporting both classic QFC v2 ("\x1aQF") and extended QFC v3
// ("QF\x1a", variable-width file sizes and IEEE CRC-32 checksums).
type Format struct{}

func (f *Format) ID() string           { return "qfc" }
func (f *Format) Name() string         { return "QuickFileCollection (QFC)" }
func (f *Format) Extensions() []string { return []string{"qfc"} }
func (f *Format) Headerless() bool     { return false }

const (
	magicClassic  = "\x1aQF"
	magicExtended = "QF\x1a"
	entryID       = 0x1A
)

type qfcMember struct {
	entry      format.Entry
	dataOffset int64
}

func parseArchive(r io.ReaderAt, size int64) ([]qfcMember, bool, error) {
	if size < 3 {
		return nil, false, fmt.Errorf("qfc: archive too small (%d bytes)", size)
	}
	var sig [3]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return nil, false, fmt.Errorf("qfc: read signature: %w", err)
	}
	var extended bool
	switch string(sig[:]) {
	case magicClassic:
		extended = false
	case magicExtended:
		extended = true
	default:
		return nil, false, fmt.Errorf("qfc: invalid signature")
	}

	var members []qfcMember
	off := int64(3)
	for off < size {
		if extended {
			// Extended QFC v3 header:
			// [0]    ID (0x1A)
			// [1..5] crc32 (LE uint32)
			// [5..9] dosTime (LE uint32)
			// [9]    attr (bits 7..6 = sizeBytes-1, bits 5..0 = DOS attr)
			// [10..10+sizeBytes] size (LE 1..4 bytes)
			// [..]   nameLen (1 byte) + name[nameLen]
			if off+10 > size {
				return nil, extended, fmt.Errorf("qfc: truncated extended header at %d", off)
			}
			var hdr [10]byte
			if _, err := r.ReadAt(hdr[:], off); err != nil {
				return nil, extended, err
			}
			if hdr[0] != entryID {
				return nil, extended, fmt.Errorf("qfc: invalid entry marker 0x%02x at %d", hdr[0], off)
			}
			fileCRC := binary.LittleEndian.Uint32(hdr[1:5])
			dosTime := binary.LittleEndian.Uint32(hdr[5:9])
			sizeBytes := int(hdr[9]>>6) + 1
			dosAttr := hdr[9] & 0x3F
			off += 10

			if off+int64(sizeBytes)+1 > size {
				return nil, extended, fmt.Errorf("qfc: truncated size/namelen at %d", off)
			}
			var sb [5]byte
			if _, err := r.ReadAt(sb[:sizeBytes+1], off); err != nil {
				return nil, extended, err
			}
			var fileSize uint32
			for i := 0; i < sizeBytes; i++ {
				fileSize |= uint32(sb[i]) << uint(8*i)
			}
			nameLen := int(sb[sizeBytes])
			off += int64(sizeBytes + 1)

			if nameLen == 0 || off+int64(nameLen) > size {
				return nil, extended, fmt.Errorf("qfc: invalid filename length %d at %d", nameLen, off)
			}
			rawName := make([]byte, nameLen)
			if _, err := r.ReadAt(rawName, off); err != nil {
				return nil, extended, err
			}
			off += int64(nameLen)

			if off+int64(fileSize) > size {
				return nil, extended, fmt.Errorf("qfc: member data exceeds archive size at %d", off)
			}
			name, err := archiveutil.CleanName(rawName)
			if err != nil {
				return nil, extended, fmt.Errorf("qfc: filename: %w", err)
			}
			members = append(members, qfcMember{
				entry: format.Entry{
					Name:           name,
					Size:           int64(fileSize),
					CompressedSize: int64(fileSize),
					ModTime:        archtime.FromDOS(dosTime),
					Method:         "Store",
					CRC:            fileCRC,
					HasCRC:         true,
					IsDir:          (dosAttr & 0x10) != 0,
				},
				dataOffset: off,
			})
			off += int64(fileSize)
		} else {
			// Classic QFC v2 header:
			// [0]    ID (0x1A)
			// [1..4] size (3-byte LE uint24)
			// [4..8] dosTime (LE uint32)
			// [8]    attr (1 byte)
			// [9]    nameLen (1 byte)
			// [10..10+nameLen] name
			if off+10 > size {
				return nil, extended, fmt.Errorf("qfc: truncated classic header at %d", off)
			}
			var hdr [10]byte
			if _, err := r.ReadAt(hdr[:], off); err != nil {
				return nil, extended, err
			}
			if hdr[0] != entryID {
				return nil, extended, fmt.Errorf("qfc: invalid entry marker 0x%02x at %d", hdr[0], off)
			}
			fileSize := int64(hdr[1]) | (int64(hdr[2]) << 8) | (int64(hdr[3]) << 16)
			dosTime := binary.LittleEndian.Uint32(hdr[4:8])
			dosAttr := hdr[8]
			nameLen := int(hdr[9])
			off += 10

			if nameLen == 0 || off+int64(nameLen) > size {
				return nil, extended, fmt.Errorf("qfc: invalid filename length %d at %d", nameLen, off)
			}
			rawName := make([]byte, nameLen)
			if _, err := r.ReadAt(rawName, off); err != nil {
				return nil, extended, err
			}
			off += int64(nameLen)

			if off+fileSize > size {
				return nil, extended, fmt.Errorf("qfc: member data exceeds archive size at %d", off)
			}
			name, err := archiveutil.CleanName(rawName)
			if err != nil {
				return nil, extended, fmt.Errorf("qfc: filename: %w", err)
			}
			members = append(members, qfcMember{
				entry: format.Entry{
					Name:           name,
					Size:           fileSize,
					CompressedSize: fileSize,
					ModTime:        archtime.FromDOS(dosTime),
					Method:         "Store",
					IsDir:          (dosAttr & 0x10) != 0,
				},
				dataOffset: off,
			})
			off += fileSize
		}
	}

	if len(members) == 0 {
		return nil, extended, fmt.Errorf("qfc: empty archive")
	}
	return members, extended, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	members, extended, err := parseArchive(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	variant := "QFC v2"
	if extended {
		variant = "QFC v3 (Extended)"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		entries = append(entries, m.entry)
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.entry.IsDir {
			if err := sink.WriteEntry(m.entry, nil); err != nil {
				return err
			}
			continue
		}
		sr := io.NewSectionReader(r, m.dataOffset, m.entry.Size)
		if m.entry.HasCRC {
			h := crc32.NewIEEE()
			if err := sink.WriteEntry(m.entry, io.TeeReader(sr, h)); err != nil {
				return err
			}
			if h.Sum32() != m.entry.CRC {
				return fmt.Errorf("qfc: %s CRC-32 mismatch (got 0x%08x, want 0x%08x)", m.entry.Name, h.Sum32(), m.entry.CRC)
			}
			continue
		}
		if err := sink.WriteEntry(m.entry, sr); err != nil {
			return err
		}
	}
	return nil
}
