package tpac

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements Tim Gordon's TPAC (.pac) Turbo Pascal archive extraction.
//
// Layout (verified against SWAG ARCHIVES/0046.PAS):
//   - [0..5] Turbo Pascal string[4]: 0x04, 'T', 'P', 'A', 'C'
//   - [5..9] Turbo Pascal string[3]: 0x03, '1', '.', '7' (or X.Y)
//   - Sequence of entries until EOF:
//       FileHeaderType (17 bytes):
//         fnameLen (1 byte, 1..12)
//         fnameBuf (12 bytes; first fnameLen bytes valid)
//         fsize    (4-byte LE int32)
//       followed by fsize raw file bytes.
type Format struct{}

func (f *Format) ID() string           { return "tpac" }
func (f *Format) Name() string         { return "TPAC Archive (Tim Gordon)" }
func (f *Format) Extensions() []string { return []string{"pac"} }
func (f *Format) Headerless() bool     { return false }

const (
	tpacHeaderSize = 9
	entryHdrSize   = 17
)

type tpacMember struct {
	entry      format.Entry
	dataOffset int64
}

func parseHeader(r io.ReaderAt, size int64) (string, error) {
	if size < tpacHeaderSize {
		return "", fmt.Errorf("tpac: archive too small (%d bytes)", size)
	}
	var hdr [tpacHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return "", fmt.Errorf("tpac: read header: %w", err)
	}
	if hdr[0] != 4 || string(hdr[1:5]) != "TPAC" || hdr[5] != 3 {
		return "", fmt.Errorf("tpac: invalid header magic")
	}
	ver := hdr[6:9]
	if ver[0] < '0' || ver[0] > '9' || ver[1] != '.' || ver[2] < '0' || ver[2] > '9' {
		return "", fmt.Errorf("tpac: invalid version %q", string(ver))
	}
	return string(ver), nil
}

func parseArchive(r io.ReaderAt, size int64) ([]tpacMember, string, error) {
	ver, err := parseHeader(r, size)
	if err != nil {
		return nil, "", err
	}
	var members []tpacMember
	off := int64(tpacHeaderSize)
	for off < size {
		if off+entryHdrSize > size {
			return nil, ver, fmt.Errorf("tpac: truncated file header at %d", off)
		}
		var eh [entryHdrSize]byte
		if _, err := r.ReadAt(eh[:], off); err != nil {
			return nil, ver, err
		}
		off += entryHdrSize

		nameLen := int(eh[0])
		if nameLen == 0 || nameLen > 12 {
			return nil, ver, fmt.Errorf("tpac: invalid filename length %d", nameLen)
		}
		fsize := int64(int32(binary.LittleEndian.Uint32(eh[13:17])))
		if fsize < 0 || off+fsize > size {
			return nil, ver, fmt.Errorf("tpac: invalid file size %d at %d", fsize, off)
		}
		name, err := archiveutil.CleanName(eh[1 : 1+nameLen])
		if err != nil {
			return nil, ver, fmt.Errorf("tpac: invalid filename: %w", err)
		}
		members = append(members, tpacMember{
			entry: format.Entry{
				Name:           name,
				Size:           fsize,
				CompressedSize: fsize,
				Method:         "Store",
			},
			dataOffset: off,
		})
		off += fsize
	}
	if len(members) == 0 {
		return nil, ver, fmt.Errorf("tpac: empty archive")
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
		Variant:    "TPAC " + ver,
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
		sr := io.NewSectionReader(r, m.dataOffset, m.entry.Size)
		if err := sink.WriteEntry(m.entry, sr); err != nil {
			return err
		}
	}
	return nil
}
