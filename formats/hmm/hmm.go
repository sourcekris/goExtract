package hmm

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

// Format implements HMMSYS PackFile (.pak) extraction.
//
// Layout (40-byte header + prefix-compressed file directory + raw file data):
//   - [0..16]  "HMMSYS PackFile\n"
//   - [16..20] 0x0000001A (LE uint32 = 26)
//   - [20..32] 12 reserved/NUL bytes
//   - [32..36] numFiles (LE uint32)
//   - [36..40] dirLen   (LE uint32)
//   - [40..40+dirLen] numFiles entries:
//       fnameLen (uint8), reuseLen (uint8), fnamePart[fnameLen-reuseLen],
//       fileOffset (LE uint32), fileLen (LE uint32)
type Format struct{}

func (f *Format) ID() string           { return "hmm" }
func (f *Format) Name() string         { return "HMMSYS PackFile" }
func (f *Format) Extensions() []string { return []string{"pak"} }
func (f *Format) Headerless() bool     { return false }

const (
	hmmMagic      = "HMMSYS PackFile\n"
	hmmVersion    = 0x0000001A
	hmmHeaderSize = 40
	maxFiles      = 1_000_000
	maxDirBytes   = 64 << 20
)

type hmmMember struct {
	entry      format.Entry
	dataOffset int64
}

func parseArchive(r io.ReaderAt, size int64) ([]hmmMember, error) {
	if size < hmmHeaderSize {
		return nil, fmt.Errorf("hmm: archive too small (%d bytes)", size)
	}
	var hdr [hmmHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("hmm: read header: %w", err)
	}
	if string(hdr[0:16]) != hmmMagic {
		return nil, fmt.Errorf("hmm: invalid magic")
	}
	if binary.LittleEndian.Uint32(hdr[16:20]) != hmmVersion {
		return nil, fmt.Errorf("hmm: unexpected header tag")
	}
	numFiles := binary.LittleEndian.Uint32(hdr[32:36])
	dirLen := binary.LittleEndian.Uint32(hdr[36:40])
	if numFiles > maxFiles || dirLen > maxDirBytes {
		return nil, fmt.Errorf("hmm: unreasonable directory (%d files, %d bytes)", numFiles, dirLen)
	}
	if int64(hmmHeaderSize)+int64(dirLen) > size {
		return nil, fmt.Errorf("hmm: directory exceeds archive size")
	}

	dir, err := archiveutil.ReadSlice(r, size, hmmHeaderSize, int64(dirLen))
	if err != nil {
		return nil, fmt.Errorf("hmm: read directory: %w", err)
	}

	members := make([]hmmMember, 0, numFiles)
	var prevName []byte
	pos := 0
	for i := uint32(0); i < numFiles; i++ {
		if pos+2 > len(dir) {
			return nil, fmt.Errorf("hmm: truncated directory entry %d", i)
		}
		fnameLen := int(dir[pos])
		reuseLen := int(dir[pos+1])
		pos += 2
		if reuseLen > fnameLen || reuseLen > len(prevName) {
			return nil, fmt.Errorf("hmm: invalid prefix reuse (%d/%d) at entry %d", reuseLen, fnameLen, i)
		}
		partLen := fnameLen - reuseLen
		if pos+partLen+8 > len(dir) {
			return nil, fmt.Errorf("hmm: truncated entry %d payload", i)
		}
		fullRaw := make([]byte, fnameLen)
		copy(fullRaw[:reuseLen], prevName[:reuseLen])
		copy(fullRaw[reuseLen:], dir[pos:pos+partLen])
		pos += partLen
		prevName = fullRaw

		fileOff := int64(binary.LittleEndian.Uint32(dir[pos : pos+4]))
		fileLen := int64(binary.LittleEndian.Uint32(dir[pos+4 : pos+8]))
		pos += 8

		if fileOff < 0 || fileLen < 0 || fileOff > size || fileLen > size-fileOff {
			return nil, fmt.Errorf("hmm: entry %d data [%d..%d) out of bounds", i, fileOff, fileOff+fileLen)
		}
		name, err := archiveutil.CleanName(fullRaw)
		if err != nil {
			return nil, fmt.Errorf("hmm: entry %d name: %w", i, err)
		}
		members = append(members, hmmMember{
			entry: format.Entry{
				Name:           name,
				Size:           fileLen,
				CompressedSize: fileLen,
				Method:         "Store",
			},
			dataOffset: fileOff,
		})
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < hmmHeaderSize {
		return format.ProbeResult{}
	}
	var hdr [20]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if string(hdr[0:16]) != hmmMagic || binary.LittleEndian.Uint32(hdr[16:20]) != hmmVersion {
		return format.ProbeResult{}
	}
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "HMMSYS PackFile",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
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
	members, err := parseArchive(r, size)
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
