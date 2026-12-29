package c64lbr

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements Commodore 64 LBR (.lbr, "DWB" header) archive extraction.
//
// Layout (C64 LBR specification rev 1.3):
//   - "DWB" + space-padded decimal file count + '\r' (0x0D)
//   - For each file:
//       <filename> + '\r'
//       <typeChar> ('P'/'S'/'U'/'R') + '\r'
//       <space-padded decimal byte length> + '\r'
//   - Concatenated raw payloads of all files immediately following the directory.
type Format struct{}

func (f *Format) ID() string           { return "c64lbr" }
func (f *Format) Name() string         { return "Commodore 64 LBR Archive" }
func (f *Format) Extensions() []string { return []string{"lbr"} }
func (f *Format) Headerless() bool     { return false }

const (
	c64LBRMagic   = "DWB"
	maxHeaderRead = 1 << 20
	maxEntries    = 10_000
)

type lbrMember struct {
	entry      format.Entry
	dataOffset int64
}

func readCRLine(buf []byte, pos int) (string, int, error) {
	if pos >= len(buf) {
		return "", pos, fmt.Errorf("c64lbr: unexpected EOF in directory")
	}
	idx := bytes.IndexByte(buf[pos:], '\r')
	if idx < 0 {
		return "", pos, fmt.Errorf("c64lbr: missing CR terminator")
	}
	line := string(buf[pos : pos+idx])
	return line, pos + idx + 1, nil
}

func c64TypeName(t string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(t)) {
	case "P":
		return "PRG", true
	case "S":
		return "SEQ", true
	case "U":
		return "USR", true
	case "R":
		return "REL", true
	default:
		return "", false
	}
}

func parseArchive(r io.ReaderAt, size int64) ([]lbrMember, error) {
	if size < 6 {
		return nil, fmt.Errorf("c64lbr: archive too small (%d bytes)", size)
	}
	var magic [3]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return nil, err
	}
	if string(magic[:]) != c64LBRMagic {
		return nil, fmt.Errorf("c64lbr: invalid magic")
	}

	hdrLen := size
	if hdrLen > maxHeaderRead {
		hdrLen = maxHeaderRead
	}
	hdrBuf := make([]byte, int(hdrLen))
	if _, err := r.ReadAt(hdrBuf, 0); err != nil {
		return nil, err
	}

	countLine, pos, err := readCRLine(hdrBuf, 3)
	if err != nil {
		return nil, err
	}
	countStr := strings.TrimSpace(countLine)
	count, err := strconv.Atoi(countStr)
	if err != nil || count <= 0 || count > maxEntries {
		return nil, fmt.Errorf("c64lbr: invalid file count %q", countLine)
	}

	type rawEntry struct {
		name     string
		fileType string
		size     int64
	}
	raws := make([]rawEntry, 0, count)
	var totalPayload int64
	for i := 0; i < count; i++ {
		rawName, nextPos, err := readCRLine(hdrBuf, pos)
		if err != nil {
			return nil, fmt.Errorf("c64lbr: entry %d name: %w", i, err)
		}
		typeLine, nextPos, err := readCRLine(hdrBuf, nextPos)
		if err != nil {
			return nil, fmt.Errorf("c64lbr: entry %d type: %w", i, err)
		}
		sizeLine, nextPos, err := readCRLine(hdrBuf, nextPos)
		if err != nil {
			return nil, fmt.Errorf("c64lbr: entry %d size: %w", i, err)
		}
		pos = nextPos

		ft, ok := c64TypeName(typeLine)
		if !ok {
			return nil, fmt.Errorf("c64lbr: invalid C64 file type %q at entry %d", typeLine, i)
		}
		sz, err := strconv.ParseInt(strings.TrimSpace(sizeLine), 10, 64)
		if err != nil || sz < 0 {
			return nil, fmt.Errorf("c64lbr: invalid file size %q at entry %d", sizeLine, i)
		}
		name, err := archiveutil.CleanName([]byte(rawName))
		if err != nil {
			return nil, fmt.Errorf("c64lbr: entry %d name: %w", i, err)
		}
		raws = append(raws, rawEntry{name: name, fileType: ft, size: sz})
		totalPayload += sz
		if totalPayload < 0 || int64(pos)+totalPayload > size {
			return nil, fmt.Errorf("c64lbr: payloads exceed archive size (%d + %d > %d)", pos, totalPayload, size)
		}
	}

	// Ensure no huge trailing mismatch that would suggest a false positive.
	// Real C64 LBR archives either end right at pos+totalPayload, have up to
	// 512 bytes of disk padding, or up to 1024 bytes of 1K-XMODEM 0x1A/0x00 padding.
	trailing := size - (int64(pos) + totalPayload)
	if trailing > 512 {
		if trailing > 1024 {
			return nil, fmt.Errorf("c64lbr: unexpected trailing bytes (%d)", trailing)
		}
		pad := make([]byte, int(trailing))
		if _, err := r.ReadAt(pad, int64(pos)+totalPayload); err != nil {
			return nil, err
		}
		for _, b := range pad {
			if b != 0x1a && b != 0x00 {
				return nil, fmt.Errorf("c64lbr: unexpected trailing bytes (%d)", trailing)
			}
		}
	}

	members := make([]lbrMember, 0, len(raws))
	dataOff := int64(pos)
	for _, re := range raws {
		members = append(members, lbrMember{
			entry: format.Entry{
				Name:           re.name,
				Size:           re.size,
				CompressedSize: re.size,
				Method:         "Store (" + re.fileType + ")",
			},
			dataOffset: dataOff,
		})
		dataOff += re.size
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	members, err := parseArchive(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "C64 LBR (DWB)",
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
