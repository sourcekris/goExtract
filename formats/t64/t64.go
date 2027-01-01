// Package t64 implements native extraction for Commodore 64 T64 tape archive
// containers (C64S tape image files).
package t64

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headerSize   = 64
	dirEntrySize = 32
)

func init() {
	format.Register(&Format{})
}

type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "t64" }
func (f *Format) Name() string         { return "Commodore 64 T64 Tape Archive" }
func (f *Format) Extensions() []string { return []string{"t64"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name      string
	loadAddr  [2]byte
	hasLoad   bool
	dataOff   int64
	dataLen   int64
	entryType byte
}

func petsciiToASCII(raw []byte) string {
	// Trim trailing spaces and NULs.
	end := len(raw)
	for end > 0 && (raw[end-1] == ' ' || raw[end-1] == 0x00 || raw[end-1] == 0xA0) {
		end--
	}
	var sb strings.Builder
	for _, b := range raw[:end] {
		switch {
		case b >= 0xC1 && b <= 0xDA:
			sb.WriteByte(b - 0xC1 + 'A')
		case b >= 0x61 && b <= 0x7A:
			sb.WriteByte(b - 0x61 + 'A')
		case b >= 0x20 && b <= 0x7E:
			if b == '/' || b == '\\' {
				sb.WriteByte('_')
			} else {
				sb.WriteByte(b)
			}
		default:
			sb.WriteByte('_')
		}
	}
	return strings.TrimSpace(sb.String())
}

func hasT64Magic(hdr []byte) bool {
	if len(hdr) < 32 {
		return false
	}
	// Standard C64S / VICE T64 signatures start with "C64" and contain "tape" (case-insensitive),
	// excluding raw pulse images ("C64-TAPE-RAW").
	if !bytes.HasPrefix(hdr[:32], []byte("C64")) {
		return false
	}
	if bytes.HasPrefix(hdr[:32], []byte("C64-TAPE-RAW")) {
		return false
	}
	low := strings.ToLower(string(hdr[:32]))
	return strings.Contains(low, "tape")
}

func parseArchive(r io.ReaderAt, size int64) ([]member, uint16, error) {
	if size < headerSize+dirEntrySize {
		return nil, 0, errors.New("t64: file too short")
	}
	hdr, err := archiveutil.ReadSlice(r, size, 0, headerSize)
	if err != nil {
		return nil, 0, err
	}
	if !hasT64Magic(hdr) {
		return nil, 0, errors.New("t64: invalid signature")
	}
	ver := binary.LittleEndian.Uint16(hdr[32:34])
	if ver != 0x0100 && ver != 0x0101 && ver != 0x0200 {
		return nil, 0, fmt.Errorf("t64: unsupported version 0x%04x", ver)
	}
	maxEntries := int(binary.LittleEndian.Uint16(hdr[34:36]))
	if maxEntries == 0 {
		maxEntries = 1
	}
	if maxEntries > 4096 {
		return nil, 0, fmt.Errorf("t64: excessive directory entries %d", maxEntries)
	}

	// Some buggy T64 writers (e.g. C64S) store a larger maxEntries than the space
	// before the first member's data offset; cap the directory read to available file size
	// and trim against the smallest valid member offset.
	availEntries := int((size - headerSize) / dirEntrySize)
	if maxEntries > availEntries {
		maxEntries = availEntries
	}
	dirBuf, err := archiveutil.ReadSlice(r, size, headerSize, int64(maxEntries)*dirEntrySize)
	if err != nil {
		return nil, 0, err
	}

	type rawEntry struct {
		idx       int
		c64sType  byte
		fileType  byte
		loadAddr  uint16
		endAddr   uint16
		offset    int64
		nameBytes []byte
	}

	var raws []rawEntry
	minDataOff := size
	for i := 0; i < maxEntries; i++ {
		if int64(headerSize+i*dirEntrySize) >= minDataOff {
			break
		}
		e := dirBuf[i*dirEntrySize : (i+1)*dirEntrySize]
		ct := e[0]
		if ct == 0 {
			continue
		}
		ft := e[1]
		la := binary.LittleEndian.Uint16(e[2:4])
		ea := binary.LittleEndian.Uint16(e[4:6])
		off := int64(binary.LittleEndian.Uint32(e[8:12]))
		if off < headerSize+dirEntrySize || off >= size {
			continue
		}
		if off < minDataOff {
			minDataOff = off
		}
		raws = append(raws, rawEntry{
			idx:       i,
			c64sType:  ct,
			fileType:  ft,
			loadAddr:  la,
			endAddr:   ea,
			offset:    off,
			nameBytes: e[16:32],
		})
	}

	if len(raws) == 0 {
		return nil, 0, errors.New("t64: no valid entries")
	}

	// Build sorted offset list to compute fallback sizes for snapshots / buggy endAddr entries.
	sortedOffs := make([]int64, len(raws))
	for i, re := range raws {
		sortedOffs[i] = re.offset
	}
	sort.Slice(sortedOffs, func(i, j int) bool { return sortedOffs[i] < sortedOffs[j] })

	nextOffsetAfter := func(off int64) int64 {
		for _, o := range sortedOffs {
			if o > off {
				return o
			}
		}
		return size
	}

	usedNames := make(map[string]int)
	members := make([]member, 0, len(raws))
	for _, re := range raws {
		base := petsciiToASCII(re.nameBytes)
		if base == "" {
			base = fmt.Sprintf("entry_%03d", re.idx)
		}
		ext := ".prg"
		hasLoad := true
		if re.c64sType >= 2 {
			ext = ".frz"
			hasLoad = false
		}
		name, err := archiveutil.CleanName([]byte(base + ext))
		if err != nil {
			name = fmt.Sprintf("entry_%03d%s", re.idx, ext)
		}
		if cnt := usedNames[strings.ToLower(name)]; cnt > 0 {
			name = fmt.Sprintf("%s_%d%s", strings.TrimSuffix(name, ext), cnt, ext)
		}
		usedNames[strings.ToLower(name)]++

		var dataLen int64
		if hasLoad && re.endAddr > re.loadAddr {
			dataLen = int64(re.endAddr - re.loadAddr)
			// Classic C64S 1-file bug: endAddr hardcoded to 0xC3C6 even when file is shorter.
			if re.offset+dataLen > size {
				dataLen = nextOffsetAfter(re.offset) - re.offset
			}
		} else {
			dataLen = nextOffsetAfter(re.offset) - re.offset
		}
		if dataLen < 0 || re.offset+dataLen > size {
			continue
		}

		var laBytes [2]byte
		binary.LittleEndian.PutUint16(laBytes[:], re.loadAddr)
		members = append(members, member{
			name:      name,
			loadAddr:  laBytes,
			hasLoad:   hasLoad,
			dataOff:   re.offset,
			dataLen:   dataLen,
			entryType: re.c64sType,
		})
	}
	if len(members) == 0 {
		return nil, 0, errors.New("t64: no extractable members")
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
		Variant:    fmt.Sprintf("v%d.%02d", ver>>8, ver&0xFF),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		sz := m.dataLen
		if m.hasLoad {
			sz += 2
		}
		out[i] = format.Entry{
			Name:           m.name,
			Size:           sz,
			CompressedSize: m.dataLen,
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
		outSz := m.dataLen
		if m.hasLoad {
			outSz += 2
		}
		if _, err := archiveutil.CheckOutputSize(outSz, 0); err != nil {
			return fmt.Errorf("t64: %s: %w", m.name, err)
		}
		raw, err := archiveutil.ReadSlice(r, size, m.dataOff, m.dataLen)
		if err != nil {
			return fmt.Errorf("t64: %s: %w", m.name, err)
		}
		var payload []byte
		if m.hasLoad {
			payload = make([]byte, 2+len(raw))
			payload[0] = m.loadAddr[0]
			payload[1] = m.loadAddr[1]
			copy(payload[2:], raw)
		} else {
			payload = raw
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(payload)),
			CompressedSize: m.dataLen,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(payload)); err != nil {
			return err
		}
	}
	return nil
}
