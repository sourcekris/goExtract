// Package d64 implements file extraction for Commodore 64 1541 (.d64) floppy
// disk images.
package d64

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	size35Track      = 683 * 256        // 174,848
	size35TrackPad   = 684 * 256        // 175,104 (35-track with 1 extra sector)
	size35TrackErr   = 683*256 + 683    // 175,531
	size40Track      = 768 * 256        // 196,608
	size40TrackErr   = 768*256 + 768    // 197,376
	bamSectorOffset  = 357 * 256        // Track 18, Sector 0 = 91,392

	ftypeSEQ = 1
	ftypePRG = 2
	ftypeUSR = 3
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Commodore 64 D64 disk images.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "d64" }
func (f *Format) Name() string         { return "Commodore 64 Disk Image (D64)" }
func (f *Format) Extensions() []string { return []string{"d64"} }
func (f *Format) Headerless() bool     { return false }

func tracksForSize(size int64) int {
	switch size {
	case size35Track, size35TrackPad, size35TrackErr:
		return 35
	case size40Track, size40TrackErr:
		return 40
	default:
		return 0
	}
}

func sectorsInTrack(track int) int {
	switch {
	case track >= 1 && track <= 17:
		return 21
	case track >= 18 && track <= 24:
		return 19
	case track >= 25 && track <= 30:
		return 18
	case track >= 31 && track <= 40:
		return 17
	default:
		return 0
	}
}

func sectorOffset(track, sector, maxTrack int) (int64, bool) {
	if track < 1 || track > maxTrack {
		return 0, false
	}
	nSec := sectorsInTrack(track)
	if sector < 0 || sector >= nSec {
		return 0, false
	}
	idx := 0
	for t := 1; t < track; t++ {
		idx += sectorsInTrack(t)
	}
	return int64(idx+sector) * 256, true
}

func petsciiName(raw []byte) string {
	end := 0
	for i := len(raw) - 1; i >= 0; i-- {
		if raw[i] != 0xA0 && raw[i] != 0x00 {
			end = i + 1
			break
		}
	}
	var sb strings.Builder
	for _, b := range raw[:end] {
		switch {
		case b >= 0x41 && b <= 0x5A:
			sb.WriteByte(b)
		case b >= 0xC1 && b <= 0xDA:
			sb.WriteByte(b - 0x80)
		case b >= 0x20 && b <= 0x7E && b != '/' && b != '\\':
			sb.WriteByte(b)
		default:
			sb.WriteByte('_')
		}
	}
	s := strings.TrimSpace(sb.String())
	if s == "" || s == "." || s == ".." {
		return "unnamed"
	}
	return s
}

type d64Entry struct {
	name     string
	fileType byte
	track    int
	sector   int
	nSectors int
}

func validateBAM(r io.ReaderAt, size int64) (int, int, int, error) {
	maxTrack := tracksForSize(size)
	if maxTrack == 0 {
		return 0, 0, 0, fmt.Errorf("d64: unsupported image size %d", size)
	}
	var bam [256]byte
	if _, err := r.ReadAt(bam[:], bamSectorOffset); err != nil {
		return 0, 0, 0, err
	}
	// Standard 1541 BAM at Track 18 Sector 0:
	//   [0]=18 (dir track), [1]=1 (dir sector), [2]='A' (0x41 DOS version), [3]=0x00 (double-sided flag)
	//   [0xA0..0xA1] = 0xA0 shifted spaces, [0xA4] = 0xA0, [0xA5..0xA6] = "2A" (DOS type)
	dirTrk := int(bam[0])
	dirSec := int(bam[1])
	if dirTrk == 18 && dirSec == 1 && bam[2] == 0x41 && bam[3] == 0x00 {
		return maxTrack, dirTrk, dirSec, nil
	}
	// Some 1541 disks omit bam[0..1] or have non-standard bam[2], check canonical 0xA0/2A markers.
	if bam[2] == 0x41 && bam[0xA0] == 0xA0 && bam[0xA1] == 0xA0 && bam[0xA5] == '2' && bam[0xA6] == 'A' {
		if dirTrk < 1 || dirTrk > maxTrack {
			dirTrk, dirSec = 18, 1
		}
		return maxTrack, dirTrk, dirSec, nil
	}
	return 0, 0, 0, fmt.Errorf("d64: invalid 1541 BAM header")
}

func parseDirectory(r io.ReaderAt, size int64) (int, []d64Entry, error) {
	maxTrack, curT, curS, err := validateBAM(r, size)
	if err != nil {
		return 0, nil, err
	}

	var entries []d64Entry
	seen := make(map[int64]bool)
	usedNames := make(map[string]int)
	uniqueName := func(base, ext string) string {
		full := base + "." + ext
		if n, exists := usedNames[full]; !exists {
			usedNames[full] = 1
			return full
		} else {
			usedNames[full] = n + 1
			return fmt.Sprintf("%s_%d.%s", base, n, ext)
		}
	}

	var sec [256]byte
	for steps := 0; steps < 200; steps++ {
		off, ok := sectorOffset(curT, curS, maxTrack)
		if !ok || seen[off] {
			break
		}
		seen[off] = true
		if _, err := r.ReadAt(sec[:], off); err != nil {
			return 0, nil, err
		}
		nextT := int(sec[0])
		nextS := int(sec[1])

		for i := 0; i < 8; i++ {
			rec := sec[i*32 : (i+1)*32]
			ft := rec[2] & 0x07
			if ft != ftypeSEQ && ft != ftypePRG && ft != ftypeUSR {
				continue
			}
			fTrk := int(rec[3])
			fSec := int(rec[4])
			if _, ok := sectorOffset(fTrk, fSec, maxTrack); !ok {
				continue
			}
			nSec := int(binary.LittleEndian.Uint16(rec[30:32]))
			if nSec == 0 {
				continue
			}
			ext := "bin"
			switch ft {
			case ftypeSEQ:
				ext = "seq"
			case ftypePRG:
				ext = "prg"
			case ftypeUSR:
				ext = "usr"
			}
			entries = append(entries, d64Entry{
				name:     uniqueName(petsciiName(rec[5:21]), ext),
				fileType: ft,
				track:    fTrk,
				sector:   fSec,
				nSectors: nSec,
			})
		}

		if nextT == 0 {
			break
		}
		curT, curS = nextT, nextS
	}
	return maxTrack, entries, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, _, _, err := validateBAM(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "C64 D64",
	}
}

func readFileChain(r io.ReaderAt, maxTrack int, e d64Entry) ([]byte, error) {
	var out bytes.Buffer
	seen := make(map[int64]bool)
	curT, curS := e.track, e.sector
	var sec [256]byte

	limit := e.nSectors
	if limit < 1 {
		limit = 1
	}
	if limit > 800 {
		limit = 800
	}
	for written := 0; written < limit; written++ {
		off, ok := sectorOffset(curT, curS, maxTrack)
		if !ok || seen[off] {
			break
		}
		seen[off] = true
		if _, err := r.ReadAt(sec[:], off); err != nil {
			return nil, err
		}
		nextT := int(sec[0])
		nextS := int(sec[1])
		amt := 254
		if nextT == 0 && nextS >= 1 {
			amt = nextS - 1
			if amt > 254 {
				amt = 254
			}
		}
		out.Write(sec[2 : 2+amt])
		if _, err := archiveutil.CheckOutputSize(int64(out.Len()), 0); err != nil {
			return nil, fmt.Errorf("d64: %w", err)
		}
		if nextT < 1 {
			break
		}
		curT, curS = nextT, nextS
	}
	return out.Bytes(), nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	maxTrack, entries, err := parseDirectory(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(entries))
	for i, e := range entries {
		data, err := readFileChain(r, maxTrack, e)
		sz := int64(e.nSectors) * 254
		if err == nil {
			sz = int64(len(data))
		}
		out[i] = format.Entry{
			Name:           e.name,
			Size:           sz,
			CompressedSize: sz,
			Method:         "1541-DOS",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	maxTrack, entries, err := parseDirectory(r, size)
	if err != nil {
		return err
	}
	for _, e := range entries {
		data, err := readFileChain(r, maxTrack, e)
		if err != nil {
			return fmt.Errorf("d64: %q: %w", e.name, err)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           e.name,
			Size:           int64(len(data)),
			CompressedSize: int64(len(data)),
			Method:         "1541-DOS",
		}, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
