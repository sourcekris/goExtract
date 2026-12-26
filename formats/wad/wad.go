package wad

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	wadHeaderSize = 12
	wadLumpSize   = 16
	maxWadLumps   = 100000
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Doom / idTech 1 WAD (.wad) archives
// (IWAD and PWAD).
type Format struct{}

func (f *Format) ID() string           { return "wad" }
func (f *Format) Name() string         { return "Doom WAD" }
func (f *Format) Extensions() []string { return []string{"wad"} }
func (f *Format) Headerless() bool     { return false }

type wadLump struct {
	name   string
	offset int64
	size   int64
}

func parseWAD(r io.ReaderAt, size int64) (variant string, lumps []wadLump, err error) {
	if size < wadHeaderSize {
		return "", nil, errors.New("wad: file too small")
	}
	var hdr [wadHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return "", nil, err
	}
	sig := string(hdr[0:4])
	if sig != "IWAD" && sig != "PWAD" {
		return "", nil, errors.New("wad: invalid magic")
	}
	numLumps := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	dirOff := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	if numLumps < 1 || numLumps > maxWadLumps {
		return "", nil, fmt.Errorf("wad: invalid lump count %d", numLumps)
	}
	dirLen := numLumps * wadLumpSize
	if dirOff < wadHeaderSize || dirOff > size || dirLen > size-dirOff {
		return "", nil, fmt.Errorf("wad: directory [%d..%d) out of bounds", dirOff, dirOff+dirLen)
	}
	dirBuf, err := archiveutil.ReadSlice(r, size, dirOff, dirLen)
	if err != nil {
		return "", nil, err
	}

	seen := make(map[string]int, int(numLumps))
	lumps = make([]wadLump, 0, int(numLumps))
	for i := int64(0); i < numLumps; i++ {
		rec := dirBuf[i*wadLumpSize : (i+1)*wadLumpSize]
		lOff := int64(binary.LittleEndian.Uint32(rec[0:4]))
		lSize := int64(binary.LittleEndian.Uint32(rec[4:8]))
		rawName := rec[8:16]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		for _, c := range rawName {
			if c < 0x20 || c > 0x7E {
				return "", nil, fmt.Errorf("wad: invalid lump name byte 0x%02X", c)
			}
		}
		base := strings.TrimSpace(string(rawName))
		if base == "" {
			base = fmt.Sprintf("lump_%04d", i)
		}
		if lSize > 0 {
			if lOff < 0 || lOff > size || lSize > size-lOff {
				return "", nil, fmt.Errorf("wad: lump %q out of bounds", base)
			}
		}
		// Disambiguate repeated lump names (e.g. THINGS/LINEDEFS across maps).
		seen[base]++
		name := base
		if seen[base] > 1 {
			name = fmt.Sprintf("%s_%d", base, seen[base])
		}
		lumps = append(lumps, wadLump{name: name, offset: lOff, size: lSize})
	}
	return sig, lumps, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	sig, _, err := parseWAD(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: sig}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	_, lumps, err := parseWAD(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(lumps))
	for i, l := range lumps {
		out[i] = format.Entry{
			Name:           l.name,
			Size:           l.size,
			CompressedSize: l.size,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	_, lumps, err := parseWAD(r, size)
	if err != nil {
		return err
	}
	for _, l := range lumps {
		if _, err := archiveutil.CheckOutputSize(l.size, 0); err != nil {
			return fmt.Errorf("wad: %w", err)
		}
		entry := format.Entry{
			Name:           l.name,
			Size:           l.size,
			CompressedSize: l.size,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, io.NewSectionReader(r, l.offset, l.size)); err != nil {
			return err
		}
	}
	return nil
}
