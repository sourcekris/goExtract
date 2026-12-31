// Package msa implements extraction for Atari ST Magic Shadow Archiver (.msa)
// RLE-compressed floppy disk images.
package msa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic0     = 0x0e
	magic1     = 0x0f
	sectorSize = 512
	headerSize = 10
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Atari ST MSA disk images.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "msa" }
func (f *Format) Name() string         { return "Atari ST Magic Shadow Archiver (MSA)" }
func (f *Format) Extensions() []string { return []string{"msa"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	sectorsPerTrack uint16
	sides           uint16
	startTrack      uint16
	endTrack        uint16
	trackBytes      int
	totalBytes      int64
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < headerSize+2 {
		return nil, fmt.Errorf("msa: file too short")
	}
	var head [headerSize]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if head[0] != magic0 || head[1] != magic1 {
		return nil, fmt.Errorf("msa: invalid magic")
	}
	spt := binary.BigEndian.Uint16(head[2:4])
	sidesM1 := binary.BigEndian.Uint16(head[4:6])
	startTrk := binary.BigEndian.Uint16(head[6:8])
	endTrk := binary.BigEndian.Uint16(head[8:10])

	if spt < 1 || spt > 36 || sidesM1 > 1 || startTrk > endTrk || endTrk > 100 {
		return nil, fmt.Errorf("msa: invalid geometry (spt=%d sides=%d tracks=%d..%d)", spt, sidesM1+1, startTrk, endTrk)
	}
	sides := sidesM1 + 1
	trackBytes := int(spt) * sectorSize
	numTracks := int(endTrk-startTrk+1) * int(sides)
	totalBytes := int64(endTrk+1) * int64(sides) * int64(trackBytes)
	if _, err := archiveutil.CheckOutputSize(totalBytes, 0); err != nil {
		return nil, err
	}

	// Walk every track length header to confirm structural integrity and avoid false positives.
	pos := int64(headerSize)
	var lenBuf [2]byte
	for i := 0; i < numTracks; i++ {
		if pos+2 > size {
			return nil, fmt.Errorf("msa: truncated track header %d", i)
		}
		if _, err := r.ReadAt(lenBuf[:], pos); err != nil {
			return nil, err
		}
		trkLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if trkLen == 0 || trkLen > trackBytes {
			return nil, fmt.Errorf("msa: invalid track %d length %d (max %d)", i, trkLen, trackBytes)
		}
		pos += 2 + int64(trkLen)
		if pos > size {
			return nil, fmt.Errorf("msa: track %d exceeds file size", i)
		}
	}
	// Reject unrelated files with trailing garbage beyond tiny alignment padding.
	if size-pos > 4 {
		return nil, fmt.Errorf("msa: %d unexpected trailing bytes", size-pos)
	}

	return &header{
		sectorsPerTrack: spt,
		sides:           sides,
		startTrack:      startTrk,
		endTrack:        endTrk,
		trackBytes:      trackBytes,
		totalBytes:      totalBytes,
	}, nil
}

func decode(data []byte, h *header) ([]byte, error) {
	out, err := archiveutil.AllocOutput(h.totalBytes)
	if err != nil {
		return nil, err
	}
	pos := headerSize
	for cyl := int(h.startTrack); cyl <= int(h.endTrack); cyl++ {
		for side := 0; side < int(h.sides); side++ {
			if pos+2 > len(data) {
				return nil, fmt.Errorf("msa: unexpected EOF at track %d/%d", cyl, side)
			}
			trkLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			pos += 2
			if trkLen > h.trackBytes || pos+trkLen > len(data) {
				return nil, fmt.Errorf("msa: invalid track length %d at track %d/%d", trkLen, cyl, side)
			}
			dstOff := (cyl*int(h.sides) + side) * h.trackBytes
			dst := out[dstOff : dstOff+h.trackBytes]
			if trkLen == h.trackBytes {
				copy(dst, data[pos:pos+trkLen])
				pos += trkLen
				continue
			}
			src := data[pos : pos+trkLen]
			pos += trkLen
			si, di := 0, 0
			for di < h.trackBytes {
				if si >= len(src) {
					return nil, fmt.Errorf("msa: truncated RLE track %d/%d", cyl, side)
				}
				b := src[si]
				si++
				if b != 0xe5 {
					dst[di] = b
					di++
					continue
				}
				if si+3 > len(src) {
					return nil, fmt.Errorf("msa: truncated RLE run in track %d/%d", cyl, side)
				}
				val := src[si]
				run := int(binary.BigEndian.Uint16(src[si+1 : si+3]))
				si += 3
				if run == 0 || di+run > h.trackBytes {
					return nil, fmt.Errorf("msa: RLE run overflow (%d) in track %d/%d", run, cyl, side)
				}
				for k := 0; k < run; k++ {
					dst[di] = val
					di++
				}
			}
			if si != len(src) {
				return nil, fmt.Errorf("msa: %d unconsumed bytes in track %d/%d", len(src)-si, cyl, side)
			}
		}
	}
	return out, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "disk.st"
	}
	low := strings.ToLower(base)
	if strings.HasSuffix(low, ".msa") && len(base) > 4 {
		return base[:len(base)-4] + ".st"
	}
	return base + ".st"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           h.totalBytes,
		CompressedSize: size,
		Method:         "MSA-RLE",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return err
	}
	raw, err := decode(data, h)
	if err != nil {
		return err
	}
	entry := format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: size,
		Method:         "MSA-RLE",
	}
	return sink.WriteEntry(entry, bytes.NewReader(raw))
}
