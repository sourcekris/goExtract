// Package atr implements file extraction for Atari 8-bit DOS (.atr) floppy
// disk images.
package atr

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Atari 8-bit ATR disk images.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "atr" }
func (f *Format) Name() string         { return "Atari 8-bit Disk Image (ATR)" }
func (f *Format) Extensions() []string { return []string{"atr"} }
func (f *Format) Headerless() bool     { return false }

type atrHeader struct {
	imageSize  int64
	sectorSize int64
}

func parseHeader(r io.ReaderAt, size int64) (*atrHeader, error) {
	if size < 16+384 {
		return nil, fmt.Errorf("atr: file too short")
	}
	var hdr [16]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if hdr[0] != 0x96 || hdr[1] != 0x02 {
		return nil, fmt.Errorf("atr: invalid NICKATARI signature")
	}
	for _, b := range hdr[7:15] {
		if b != 0 {
			return nil, fmt.Errorf("atr: non-zero reserved header byte")
		}
	}
	if hdr[15] > 1 {
		return nil, fmt.Errorf("atr: invalid flags byte 0x%02x", hdr[15])
	}
	secSize := int64(binary.LittleEndian.Uint16(hdr[4:6]))
	if secSize != 128 && secSize != 256 {
		return nil, fmt.Errorf("atr: unsupported sector size %d", secSize)
	}
	imgLo := int64(binary.LittleEndian.Uint16(hdr[2:4]))
	imgHi := int64(hdr[6])
	imgBytes := 16 * (imgLo + 65536*imgHi)
	if imgBytes < 384 || imgBytes%128 != 0 || 16+imgBytes > size+16 || size-(16+imgBytes) > 512 {
		return nil, fmt.Errorf("atr: image size %d does not match file size %d", imgBytes, size)
	}
	return &atrHeader{
		imageSize:  imgBytes,
		sectorSize: secSize,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "Atari ATR",
	}
}

func sectorPosAndSize(secNum, diskSecSize int64) (int64, int64) {
	sz := diskSecSize
	off := (secNum - 1) * diskSecSize
	if diskSecSize == 256 {
		if secNum <= 3 {
			sz = 128
			off = (secNum - 1) * 128
		} else {
			off -= 3 * 128
		}
	}
	return 16 + off, sz
}

type atrEntry struct {
	name        string
	startSector int64
	sectorCount int64
}

func cleanAtariPart(raw []byte) string {
	var sb strings.Builder
	for _, b := range raw {
		b &= 0x7F
		if b >= 0x20 && b <= 0x7E && b != '/' && b != '\\' {
			sb.WriteByte(b)
		}
	}
	return strings.TrimSpace(sb.String())
}

func parseDirectory(r io.ReaderAt, size int64, hdr *atrHeader) ([]atrEntry, error) {
	// Atari DOS 2.0/2.5 directory occupies sectors 361..368 (8 sectors x 8 entries of 16B).
	var entries []atrEntry
	usedNames := make(map[string]int)
	uniqueName := func(name string) string {
		if n, exists := usedNames[name]; !exists {
			usedNames[name] = 1
			return name
		} else {
			usedNames[name] = n + 1
			return fmt.Sprintf("%s_%d", name, n)
		}
	}

	entriesPerSec := int(hdr.sectorSize / 16)
	if entriesPerSec > 8 {
		entriesPerSec = 8
	}

	for sIdx := int64(0); sIdx < 8; sIdx++ {
		sPos, sSz := sectorPosAndSize(361+sIdx, hdr.sectorSize)
		if sPos+sSz > size {
			break
		}
		secBuf := make([]byte, sSz)
		if _, err := r.ReadAt(secBuf, sPos); err != nil {
			return nil, err
		}
		for eIdx := 0; eIdx < entriesPerSec; eIdx++ {
			rec := secBuf[eIdx*16 : (eIdx+1)*16]
			flags := rec[0]
			if flags == 0 || flags&0x80 != 0 || flags&0x40 == 0 {
				continue // empty, deleted, or not in-use
			}
			secCnt := int64(binary.LittleEndian.Uint16(rec[1:3]))
			startSec := int64(binary.LittleEndian.Uint16(rec[3:5]))
			if startSec < 1 || startSec > 1040 || secCnt < 0 || secCnt > 1040 {
				continue
			}
			stem := cleanAtariPart(rec[5:13])
			ext := cleanAtariPart(rec[13:16])
			if stem == "" {
				stem = fmt.Sprintf("FILE_%02d", len(entries))
			}
			name := stem
			if ext != "" {
				name = stem + "." + ext
			}
			entries = append(entries, atrEntry{
				name:        uniqueName(name),
				startSector: startSec,
				sectorCount: secCnt,
			})
		}
	}
	return entries, nil
}

func readFileChain(r io.ReaderAt, size int64, hdr *atrHeader, e atrEntry) ([]byte, error) {
	var out bytes.Buffer
	seen := make(map[int64]bool)
	cur := e.startSector
	for i := int64(0); i < e.sectorCount && cur >= 1; i++ {
		if seen[cur] {
			break
		}
		seen[cur] = true
		sPos, sSz := sectorPosAndSize(cur, hdr.sectorSize)
		if sPos+sSz > size {
			break
		}
		secBuf := make([]byte, sSz)
		if _, err := r.ReadAt(secBuf, sPos); err != nil {
			return nil, err
		}
		meta := secBuf[sSz-3 : sSz]
		nextSec := (int64(meta[0]&0x03) << 8) | int64(meta[1])
		nBytes := int64(meta[2])
		if sSz <= 128 {
			nBytes &= 0x7F
		}
		if nBytes > sSz-3 {
			nBytes = sSz - 3
		}
		out.Write(secBuf[:nBytes])
		if _, err := archiveutil.CheckOutputSize(int64(out.Len()), 0); err != nil {
			return nil, fmt.Errorf("atr: %w", err)
		}
		cur = nextSec
	}
	return out.Bytes(), nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	entries, err := parseDirectory(r, size, hdr)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(entries))
	for i, e := range entries {
		data, err := readFileChain(r, size, hdr, e)
		sz := e.sectorCount * (hdr.sectorSize - 3)
		if err == nil {
			sz = int64(len(data))
		}
		out[i] = format.Entry{
			Name:           e.name,
			Size:           sz,
			CompressedSize: sz,
			Method:         "Atari-DOS",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	entries, err := parseDirectory(r, size, hdr)
	if err != nil {
		return err
	}
	for _, e := range entries {
		data, err := readFileChain(r, size, hdr, e)
		if err != nil {
			return fmt.Errorf("atr: %q: %w", e.name, err)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           e.name,
			Size:           int64(len(data)),
			CompressedSize: int64(len(data)),
			Method:         "Atari-DOS",
		}, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
