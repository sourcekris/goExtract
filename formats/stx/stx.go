// Package stx implements extraction for Atari ST Pasti (.stx) floppy disk
// images, reconstructing the raw Atari ST (.st) disk image from sector records.
package stx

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
	fileHeaderLen    = 16
	trackHeaderLen   = 16
	sectorDescLen    = 16
	maxSectorsPerTrk = 100
	maxTrackNum      = 255
	trkFlagSect      = 0x0001
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Atari ST Pasti (.stx) disk images.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "stx" }
func (f *Format) Name() string         { return "Atari ST Pasti Disk Image (STX)" }
func (f *Format) Extensions() []string { return []string{"stx"} }
func (f *Format) Headerless() bool     { return false }

type sectorCopy struct {
	srcOff int64
	dstOff int64
	length int64
}

type parsedImage struct {
	totalSize int64
	copies    []sectorCopy
}

func parseSTX(r io.ReaderAt, size int64) (*parsedImage, error) {
	if size < fileHeaderLen+trackHeaderLen {
		return nil, fmt.Errorf("stx: file too short")
	}
	var hdr [fileHeaderLen]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:4]) != "RSY\x00" {
		return nil, fmt.Errorf("stx: invalid signature")
	}
	ver := binary.LittleEndian.Uint16(hdr[4:6])
	trkCount := int(hdr[10])
	rev := hdr[11]
	if ver != 3 || rev != 2 || trkCount == 0 {
		return nil, fmt.Errorf("stx: unsupported version %dr%d (tracks=%d)", ver, rev, trkCount)
	}

	var (
		bps      int64
		spt      int64
		heads    int64
		maxDst   int64
		copies   []sectorCopy
		pos      int64 = fileHeaderLen
	)

	for t := 0; t < trkCount; t++ {
		if pos+trackHeaderLen > size {
			return nil, fmt.Errorf("stx: truncated track %d header at %d", t, pos)
		}
		var th [trackHeaderLen]byte
		if _, err := r.ReadAt(th[:], pos); err != nil {
			return nil, err
		}
		recSize := int64(binary.LittleEndian.Uint32(th[0:4]))
		if recSize < trackHeaderLen || pos+recSize > size {
			return nil, fmt.Errorf("stx: invalid track %d record size %d", t, recSize)
		}
		fuzzyCount := int64(binary.LittleEndian.Uint32(th[4:8]))
		secCount := int(binary.LittleEndian.Uint16(th[8:10]))
		trkFlags := binary.LittleEndian.Uint16(th[10:12])
		trkNumRaw := th[14]
		trkNum := int64(trkNumRaw & 0x7F)
		sideNum := int64(trkNumRaw >> 7)

		if secCount > maxSectorsPerTrk {
			return nil, fmt.Errorf("stx: track %d sector count %d exceeds limit", t, secCount)
		}
		if trkFlags&trkFlagSect == 0 {
			return nil, fmt.Errorf("stx: track %d lacks sector descriptors", t)
		}
		secDescPos := pos + trackHeaderLen
		dataRecPos := secDescPos + int64(secCount)*sectorDescLen + fuzzyCount
		if dataRecPos > pos+recSize {
			return nil, fmt.Errorf("stx: track %d descriptors exceed record size", t)
		}

		descs, err := archiveutil.ReadSlice(r, size, secDescPos, int64(secCount)*sectorDescLen)
		if err != nil {
			return nil, err
		}

		if t == 0 {
			if trkNumRaw != 0 {
				return nil, fmt.Errorf("stx: first track is not track 0/side 0")
			}
			var bootPos int64 = -1
			for s := 0; s < secCount; s++ {
				sd := descs[s*sectorDescLen : (s+1)*sectorDescLen]
				if sd[10] == 1 {
					bootPos = dataRecPos + int64(binary.LittleEndian.Uint32(sd[0:4]))
					break
				}
			}
			if bootPos < 0 || bootPos+28 > size {
				return nil, fmt.Errorf("stx: boot sector not found")
			}
			var bs [28]byte
			if _, err := r.ReadAt(bs[:], bootPos); err != nil {
				return nil, err
			}
			bps = int64(binary.LittleEndian.Uint16(bs[11:13]))
			spt = int64(binary.LittleEndian.Uint16(bs[24:26]))
			heads = int64(binary.LittleEndian.Uint16(bs[26:28]))
			if bps < 128 || bps > 2048 || spt < 1 || spt > 32 || heads < 1 || heads > 2 {
				return nil, fmt.Errorf("stx: invalid disk geometry (bps=%d spt=%d heads=%d)", bps, spt, heads)
			}
		}

		for s := 0; s < secCount; s++ {
			sd := descs[s*sectorDescLen : (s+1)*sectorDescLen]
			dataOffRel := int64(binary.LittleEndian.Uint32(sd[0:4]))
			secNum := int64(sd[10])
			sizeCode := sd[11]
			if sizeCode > 4 {
				return nil, fmt.Errorf("stx: invalid sector size code %d", sizeCode)
			}
			secBytes := int64(128) << uint(sizeCode)
			if trkNum < 0 || trkNum > maxTrackNum || sideNum < 0 || sideNum >= heads || secNum < 1 || secNum > spt {
				continue
			}
			srcOff := dataRecPos + dataOffRel
			copyLen := secBytes
			if copyLen > bps {
				copyLen = bps
			}
			if srcOff < 0 || srcOff+copyLen > size {
				continue
			}
			dstOff := (bps*spt*heads)*trkNum + (bps*spt)*sideNum + bps*(secNum-1)
			if dstOff+copyLen > maxDst {
				maxDst = dstOff + copyLen
			}
			copies = append(copies, sectorCopy{srcOff: srcOff, dstOff: dstOff, length: copyLen})
		}

		pos += recSize
	}

	if len(copies) == 0 || maxDst <= 0 {
		return nil, fmt.Errorf("stx: no valid disk sectors found")
	}
	if _, err := archiveutil.CheckOutputSize(maxDst, 0); err != nil {
		return nil, fmt.Errorf("stx: %w", err)
	}
	return &parsedImage{totalSize: maxDst, copies: copies}, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "disk.st"
	}
	low := strings.ToLower(base)
	if strings.HasSuffix(low, ".stx") && len(base) > 4 {
		return base[:len(base)-4] + ".st"
	}
	return base + ".st"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseSTX(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	img, err := parseSTX(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           img.totalSize,
		CompressedSize: size,
		Method:         "Pasti-ST",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	img, err := parseSTX(r, size)
	if err != nil {
		return err
	}
	out, err := archiveutil.AllocOutput(img.totalSize)
	if err != nil {
		return err
	}
	for _, c := range img.copies {
		if _, err := r.ReadAt(out[c.dstOff:c.dstOff+c.length], c.srcOff); err != nil {
			return fmt.Errorf("stx: read sector at %d: %w", c.srcOff, err)
		}
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: size,
		Method:         "Pasti-ST",
	}, bytes.NewReader(out))
}
