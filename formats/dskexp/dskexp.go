// Package dskexp implements extraction for Albert J. Shan's Disk Express (.dxp)
// compressed floppy disk images and self-extracting Disk Express DOS executables.
package dskexp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	asHdrSize  = 512
	sectorSize = 512
	maxTracks  = 200
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Disk Express (.dxp) and Disk Express SFX files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "dskexp" }
func (f *Format) Name() string         { return "Disk Express" }
func (f *Format) Extensions() []string { return []string{"dxp"} }
func (f *Format) Headerless() bool     { return false }

type dxpHeader struct {
	isSFX             bool
	asHdrPos          int64
	dataPos           int64
	majorVer          byte
	minorVer          byte
	diskType          byte
	dataCRC           uint32
	cmprMeth          byte
	lastCyl           byte
	lastHead          byte
	flags             byte
	tracksPerCyl      int
	sectorsPerTrack   int
	numCyl            int
	numTracks         int
	trackSize         int64
	totalImageSize    int64
	numTracksStored   int
}

func jamCRCUpdate(crc uint32, data []byte) uint32 {
	tab := crc32.IEEETable
	for _, b := range data {
		crc = (crc >> 8) ^ tab[byte(crc)^b]
	}
	return crc
}

func parseASHeader(r io.ReaderAt, size int64, asPos int64, isSFX bool) (*dxpHeader, error) {
	if asPos < 0 || asPos+asHdrSize+2 > size {
		return nil, fmt.Errorf("dskexp: truncated AS header")
	}
	var hdr [16]byte
	if _, err := r.ReadAt(hdr[:], asPos); err != nil {
		return nil, err
	}
	if hdr[0] != 'A' || hdr[1] != 'S' {
		return nil, fmt.Errorf("dskexp: invalid AS signature")
	}
	major := hdr[2]
	minor := hdr[3]
	if major != 1 && major != 2 {
		return nil, fmt.Errorf("dskexp: unsupported version %d.%02d", major, minor)
	}
	if major == 1 && minor != 1 && minor != 4 {
		return nil, fmt.Errorf("dskexp: unrecognized v1 minor version %d", minor)
	}
	if major == 2 && minor != 0 && minor != 30 {
		return nil, fmt.Errorf("dskexp: unrecognized v2 minor version %d", minor)
	}
	rel := hdr[4]
	if rel != 0x20 && rel != 'A' && rel != 'a' {
		return nil, fmt.Errorf("dskexp: unrecognized release char 0x%02x", rel)
	}
	diskType := hdr[5]
	dataCRC := binary.LittleEndian.Uint32(hdr[6:10])
	cmprMeth := hdr[10]
	if cmprMeth != 0 && cmprMeth != major {
		return nil, fmt.Errorf("dskexp: invalid compression method %d for v%d", cmprMeth, major)
	}
	lastCyl := hdr[11]
	lastHead := hdr[12]
	flags := hdr[14]

	h := &dxpHeader{
		isSFX:    isSFX,
		asHdrPos: asPos,
		dataPos:  asPos + asHdrSize,
		majorVer: major,
		minorVer: minor,
		diskType: diskType,
		dataCRC:  dataCRC,
		cmprMeth: cmprMeth,
		lastCyl:  lastCyl,
		lastHead: lastHead,
		flags:    flags,
	}

	switch diskType {
	case 3: // 360K
		h.tracksPerCyl, h.sectorsPerTrack, h.numCyl = 2, 9, 40
	case 4: // 720K
		h.tracksPerCyl, h.sectorsPerTrack, h.numCyl = 2, 9, 80
	case 5: // 1.2M
		h.tracksPerCyl, h.sectorsPerTrack, h.numCyl = 2, 15, 80
	case 6: // 1.44M
		h.tracksPerCyl, h.sectorsPerTrack, h.numCyl = 2, 18, 80
	case 7: // 2.88M
		h.tracksPerCyl, h.sectorsPerTrack, h.numCyl = 2, 36, 80
	default:
		return nil, fmt.Errorf("dskexp: unsupported disk type %d", diskType)
	}

	h.numTracks = h.numCyl * h.tracksPerCyl
	h.trackSize = int64(sectorSize * h.sectorsPerTrack)
	h.totalImageSize = h.trackSize * int64(h.numTracks)

	lastHeadAdj := int(lastHead)
	if lastHeadAdj >= h.tracksPerCyl {
		lastHeadAdj = h.tracksPerCyl - 1
	}
	h.numTracksStored = int(lastCyl)*h.tracksPerCyl + (lastHeadAdj + 1)
	if h.numTracksStored <= 0 || h.numTracksStored > maxTracks {
		return nil, fmt.Errorf("dskexp: invalid stored tracks %d", h.numTracksStored)
	}

	return h, nil
}

// ParseSFXHeader checks if r is a Disk Express self-extracting DOS MZ executable
// and returns the offset of its embedded "AS" header if present.
func HasDiskExpressSFX(r io.ReaderAt, size int64) bool {
	h, err := parseHeader(r, size)
	return err == nil && h.isSFX
}

func parseHeader(r io.ReaderAt, size int64) (*dxpHeader, error) {
	if size < asHdrSize+3 {
		return nil, fmt.Errorf("dskexp: file too short")
	}
	var lead [28]byte
	if _, err := r.ReadAt(lead[:], 0); err != nil {
		return nil, err
	}
	if lead[0] == 'A' && lead[1] == 'S' {
		return parseASHeader(r, size, 0, false)
	}
	if (lead[0] == 'M' && lead[1] == 'Z') || (lead[0] == 'Z' && lead[1] == 'M') {
		lastPage := int64(binary.LittleEndian.Uint16(lead[2:4]))
		pages := int64(binary.LittleEndian.Uint16(lead[4:6]))
		if pages == 0 || lastPage > 512 {
			return nil, fmt.Errorf("dskexp: invalid MZ geometry")
		}
		endDOS := pages * 512
		if lastPage != 0 {
			endDOS -= 512 - lastPage
		}
		if endDOS < 64 || endDOS+4+asHdrSize+2 > size {
			return nil, fmt.Errorf("dskexp: no Disk Express SFX overlay")
		}
		return parseASHeader(r, size, endDOS+4, true)
	}
	return nil, fmt.Errorf("dskexp: unrecognized signature")
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	conf := format.ConfidenceExact
	if !h.isSFX && h.majorVer == 1 {
		conf = format.ConfidenceHeuristic
	}
	variant := fmt.Sprintf("Disk Express v%d.%02d", h.majorVer, h.minorVer)
	if h.isSFX {
		variant += " SFX"
	}
	return format.ProbeResult{
		Confidence: conf,
		Variant:    variant,
	}
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "disk.ima"
	}
	ext := filepath.Ext(base)
	if ext != "" && len(base) > len(ext) {
		return strings.TrimSuffix(base, ext) + ".ima"
	}
	return base + ".ima"
}

func methodName(m byte) string {
	switch m {
	case 0:
		return "Store"
	case 1:
		return "LH1"
	case 2:
		return "LH5"
	default:
		return fmt.Sprintf("Method-%d", m)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           h.totalImageSize,
		CompressedSize: size - h.dataPos,
		Method:         methodName(h.cmprMeth),
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	if h.flags&0xFE != 0 {
		if h.flags&0x02 != 0 {
			return fmt.Errorf("dskexp: encrypted disk images are not supported")
		}
		return fmt.Errorf("dskexp: unsupported flags 0x%02x", h.flags)
	}
	if _, err := archiveutil.CheckOutputSize(h.totalImageSize, 0); err != nil {
		return fmt.Errorf("dskexp: %w", err)
	}

	disk := make([]byte, h.totalImageSize)
	storedBytes := int64(h.numTracksStored) * h.trackSize
	if storedBytes > h.totalImageSize {
		storedBytes = h.totalImageSize
	}

	if h.cmprMeth == 0 {
		avail := size - h.dataPos
		if avail > storedBytes {
			avail = storedBytes
		}
		if _, err := r.ReadAt(disk[:avail], h.dataPos); err != nil && err != io.EOF {
			return fmt.Errorf("dskexp: read uncompressed data: %w", err)
		}
	} else {
		computeRawCRC := h.majorVer <= 1
		crc1 := uint32(0x0000059D)
		crc2 := uint32(0x0000031E)

		pos := h.dataPos
		var trkBuf bytes.Buffer
		trkBuf.Grow(int(h.trackSize))

		for t := 0; t < h.numTracksStored; t++ {
			if pos+2 > size {
				return fmt.Errorf("dskexp: truncated track %d header", t)
			}
			var szBuf [2]byte
			if _, err := r.ReadAt(szBuf[:], pos); err != nil {
				return err
			}
			pos += 2
			trkCompSize := int64(binary.LittleEndian.Uint16(szBuf[:]))
			if trkCompSize == 0 || pos+trkCompSize > size {
				return fmt.Errorf("dskexp: invalid track %d compressed size %d", t, trkCompSize)
			}
			raw, err := archiveutil.ReadSlice(r, size, pos, trkCompSize)
			if err != nil {
				return fmt.Errorf("dskexp: read track %d: %w", t, err)
			}
			pos += trkCompSize

			if computeRawCRC {
				crc1 = jamCRCUpdate(crc1, raw)
				crc2 = jamCRCUpdate(crc2, raw)
			}

			dst := disk[int64(t)*h.trackSize : int64(t+1)*h.trackSize]
			switch {
			case trkCompSize == 1:
				for i := range dst {
					dst[i] = raw[0]
				}
			case trkCompSize == h.trackSize:
				copy(dst, raw)
			default:
				trkBuf.Reset()
				if h.cmprMeth == 1 {
					err = lzhuf.DecodeLH1(bytes.NewReader(raw), &trkBuf, h.trackSize)
				} else {
					err = lzhuf.DecodeLH5x(bytes.NewReader(raw), &trkBuf, h.trackSize, lzhuf.VariantLH5, 0x20, true)
				}
				if err != nil {
					return fmt.Errorf("dskexp: track %d decode: %w", t, err)
				}
				if int64(trkBuf.Len()) != h.trackSize {
					return fmt.Errorf("dskexp: track %d decoded %d bytes, want %d", t, trkBuf.Len(), h.trackSize)
				}
				copy(dst, trkBuf.Bytes())
			}
		}

		if computeRawCRC && crc1 != h.dataCRC && crc2 != h.dataCRC {
			return fmt.Errorf("dskexp: v1 compressed CRC mismatch (got 0x%08x/0x%08x, want 0x%08x)", crc1, crc2, h.dataCRC)
		}
	}

	if h.majorVer >= 2 || h.cmprMeth == 0 {
		crc1 := jamCRCUpdate(0x0000059D, disk[:storedBytes])
		crc2 := jamCRCUpdate(0x0000031E, disk[:storedBytes])
		if crc1 != h.dataCRC && crc2 != h.dataCRC {
			return fmt.Errorf("dskexp: data CRC mismatch (got 0x%08x/0x%08x, want 0x%08x)", crc1, crc2, h.dataCRC)
		}
	}

	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           h.totalImageSize,
		CompressedSize: size - h.dataPos,
		Method:         methodName(h.cmprMeth),
		CRC:            h.dataCRC,
		HasCRC:         true,
	}, bytes.NewReader(disk))
}
