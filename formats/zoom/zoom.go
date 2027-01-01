// Package zoom implements extraction for Amiga Zoom (.zom) compressed floppy
// disk images ("ZOOM" and "ZOM5").
package zoom

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	boxSize    = 5
	trackSize  = 512 * 11 * 2 // 11,264 bytes per Amiga DD cylinder (2 heads x 11 sectors)
	numCyls    = 80
	diskSize   = trackSize * numCyls // 901,120 bytes standard Amiga ADF
	useHeaderF = 1

	seqMax    = 60
	anzChar   = 256 + seqMax + 1 // 317
	sizeTable = anzChar*2 - 1    // 633
	rootNode  = sizeTable - 1    // 632
	freqLimit = 0x8000
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga Zoom disk archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "zoom" }
func (f *Format) Name() string         { return "Amiga Zoom Disk Archive" }
func (f *Format) Extensions() []string { return []string{"zom"} }
func (f *Format) Headerless() bool     { return false }

var crc1021Table [256]uint16

func init() {
	for i := 0; i < 256; i++ {
		c := uint16(i) << 8
		for b := 0; b < 8; b++ {
			if c&0x8000 != 0 {
				c = (c << 1) ^ 0x1021
			} else {
				c <<= 1
			}
		}
		crc1021Table[i] = c
	}
}

// zoomCRC16 computes the non-standard xadCRC_1021_2 variant used by old "ZOOM" archives.
func zoomCRC16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc = crc1021Table[crc>>8] ^ ((crc << 8) ^ uint16(b))
	}
	return crc
}

// zoomCRC32 computes uninverted reflected IEEE CRC-32 with initial value 0 (XADCRC32_ID1).
func zoomCRC32(data []byte) uint32 {
	tab := crc32.IEEETable
	var crc uint32
	for _, b := range data {
		crc = (crc >> 8) ^ tab[byte(crc)^b]
	}
	return crc
}

var dCodeLen = [256]uint16{
	0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
	0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
	0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
	0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,

	0x0101, 0x0101, 0x0101, 0x0101, 0x0101, 0x0101, 0x0101, 0x0101,
	0x0101, 0x0101, 0x0101, 0x0101, 0x0101, 0x0101, 0x0101, 0x0101,
	0x0201, 0x0201, 0x0201, 0x0201, 0x0201, 0x0201, 0x0201, 0x0201,
	0x0201, 0x0201, 0x0201, 0x0201, 0x0201, 0x0201, 0x0201, 0x0201,
	0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301,
	0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301,

	0x0402, 0x0402, 0x0402, 0x0402, 0x0402, 0x0402, 0x0402, 0x0402,
	0x0502, 0x0502, 0x0502, 0x0502, 0x0502, 0x0502, 0x0502, 0x0502,
	0x0602, 0x0602, 0x0602, 0x0602, 0x0602, 0x0602, 0x0602, 0x0602,
	0x0702, 0x0702, 0x0702, 0x0702, 0x0702, 0x0702, 0x0702, 0x0702,
	0x0802, 0x0802, 0x0802, 0x0802, 0x0802, 0x0802, 0x0802, 0x0802,
	0x0902, 0x0902, 0x0902, 0x0902, 0x0902, 0x0902, 0x0902, 0x0902,

	0x0A02, 0x0A02, 0x0A02, 0x0A02, 0x0A02, 0x0A02, 0x0A02, 0x0A02,
	0x0B02, 0x0B02, 0x0B02, 0x0B02, 0x0B02, 0x0B02, 0x0B02, 0x0B02,

	0x0C03, 0x0C03, 0x0C03, 0x0C03, 0x0D03, 0x0D03, 0x0D03, 0x0D03,
	0x0E03, 0x0E03, 0x0E03, 0x0E03, 0x0F03, 0x0F03, 0x0F03, 0x0F03,
	0x1003, 0x1003, 0x1003, 0x1003, 0x1103, 0x1103, 0x1103, 0x1103,
	0x1203, 0x1203, 0x1203, 0x1203, 0x1303, 0x1303, 0x1303, 0x1303,
	0x1403, 0x1403, 0x1403, 0x1403, 0x1503, 0x1503, 0x1503, 0x1503,
	0x1603, 0x1603, 0x1603, 0x1603, 0x1703, 0x1703, 0x1703, 0x1703,

	0x1804, 0x1804, 0x1904, 0x1904, 0x1A04, 0x1A04, 0x1B04, 0x1B04,
	0x1C04, 0x1C04, 0x1D04, 0x1D04, 0x1E04, 0x1E04, 0x1F04, 0x1F04,
	0x2004, 0x2004, 0x2104, 0x2104, 0x2204, 0x2204, 0x2304, 0x2304,
	0x2404, 0x2404, 0x2504, 0x2504, 0x2604, 0x2604, 0x2704, 0x2704,
	0x2804, 0x2804, 0x2904, 0x2904, 0x2A04, 0x2A04, 0x2B04, 0x2B04,
	0x2C04, 0x2C04, 0x2D04, 0x2D04, 0x2E04, 0x2E04, 0x2F04, 0x2F04,

	0x3005, 0x3105, 0x3205, 0x3305, 0x3405, 0x3505, 0x3605, 0x3705,
	0x3805, 0x3905, 0x3A05, 0x3B05, 0x3C05, 0x3D05, 0x3E05, 0x3F05,
}

type zoomHeader struct {
	oldMode      bool
	from         int8
	to           int8
	version      int8
	onlyTracks   int8
	flags        uint32
	textLen      uint32
	packedLen    uint32
	noteOff      int32
	encrypted    int8
	dataPos      int64
}

func parseHeader(r io.ReaderAt, size int64) (*zoomHeader, error) {
	if size < 76 {
		return nil, fmt.Errorf("zoom: file too short")
	}
	var hdr [76]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	var oldMode bool
	var dataPos int64
	switch string(hdr[0:4]) {
	case "ZOM5":
		want := binary.BigEndian.Uint32(hdr[72:76])
		if got := zoomCRC32(hdr[0:72]); got != want {
			return nil, fmt.Errorf("zoom: ZOM5 header CRC mismatch (got 0x%08x, want 0x%08x)", got, want)
		}
		oldMode = false
		dataPos = 76
	case "ZOOM":
		if int8(hdr[6]) < 3 {
			return nil, fmt.Errorf("zoom: unsupported ZOOM version %d", int8(hdr[6]))
		}
		want := binary.BigEndian.Uint16(hdr[72:74])
		if got := zoomCRC16(hdr[0:72]); got != want {
			return nil, fmt.Errorf("zoom: ZOOM header CRC mismatch (got 0x%04x, want 0x%04x)", got, want)
		}
		oldMode = true
		dataPos = 74
	default:
		return nil, fmt.Errorf("zoom: invalid signature")
	}

	zh := &zoomHeader{
		oldMode:    oldMode,
		from:       int8(hdr[4]),
		to:         int8(hdr[5]),
		version:    int8(hdr[6]),
		onlyTracks: int8(hdr[7]),
		flags:      binary.BigEndian.Uint32(hdr[8:12]),
		textLen:    binary.BigEndian.Uint32(hdr[24:28]),
		packedLen:  binary.BigEndian.Uint32(hdr[28:32]),
		noteOff:    int32(binary.BigEndian.Uint32(hdr[32:36])),
		encrypted:  int8(hdr[36]),
		dataPos:    dataPos,
	}
	// If embedded text is present, skip it (+ its CRC) to reach track data.
	if zh.textLen > 0 {
		crcBytes := int64(4)
		if oldMode {
			crcBytes = 2
		}
		zh.dataPos += int64(zh.packedLen) + crcBytes
		if zh.dataPos > size {
			return nil, fmt.Errorf("zoom: embedded text out of bounds")
		}
	}
	return zh, nil
}

// --- Zoom adaptive Huffman + LZSS decoder (16-bit big-endian words) ---

type lhState struct {
	freq    [sizeTable + 1]uint16
	parent  [anzChar + sizeTable]int16 // index shifted by +anzChar so negative leaf indices [-anzChar..-1] map to [0..anzChar-1]
	son     [sizeTable]int16
}

func newLHState() *lhState {
	st := &lhState{}
	k := int16(0)
	j := int16(-1)
	for i := 0; i < anzChar; i++ {
		st.freq[i] = 1
		st.son[i] = j
		j--
		st.parent[anzChar+(-i-1)] = k
		k++
	}
	k = 0
	jj := int16(anzChar)
	for i := 0; i <= rootNode-anzChar; i++ {
		st.freq[jj] = st.freq[k] + st.freq[k+1]
		st.son[jj] = k
		st.parent[anzChar+int(k)] = jj
		st.parent[anzChar+int(k+1)] = jj
		jj++
		k += 2
	}
	st.freq[sizeTable] = 0xFFFF
	st.parent[anzChar+rootNode] = 0
	return st
}

func (st *lhState) update(pos int16) {
	i := st.parent[anzChar+int(pos)]
	for {
		j := st.freq[i] + 1
		st.freq[i] = j
		if st.freq[i+1] < j {
			k := int(i) + 2
			for st.freq[k] < j {
				k++
			}
			k--
			st.freq[i] = st.freq[k]
			st.freq[k] = j
			sj := st.son[i]
			if sj >= 0 {
				st.parent[anzChar+int(sj)+1] = int16(k)
			}
			st.parent[anzChar+int(sj)] = int16(k)
			sl := st.son[k]
			if sl >= 0 {
				st.parent[anzChar+int(sl)+1] = i
			}
			st.son[k] = sj
			st.parent[anzChar+int(sl)] = i
			st.son[i] = sl
			i = st.parent[anzChar+k]
		} else {
			i = st.parent[anzChar+int(i)]
		}
		if i == 0 {
			break
		}
	}
}

func lhDecode(src []byte, destSize int) ([]byte, error) {
	if len(src) < 2 || len(src)%2 != 0 {
		return nil, fmt.Errorf("zoom: invalid LH stream length %d", len(src))
	}
	st := newLHState()
	dest := make([]byte, 0, destSize)

	srcPos := 0
	readWord := func() (uint32, error) {
		if srcPos+2 > len(src) {
			return 0, io.ErrUnexpectedEOF
		}
		w := uint32(binary.BigEndian.Uint16(src[srcPos : srcPos+2]))
		srcPos += 2
		return w, nil
	}

	bitBuf, err := readWord()
	if err != nil {
		return nil, err
	}
	bitIndex := 15

	for {
		l := st.son[rootNode]
		for l >= 0 {
			bit := int16(0)
			if bitBuf&0x8000 != 0 {
				bit = 1
			}
			l = st.son[l+bit]
			bitBuf = (bitBuf << 1) & 0xFFFF
			if bitIndex == 0 {
				bitIndex = 15
				w, err := readWord()
				if err != nil {
					return nil, err
				}
				bitBuf = w
			} else {
				bitIndex--
			}
		}

		if st.freq[rootNode] != freqLimit {
			st.update(l)
		}

		if l >= -256 {
			if len(dest) >= destSize {
				return nil, fmt.Errorf("zoom: LH literal overflow")
			}
			dest = append(dest, byte(-l-1))
		} else if l <= -(255+seqMax+1)-1 {
			break // EOS
		} else {
			// DecodePosition
			var idx uint32
			bitIndex -= 7
			if bitIndex < 0 {
				w, err := readWord()
				if err != nil {
					return nil, err
				}
				bitBuf = (bitBuf << 8) | (w << uint(-bitIndex))
				bitIndex += 15
				idx = (bitBuf >> 16) & 0xFF
				bitBuf &= 0xFFFF
			} else {
				idx = (bitBuf >> 8) & 0xFF
				bitBuf = (bitBuf << 8) & 0xFFFF
				if bitIndex == 0 {
					w, err := readWord()
					if err != nil {
						return nil, err
					}
					bitBuf = w
					bitIndex = 15
				} else {
					bitIndex--
				}
			}

			k := dCodeLen[idx]
			j := int(k & 0xFF)
			hi := int((k & 0xFF00) >> 2)

			for {
				idx <<= 1
				if bitBuf&0x8000 != 0 {
					idx++
				}
				bitBuf = (bitBuf << 1) & 0xFFFF
				if bitIndex == 0 {
					w, err := readWord()
					if err != nil {
						return nil, err
					}
					bitBuf = w
					bitIndex = 15
				} else {
					bitIndex--
				}
				if j == 0 {
					break
				}
				j--
			}

			dist := (int(idx) & 0x3F) | hi
			matchLen := int(-(l + 256))
			if dist <= 0 || dist > len(dest) {
				return nil, fmt.Errorf("zoom: invalid LH match dist %d at %d", dist, len(dest))
			}
			if len(dest)+matchLen > destSize {
				return nil, fmt.Errorf("zoom: LH match overflow")
			}
			for m := 0; m < matchLen; m++ {
				dest = append(dest, dest[len(dest)-dist])
			}
		}
	}

	if len(dest) != destSize {
		return nil, fmt.Errorf("zoom: LH decoded %d bytes, want %d", len(dest), destSize)
	}
	return dest, nil
}

func runDecodeNew(src []byte, size int) ([]byte, error) {
	if len(src) < 4 {
		return nil, fmt.Errorf("zoom: truncated RLE stream")
	}
	wantLen := (int(src[0]) << 16) | (int(src[1]) << 8) | int(src[2])
	if wantLen != size {
		return nil, fmt.Errorf("zoom: RLE length mismatch (%d != %d)", wantLen, size)
	}
	packByte := src[3]
	pos := 4
	out := make([]byte, 0, size)
	for len(out) < size {
		if pos >= len(src) {
			return nil, fmt.Errorf("zoom: truncated RLE payload")
		}
		b := src[pos]
		pos++
		if b == packByte {
			if pos >= len(src) {
				return nil, fmt.Errorf("zoom: truncated RLE escape")
			}
			cnt := int(src[pos])
			pos++
			if cnt != 0 {
				if pos >= len(src) {
					return nil, fmt.Errorf("zoom: truncated RLE repeat byte")
				}
				c := src[pos]
				pos++
				rep := cnt + 1
				if rep > size-len(out) {
					rep = size - len(out)
				}
				for i := 0; i < rep; i++ {
					out = append(out, c)
				}
			} else {
				out = append(out, packByte)
			}
		} else {
			out = append(out, b)
		}
	}
	return out, nil
}

func runDecodeOld(src []byte, size int, bytesWord uint16) ([]byte, error) {
	b1 := byte(bytesWord >> 8)
	b2 := byte(bytesWord)
	out := make([]byte, size)
	s := len(src)
	d := size

	for d > 0 {
		if s == 0 {
			return nil, fmt.Errorf("zoom: truncated old RLE stream")
		}
		s--
		b := src[s]
		if b == b1 {
			if s < 2 {
				return nil, fmt.Errorf("zoom: truncated old RLE repeat")
			}
			s--
			cnt := int(src[s])
			if cnt == 0 {
				cnt = 0x100
			}
			s--
			val := src[s]
			if cnt > d {
				return nil, fmt.Errorf("zoom: old RLE overflow")
			}
			for i := 0; i < cnt; i++ {
				d--
				out[d] = val
			}
		} else if b == b2 {
			if s < 1 {
				return nil, fmt.Errorf("zoom: truncated old RLE zero run")
			}
			s--
			cnt := int(src[s])
			if cnt == 0 {
				cnt = 0x100
			}
			if cnt > d {
				return nil, fmt.Errorf("zoom: old RLE zero overflow")
			}
			for i := 0; i < cnt; i++ {
				d--
				out[d] = 0
			}
		} else {
			d--
			out[d] = b
		}
	}
	return out, nil
}

type trackHeader struct {
	tracks         [boxSize]int8
	bits           [boxSize]uint32
	length         uint16
	squeezedLength uint16
	fatLength      uint32
	packed         uint16
	crc            uint32
	bytesWord      uint16
}

func readTrackHeader(r io.ReaderAt, size int64, pos *int64, oldMode bool, useHdr bool) (*trackHeader, error) {
	// On Amiga 68k (2-byte alignment):
	// Tracks[5] + 1 byte pad = 6 bytes, Bits[5]*4 = 20 bytes,
	// Length(2) + SqueezedLength(2) + FatLength(2) + Packed(2) + CRC(4) = 12 bytes -> 38 bytes!
	// Wait: check sizeof(struct TrackHeader)-2:
	// 5 + 1(pad) + 20 + 2 + 2 + 2 + 2 + 4 = 38 bytes!
	const rawLen = 38
	crcLen := int64(4)
	if oldMode {
		crcLen = 2
	}
	if *pos+rawLen+crcLen > size {
		return nil, fmt.Errorf("zoom: truncated track header at %d", *pos)
	}
	var raw [rawLen + 4]byte
	if _, err := r.ReadAt(raw[:rawLen+int(crcLen)], *pos); err != nil {
		return nil, err
	}
	*pos += rawLen + crcLen

	if oldMode {
		want := binary.BigEndian.Uint16(raw[rawLen : rawLen+2])
		if got := zoomCRC16(raw[:rawLen]); got != want {
			return nil, fmt.Errorf("zoom: old track header CRC mismatch (got 0x%04x, want 0x%04x)", got, want)
		}
	} else {
		want := binary.BigEndian.Uint32(raw[rawLen : rawLen+4])
		if got := zoomCRC32(raw[:rawLen]); got != want {
			return nil, fmt.Errorf("zoom: track header CRC mismatch (got 0x%08x, want 0x%08x)", got, want)
		}
	}

	th := &trackHeader{}
	for i := 0; i < boxSize; i++ {
		th.tracks[i] = int8(raw[i])
	}
	for i := 0; i < boxSize; i++ {
		th.bits[i] = binary.BigEndian.Uint32(raw[6+4*i : 10+4*i])
	}
	th.length = binary.BigEndian.Uint16(raw[26:28])
	if oldMode {
		th.bytesWord = binary.BigEndian.Uint16(raw[28:30])
		th.squeezedLength = binary.BigEndian.Uint16(raw[30:32])
		th.packed = binary.BigEndian.Uint16(raw[34:36])
		th.crc = uint32(binary.BigEndian.Uint16(raw[36:38]))
	} else {
		th.squeezedLength = binary.BigEndian.Uint16(raw[28:30])
		th.packed = binary.BigEndian.Uint16(raw[32:34])
		th.crc = binary.BigEndian.Uint32(raw[34:38])
	}

	var sectors uint32
	for i := 0; i < boxSize && th.tracks[i] != -1; i++ {
		l := th.bits[i]
		for k := 0; k < 22; k++ {
			if l&1 != 0 {
				sectors++
			}
			l >>= 1
		}
	}
	secSize := uint32(512)
	if useHdr {
		secSize = 512 + 16
	}
	th.fatLength = sectors * secSize
	return th, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	zh, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	v := "ZOM5"
	if zh.oldMode {
		v = "ZOOM"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    v,
	}
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "disk.adf"
	}
	ext := filepath.Ext(base)
	if ext != "" && len(base) > len(ext) {
		return strings.TrimSuffix(base, ext) + ".adf"
	}
	return base + ".adf"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	zh, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	v := "ZOM5"
	if zh.oldMode {
		v = "ZOOM"
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           diskSize,
		CompressedSize: size - zh.dataPos,
		Method:         v,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	zh, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	if zh.encrypted != 0 {
		return fmt.Errorf("zoom: encrypted archives are not supported")
	}
	useHdr := (zh.flags & useHeaderF) != 0

	disk := make([]byte, diskSize)
	pos := zh.dataPos

	var th *trackHeader
	var buf []byte
	j := -1
	readData := false

	for cyl := 0; cyl < numCyls; cyl++ {
		if j < 0 {
			th, err = readTrackHeader(r, size, &pos, zh.oldMode, useHdr)
			if err != nil {
				return err
			}
			j = 0
			readData = false
			buf = nil
		}

		if j >= boxSize || int(th.tracks[j]) > cyl {
			// Empty cylinder (already zero-initialized)
			continue
		}

		if int(th.tracks[j]) == cyl {
			if !readData {
				if pos+int64(th.length) > size {
					return fmt.Errorf("zoom: truncated track data at cyl %d", cyl)
				}
				raw, err := archiveutil.ReadSlice(r, size, pos, int64(th.length))
				if err != nil {
					return err
				}
				pos += int64(th.length)

				if zh.oldMode {
					if got := uint32(zoomCRC16(raw)); got != th.crc {
						return fmt.Errorf("zoom: track data CRC16 mismatch at cyl %d (got 0x%04x, want 0x%04x)", cyl, got, th.crc)
					}
				} else {
					if got := zoomCRC32(raw); got != th.crc {
						return fmt.Errorf("zoom: track data CRC32 mismatch at cyl %d (got 0x%08x, want 0x%08x)", cyl, got, th.crc)
					}
				}

				cur := raw
				if th.packed != 0 {
					outSz := int(th.squeezedLength)
					if outSz == 0 {
						outSz = int(th.fatLength)
					}
					cur, err = lhDecode(cur, outSz)
					if err != nil {
						return fmt.Errorf("zoom: cyl %d LH decode: %w", cyl, err)
					}
				}
				if th.squeezedLength != 0 {
					if zh.oldMode {
						cur, err = runDecodeOld(cur, int(th.fatLength), th.bytesWord)
					} else {
						cur, err = runDecodeNew(cur, int(th.fatLength))
					}
					if err != nil {
						return fmt.Errorf("zoom: cyl %d RLE decode: %w", cyl, err)
					}
				}
				buf = cur
				readData = true
			}

			dst := disk[cyl*trackSize : (cyl+1)*trackSize]
			if useHdr {
				off := j * (trackSize + 22*16)
				if off+trackSize > len(buf) {
					return fmt.Errorf("zoom: cyl %d buffer underflow", cyl)
				}
				copy(dst, buf[off:off+trackSize])
			} else {
				secOff := 0
				for p := 0; p < j; p++ {
					l := th.bits[p]
					for k := 0; k < 22; k++ {
						if l&1 != 0 {
							secOff++
						}
						l >>= 1
					}
				}
				l := th.bits[j]
				for s := 0; s < 22; s++ {
					if l&(1<<uint(s)) != 0 {
						srcStart := secOff * 512
						if srcStart+512 > len(buf) {
							return fmt.Errorf("zoom: cyl %d sector %d underflow", cyl, s)
						}
						copy(dst[s*512:(s+1)*512], buf[srcStart:srcStart+512])
						secOff++
					}
				}
			}
		} else {
			// Back-track: skip entry and retry same cylinder
			cyl--
		}

		j++
		if j == boxSize {
			if cyl < int(zh.to) {
				if !readData {
					pos += int64(th.length)
				}
				j = -1
				readData = false
				buf = nil
			}
		}
	}

	v := "ZOM5"
	if zh.oldMode {
		v = "ZOOM"
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           diskSize,
		CompressedSize: size - zh.dataPos,
		Method:         v,
	}, bytes.NewReader(disk))
}
