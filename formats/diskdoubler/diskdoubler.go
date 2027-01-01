// Package diskdoubler implements extraction for Salient DiskDoubler
// single-file (0xABCD0054) and multi-file ("DDAR", "DDA2") Macintosh archives.
package diskdoubler

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/formats/cpt"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzstac"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magicSingle = 0xABCD0054
	magicDDAR   = 0x44444152 // "DDAR"
	magicDDA2   = 0x44444132 // "DDA2"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Salient DiskDoubler archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "diskdoubler" }
func (f *Format) Name() string         { return "DiskDoubler" }
func (f *Format) Extensions() []string { return []string{"dd"} }
func (f *Format) Headerless() bool     { return false }

func ddHeaderCRC(data []byte) uint16 {
	return crc16.ChecksumXMODEM(data)
}

type ddFork struct {
	name      string
	isDir     bool
	isRsrc    bool
	size      int64
	compSize  int64
	dataOff   int64
	modTime   time.Time
	method    byte
	crc       uint16
	deltaType uint16
	info1     byte
	info2     byte
}

func methodName(m byte) string {
	switch m & 0x7F {
	case 0:
		return "Store"
	case 1:
		return "Compress"
	case 2:
		return "Method-2"
	case 3:
		return "RLE"
	case 4:
		return "Huffman"
	case 5:
		return "Method-5"
	case 6:
		return "ADS/AD2"
	case 7:
		return "Stac-LZS"
	case 8:
		return "CompactPro"
	case 9:
		return "AD/AD1"
	case 10:
		return "DDn"
	default:
		return fmt.Sprintf("Method-%d", m&0x7F)
	}
}

func checkMagic(r io.ReaderAt, size int64) (uint32, error) {
	if size < 62 {
		return 0, fmt.Errorf("diskdoubler: file too short")
	}
	peek := int64(84)
	if size < peek {
		peek = size
	}
	var hdr [84]byte
	if _, err := r.ReadAt(hdr[:peek], 0); err != nil {
		return 0, err
	}
	magic := binary.BigEndian.Uint32(hdr[0:4])
	switch magic {
	case magicSingle:
		if size < 84 {
			return 0, fmt.Errorf("diskdoubler: truncated single-file header")
		}
		want := binary.BigEndian.Uint16(hdr[82:84])
		if want == 0 {
			// Very old files have 0000 instead of a header CRC; verify payload bounds + methods.
			dComp := int64(binary.BigEndian.Uint32(hdr[8:12]))
			rComp := int64(binary.BigEndian.Uint32(hdr[16:20]))
			dm, rm := hdr[20]&0x7F, hdr[21]&0x7F
			if dm > 10 || rm > 10 || 84+dComp+rComp > size {
				return 0, fmt.Errorf("diskdoubler: invalid old single-file header")
			}
			return magicSingle, nil
		}
		if ddHeaderCRC(hdr[0:82]) != want {
			return 0, fmt.Errorf("diskdoubler: single-file header CRC mismatch")
		}
		return magicSingle, nil
	case magicDDAR:
		if size < 78 {
			return 0, fmt.Errorf("diskdoubler: truncated DDAR header")
		}
		if ddHeaderCRC(hdr[0:76]) != binary.BigEndian.Uint16(hdr[76:78]) {
			return 0, fmt.Errorf("diskdoubler: DDAR header CRC mismatch")
		}
		return magicDDAR, nil
	case magicDDA2:
		if ddHeaderCRC(hdr[0:60]) != binary.BigEndian.Uint16(hdr[60:62]) {
			return 0, fmt.Errorf("diskdoubler: DDA2 header CRC mismatch")
		}
		return magicDDA2, nil
	default:
		return 0, fmt.Errorf("diskdoubler: unrecognized magic")
	}
}

func parseFileHeader(r io.ReaderAt, size int64, hdrPos int64, name string) ([]ddFork, int64, error) {
	if hdrPos+84 > size {
		return nil, 0, fmt.Errorf("diskdoubler: truncated 0xABCD0054 header at %d", hdrPos)
	}
	var hdr [84]byte
	if _, err := r.ReadAt(hdr[:], hdrPos); err != nil {
		return nil, 0, err
	}
	if binary.BigEndian.Uint32(hdr[0:4]) != magicSingle {
		return nil, 0, fmt.Errorf("diskdoubler: expected 0xABCD0054 at %d", hdrPos)
	}
	dataSize := int64(binary.BigEndian.Uint32(hdr[4:8]))
	dataComp := int64(binary.BigEndian.Uint32(hdr[8:12]))
	rsrcSize := int64(binary.BigEndian.Uint32(hdr[12:16]))
	rsrcComp := int64(binary.BigEndian.Uint32(hdr[16:20]))
	dataMeth := hdr[20]
	rsrcMeth := hdr[21]
	info1 := hdr[22]
	modTime := archtime.FromMac1904(binary.BigEndian.Uint32(hdr[24:28]))
	dataCRC := binary.BigEndian.Uint16(hdr[48:50])
	rsrcCRC := binary.BigEndian.Uint16(hdr[50:52])
	info2 := hdr[52]
	dataDelta := binary.BigEndian.Uint16(hdr[54:56])
	rsrcDelta := binary.BigEndian.Uint16(hdr[56:58])

	start := hdrPos + 84
	if start+dataComp+rsrcComp > size {
		return nil, 0, fmt.Errorf("diskdoubler: payload out of bounds for %q", name)
	}
	if _, err := archiveutil.CheckOutputSize(dataSize+rsrcSize, 0); err != nil {
		return nil, 0, fmt.Errorf("diskdoubler: %w", err)
	}

	var forks []ddFork
	if dataSize > 0 || rsrcSize == 0 {
		forks = append(forks, ddFork{
			name:      name,
			size:      dataSize,
			compSize:  dataComp,
			dataOff:   start,
			modTime:   modTime,
			method:    dataMeth,
			crc:       dataCRC,
			deltaType: dataDelta,
			info1:     info1,
			info2:     info2,
		})
	}
	if rsrcSize > 0 {
		forks = append(forks, ddFork{
			name:      name + ".rsrc",
			isRsrc:    true,
			size:      rsrcSize,
			compSize:  rsrcComp,
			dataOff:   start + dataComp,
			modTime:   modTime,
			method:    rsrcMeth,
			crc:       rsrcCRC,
			deltaType: rsrcDelta,
			info1:     info1,
			info2:     info2,
		})
	}
	return forks, dataComp + rsrcComp, nil
}

func sanitizeComp(raw []byte) string {
	s := strings.ReplaceAll(string(raw), ":", "/")
	s = strings.TrimSpace(s)
	if s == "" {
		return "unnamed"
	}
	return s
}

func defaultSingleName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked.bin"
	}
	if strings.HasSuffix(strings.ToLower(base), ".dd") && len(base) > 3 {
		return base[:len(base)-3]
	}
	return base
}

func parseArchive(r io.ReaderAt, size int64, origName string) ([]ddFork, error) {
	magic, err := checkMagic(r, size)
	if err != nil {
		return nil, err
	}
	if magic == magicSingle {
		forks, _, err := parseFileHeader(r, size, 0, defaultSingleName(origName))
		return forks, err
	}

	if magic == magicDDAR {
		var forks []ddFork
		var dirStack []string
		pos := int64(78)

		for pos < size {
			if pos+4 > size {
				break
			}
			var mBuf [4]byte
			if _, err := r.ReadAt(mBuf[:], pos); err != nil {
				return nil, err
			}
			m := binary.BigEndian.Uint32(mBuf[:])
			if m == magicSingle {
				// Redundant file header sometimes appended at end of archive.
				pos += 84
				continue
			}
			if m != magicDDAR {
				break
			}
			if pos+124 > size {
				return nil, fmt.Errorf("diskdoubler: truncated DDAR member header at %d", pos)
			}
			var rec [124]byte
			if _, err := r.ReadAt(rec[:], pos); err != nil {
				return nil, err
			}
			pos += 124

			nameLen := int(rec[8])
			if nameLen > 63 {
				nameLen = 63
			}
			comp := sanitizeComp(rec[9 : 9+nameLen])
			isDir := rec[72] != 0
			endDir := rec[73] != 0
			dataSize := int64(binary.BigEndian.Uint32(rec[74:78]))
			rsrcSize := int64(binary.BigEndian.Uint32(rec[78:82]))
			modTime := archtime.FromMac1904(binary.BigEndian.Uint32(rec[86:90]))
			finderFlags := binary.BigEndian.Uint16(rec[98:100])
			dataCRC := binary.BigEndian.Uint16(rec[118:120])
			rsrcCRC := binary.BigEndian.Uint16(rec[120:122])

			if endDir {
				if len(dirStack) > 0 {
					dirStack = dirStack[:len(dirStack)-1]
				}
				continue
			}

			fullPath := comp
			if len(dirStack) > 0 {
				fullPath = path.Join(append(append([]string(nil), dirStack...), comp)...)
			}

			if isDir {
				forks = append(forks, ddFork{name: fullPath, isDir: true, modTime: modTime})
				dirStack = append(dirStack, comp)
				continue
			}

			if finderFlags&0x20 != 0 {
				if pos+dataSize+rsrcSize > size {
					return nil, fmt.Errorf("diskdoubler: stored DDAR member %q out of bounds", fullPath)
				}
				if dataSize > 0 || rsrcSize == 0 {
					forks = append(forks, ddFork{
						name:     fullPath,
						size:     dataSize,
						compSize: dataSize,
						dataOff:  pos,
						modTime:  modTime,
						method:   0,
						crc:      dataCRC,
					})
				}
				if rsrcSize > 0 {
					forks = append(forks, ddFork{
						name:     fullPath + ".rsrc",
						isRsrc:   true,
						size:     rsrcSize,
						compSize: rsrcSize,
						dataOff:  pos + dataSize,
						modTime:  modTime,
						method:   0,
						crc:      rsrcCRC,
					})
				}
				pos += dataSize + rsrcSize
				continue
			}

			subForks, totComp, err := parseFileHeader(r, size, pos, fullPath)
			if err != nil {
				return nil, err
			}
			forks = append(forks, subForks...)
			pos += 84 + totComp
		}
		return forks, nil
	}

	// DDA2 archive
	var forks []ddFork
	var dirStack []string
	lastDirLevel := 0
	pos := int64(62)

	for pos+46 <= size {
		start := pos
		var rec [46]byte
		if _, err := r.ReadAt(rec[:], pos); err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint32(rec[0:4]) != magicDDA2 {
			return nil, fmt.Errorf("diskdoubler: expected DDA2 at %d", pos)
		}
		entryType := binary.BigEndian.Uint16(rec[4:6])
		if entryType == 0xBBBB {
			break
		}
		nameLen := int(rec[6])
		if nameLen > 31 {
			nameLen = 31
		}
		comp := sanitizeComp(rec[7 : 7+nameLen])
		dirLevel := int(int32(binary.BigEndian.Uint32(rec[38:42]))) - 2
		totalSize := int64(binary.BigEndian.Uint32(rec[42:46]))
		if totalSize < 46 || start+totalSize > size {
			return nil, fmt.Errorf("diskdoubler: invalid DDA2 entry totalSize %d", totalSize)
		}

		if dirLevel < 0 {
			pos = start + totalSize
			continue
		}
		for i := dirLevel; i < lastDirLevel && len(dirStack) > 0; i++ {
			dirStack = dirStack[:len(dirStack)-1]
		}
		lastDirLevel = dirLevel

		fullPath := comp
		if len(dirStack) > 0 {
			fullPath = path.Join(append(append([]string(nil), dirStack...), comp)...)
		}

		if entryType&0x8000 != 0 {
			var tBuf [16]byte
			var modTime time.Time
			if pos+46+16 <= size {
				if _, err := r.ReadAt(tBuf[:], pos+46); err == nil {
					modTime = archtime.FromMac1904(binary.BigEndian.Uint32(tBuf[12:16]))
				}
			}
			forks = append(forks, ddFork{name: fullPath, isDir: true, modTime: modTime})
			dirStack = append(dirStack, comp)
		} else {
			subForks, _, err := parseFileHeader(r, size, start+56, fullPath)
			if err != nil {
				return nil, err
			}
			forks = append(forks, subForks...)
		}

		pos = start + totalSize
	}
	return forks, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	magic, err := checkMagic(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	v := "Single"
	switch magic {
	case magicDDAR:
		v = "DDAR"
	case magicDDA2:
		v = "DDA2"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    v,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	forks, err := parseArchive(r, size, opts.OriginalName)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(forks))
	for i, fk := range forks {
		m := ""
		if !fk.isDir {
			m = methodName(fk.method)
		}
		out[i] = format.Entry{
			Name:           fk.name,
			IsDir:          fk.isDir,
			Size:           fk.size,
			CompressedSize: fk.compSize,
			ModTime:        fk.modTime,
			Method:         m,
		}
	}
	return out, nil
}

// --- Bit reader (MSB-first over byte slice with seek) ---

type msbReader struct {
	data    []byte
	bytePos int
	bitBuf  uint64
	nBits   int
}

func (b *msbReader) seekByte(off int) {
	b.bytePos = off
	b.bitBuf = 0
	b.nBits = 0
}

func (b *msbReader) readByte() (byte, error) {
	if b.nBits >= 8 {
		v, err := b.readBits(8)
		return byte(v), err
	}
	if b.nBits != 0 {
		v, err := b.readBits(8)
		return byte(v), err
	}
	if b.bytePos >= len(b.data) {
		return 0, io.ErrUnexpectedEOF
	}
	v := b.data[b.bytePos]
	b.bytePos++
	return v, nil
}

func (b *msbReader) readU16BE() (uint16, error) {
	b0, err := b.readByte()
	if err != nil {
		return 0, err
	}
	b1, err := b.readByte()
	if err != nil {
		return 0, err
	}
	return (uint16(b0) << 8) | uint16(b1), nil
}

func (b *msbReader) readU32BE() (uint32, error) {
	h, err := b.readU16BE()
	if err != nil {
		return 0, err
	}
	l, err := b.readU16BE()
	if err != nil {
		return 0, err
	}
	return (uint32(h) << 16) | uint32(l), nil
}

func (b *msbReader) readBits(n int) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	for b.nBits < n {
		if b.bytePos >= len(b.data) {
			return 0, io.ErrUnexpectedEOF
		}
		b.bitBuf = (b.bitBuf << 8) | uint64(b.data[b.bytePos])
		b.bytePos++
		b.nBits += 8
	}
	b.nBits -= n
	return uint32((b.bitBuf >> uint(b.nBits)) & ((uint64(1) << uint(n)) - 1)), nil
}

// --- Method 1: DiskDoubler Unix Compress LZW (XADCompressHandle semantics) ---

func decodeDDCompress(src []byte, flags byte, outLen int) ([]byte, error) {
	maxBits := int(flags & 0x1F)
	if maxBits < 9 || maxBits > 16 {
		return nil, fmt.Errorf("invalid Compress maxBits %d", maxBits)
	}
	blockMode := (flags & 0x80) != 0
	maxSyms := 1 << uint(maxBits)
	reserved := 0
	if blockMode {
		reserved = 1
	}

	parent := make([]int32, maxSyms)
	chr := make([]byte, maxSyms)
	for i := 0; i < 256; i++ {
		parent[i] = -1
		chr[i] = byte(i)
	}

	var bitBuf uint64
	var nBits uint
	pos := 0
	readBits := func(w uint) (int, bool) {
		for nBits < w {
			if pos >= len(src) {
				return 0, false
			}
			bitBuf |= uint64(src[pos]) << nBits
			pos++
			nBits += 8
		}
		v := int(bitBuf & ((uint64(1) << w) - 1))
		bitBuf >>= w
		nBits -= w
		return v, true
	}

	numSyms := 256 + reserved
	prevSym := -1
	symSize := uint(9)
	symCount := 0

	findFirst := func(s int) byte {
		for parent[s] >= 0 {
			s = int(parent[s])
		}
		return chr[s]
	}

	stack := make([]byte, maxSyms)
	out := make([]byte, 0, outLen)

	for len(out) < outLen {
		var sym int
		for {
			s, ok := readBits(symSize)
			if !ok {
				return out, nil
			}
			symCount++
			if blockMode && s == 256 {
				if rem := symCount % 8; rem != 0 {
					for skip := 8 - rem; skip > 0; skip-- {
						readBits(symSize)
					}
				}
				numSyms = 256 + reserved
				prevSym = -1
				symSize = 9
				symCount = 0
				continue
			}
			sym = s
			break
		}

		if prevSym < 0 {
			if sym >= numSyms {
				return nil, fmt.Errorf("invalid initial LZW code %d", sym)
			}
			prevSym = sym
		} else {
			var post byte
			if sym < numSyms {
				post = findFirst(sym)
			} else if sym == numSyms {
				post = findFirst(prevSym)
			} else {
				return nil, fmt.Errorf("invalid LZW code %d >= %d", sym, numSyms)
			}
			p := prevSym
			prevSym = sym
			if numSyms < maxSyms {
				parent[numSyms] = int32(p)
				chr[numSyms] = post
				numSyms++
				if numSyms < maxSyms && (numSyms&(numSyms-1)) == 0 {
					symSize++
				}
			}
		}

		sp := 0
		for s := prevSym; s >= 0; s = int(parent[s]) {
			if sp >= len(stack) {
				return nil, fmt.Errorf("LZW decode cycle")
			}
			stack[sp] = chr[s]
			sp++
		}
		for i := sp - 1; i >= 0 && len(out) < outLen; i-- {
			out = append(out, stack[i])
		}
	}
	return out, nil
}

// --- Method 2 / 5: Splay-tree adaptive Huffman ---

type splayTree struct {
	parents [512]uint8
	left    [256]uint16
	right   [256]uint16
}

func decodeMethod2(src []byte, outLen int, numTrees int) ([]byte, error) {
	if numTrees <= 0 {
		numTrees = 256
	}
	trees := make([]splayTree, numTrees)
	for i := 0; i < numTrees; i++ {
		for j := 0; j < 256; j++ {
			trees[i].parents[2*j] = uint8(j)
			trees[i].parents[2*j+1] = uint8(j)
			trees[i].left[j] = uint16(j * 2)
			trees[i].right[j] = uint16(j*2 + 1)
		}
	}

	br := &msbReader{data: src}
	out := make([]byte, outLen)
	currTree := 0

	for i := 0; i < outLen; i++ {
		t := &trees[currTree]
		node := uint16(1)
		for node < 0x100 {
			bit, err := br.readBits(1)
			if err != nil {
				return nil, err
			}
			if bit != 0 {
				node = t.right[node]
			} else {
				node = t.left[node]
			}
		}
		b := byte(node - 0x100)
		out[i] = b

		// Semi-splay update
		n := node
		for {
			parent := uint16(t.parents[n])
			if parent == 1 {
				break
			}
			gp := uint16(t.parents[parent])
			uncle := t.left[gp]
			if uncle == parent {
				uncle = t.right[gp]
				t.right[gp] = n
			} else {
				t.left[gp] = n
			}
			if t.left[parent] != n {
				t.right[parent] = uncle
			} else {
				t.left[parent] = uncle
			}
			t.parents[n] = uint8(gp)
			t.parents[uncle] = uint8(parent)
			n = gp
			if n == 1 {
				break
			}
		}
		currTree = int(b) % numTrees
	}
	return out, nil
}

// --- Method 6 / 9: DiskDoubler ADn ---

func decodeADn(src []byte, outLen int) ([]byte, error) {
	out := make([]byte, 0, outLen)
	pos := 0
	for len(out) < outLen {
		if pos+12 > len(src) {
			return nil, fmt.Errorf("diskdoubler: truncated ADn block header")
		}
		hdr := src[pos : pos+12]
		var hx byte
		for i := 0; i < 11; i++ {
			hx ^= hdr[i]
		}
		if hx != hdr[11] {
			return nil, fmt.Errorf("diskdoubler: ADn header XOR mismatch")
		}
		compSize := int(binary.BigEndian.Uint16(hdr[0:2]))
		uncompSize := int(binary.BigEndian.Uint16(hdr[2:4]))
		flags := hdr[9]
		if uncompSize > 0x2000 {
			return nil, fmt.Errorf("diskdoubler: invalid ADn uncompSize %d", uncompSize)
		}
		pos += 12
		if pos+compSize > len(src) {
			return nil, fmt.Errorf("diskdoubler: truncated ADn block payload")
		}
		blkData := src[pos : pos+compSize]
		pos += compSize

		blkOut := make([]byte, 0, uncompSize)
		if flags&1 != 0 {
			if uncompSize > len(blkData) {
				return nil, fmt.Errorf("diskdoubler: truncated uncompressed ADn block")
			}
			blkOut = append(blkOut, blkData[:uncompSize]...)
		} else {
			br := &msbReader{data: blkData}
			for len(blkOut) < uncompSize {
				isMatch, err := br.readBits(1)
				if err != nil {
					return nil, err
				}
				if isMatch == 0 {
					v, err := br.readBits(8)
					if err != nil {
						return nil, err
					}
					blkOut = append(blkOut, byte(v))
				} else {
					isFar, err := br.readBits(1)
					if err != nil {
						return nil, err
					}
					offBits := 8
					if isFar != 0 {
						offBits = 12
					}
					offV, err := br.readBits(offBits)
					if err != nil {
						return nil, err
					}
					offset := int(offV)
					if offset == 0 || offset > len(blkOut) {
						return nil, fmt.Errorf("diskdoubler: ADn invalid offset %d at %d", offset, len(blkOut))
					}

					var length int
					b0, err := br.readBits(1)
					if err != nil {
						return nil, err
					}
					if b0 == 0 {
						length = 2
					} else {
						b1, err := br.readBits(1)
						if err != nil {
							return nil, err
						}
						if b1 == 0 {
							b2, err := br.readBits(1)
							if err != nil {
								return nil, err
							}
							if b2 == 0 {
								length = 3
							} else {
								length = 4
							}
						} else {
							ex, err := br.readBits(4)
							if err != nil {
								return nil, err
							}
							length = int(ex) + 5
						}
					}

					if len(blkOut)+length > uncompSize {
						length = uncompSize - len(blkOut)
					}
					if length > offset {
						return nil, fmt.Errorf("diskdoubler: ADn length %d > offset %d", length, offset)
					}
					for k := 0; k < length; k++ {
						blkOut = append(blkOut, blkOut[len(blkOut)-offset])
					}
				}
			}
		}

		need := outLen - len(out)
		if len(blkOut) > need {
			blkOut = blkOut[:need]
		}
		out = append(out, blkOut...)
	}
	return out, nil
}

// --- Method 10: DiskDoubler DDn ---

type ddPrefixNode struct {
	left, right int
}

type ddPrefixCode struct {
	nodes  []ddPrefixNode
	single bool
	sym    int
}

func buildDDPrefix(lengths []int, maxLen int) (*ddPrefixCode, error) {
	if maxLen > 31 {
		maxLen = 31
	}
	var count [32]int
	nonZero := 0
	lastSym := 0
	for s, l := range lengths {
		if l < 0 || l > maxLen {
			return nil, fmt.Errorf("diskdoubler: invalid DDn code length %d", l)
		}
		if l > 0 {
			count[l]++
			nonZero++
			lastSym = s
		}
	}
	if nonZero == 0 {
		return nil, fmt.Errorf("diskdoubler: empty DDn prefix code")
	}
	if nonZero == 1 {
		return &ddPrefixCode{single: true, sym: lastSym}, nil
	}
	var nextCode [32]uint32
	var code uint32
	for bits := 1; bits <= maxLen; bits++ {
		code = (code + uint32(count[bits-1])) << 1
		nextCode[bits] = code
	}
	pc := &ddPrefixCode{nodes: make([]ddPrefixNode, 1)}
	for sym, l := range lengths {
		if l == 0 {
			continue
		}
		c := nextCode[l]
		nextCode[l]++
		node := 0
		for b := l - 1; b >= 0; b-- {
			bit := (c >> uint(b)) & 1
			if b == 0 {
				if bit == 0 {
					pc.nodes[node].left = -(sym + 1)
				} else {
					pc.nodes[node].right = -(sym + 1)
				}
			} else {
				var next int
				if bit == 0 {
					next = pc.nodes[node].left
					if next == 0 {
						next = len(pc.nodes)
						pc.nodes = append(pc.nodes, ddPrefixNode{})
						pc.nodes[node].left = next
					}
				} else {
					next = pc.nodes[node].right
					if next == 0 {
						next = len(pc.nodes)
						pc.nodes = append(pc.nodes, ddPrefixNode{})
						pc.nodes[node].right = next
					}
				}
				if next < 0 {
					return nil, fmt.Errorf("diskdoubler: DDn prefix collision")
				}
				node = next
			}
		}
	}
	return pc, nil
}

func (b *msbReader) decodeDDPrefix(pc *ddPrefixCode) (int, error) {
	if pc.single {
		return pc.sym, nil
	}
	node := 0
	for {
		bit, err := b.readBits(1)
		if err != nil {
			return 0, err
		}
		var next int
		if bit == 0 {
			next = pc.nodes[node].left
		} else {
			next = pc.nodes[node].right
		}
		if next < 0 {
			return -next - 1, nil
		}
		if next == 0 {
			return 0, fmt.Errorf("diskdoubler: invalid DDn code")
		}
		node = next
	}
}

func readDDnCode(br *msbReader) (*ddPrefixCode, error) {
	head, err := br.readU32BE()
	if err != nil {
		return nil, err
	}
	numCodes := int((head>>24)&0xFF) + 1
	numBytes := int((head >> 13) & 0x7FF)
	maxLen := int((head >> 8) & 0x1F)
	numBits := int((head >> 3) & 0x1F)
	endOff := br.bytePos + numBytes

	lengths := make([]int, numCodes)
	if head&0x04 != 0 {
		for i := 0; i < numCodes; i++ {
			flag, err := br.readBits(1)
			if err != nil {
				return nil, err
			}
			if flag != 0 {
				v, err := br.readBits(numBits)
				if err != nil {
					return nil, err
				}
				if int(v) > maxLen {
					return nil, fmt.Errorf("diskdoubler: DDn code len %d > max %d", v, maxLen)
				}
				lengths[i] = int(v)
			}
		}
	} else {
		for i := 0; i < numCodes; i++ {
			v, err := br.readBits(numBits)
			if err != nil {
				return nil, err
			}
			if int(v) > maxLen {
				return nil, fmt.Errorf("diskdoubler: DDn code len %d > max %d", v, maxLen)
			}
			lengths[i] = int(v)
		}
	}
	br.seekByte(endOff)
	return buildDDPrefix(lengths, maxLen)
}

func decodeDDn(src []byte, outLen int) ([]byte, error) {
	const winSize = 65536
	const winMask = winSize - 1
	var win [winSize]byte

	out := make([]byte, 0, outLen)
	br := &msbReader{data: src}
	nextBlock := 0

	for len(out) < outLen {
		br.seekByte(nextBlock)
		if br.bytePos+22 > len(src) {
			return nil, fmt.Errorf("diskdoubler: truncated DDn block header")
		}
		hdr := src[br.bytePos : br.bytePos+22]
		var hx byte
		for i := 0; i < 21; i++ {
			hx ^= hdr[i]
		}
		if hx != hdr[21] {
			return nil, fmt.Errorf("diskdoubler: DDn block header XOR mismatch")
		}
		br.seekByte(br.bytePos + 22)

		uncompSize := int(binary.BigEndian.Uint32(hdr[0:4]))
		numLiterals := int(binary.BigEndian.Uint16(hdr[4:6]))
		numOffsets := int(binary.BigEndian.Uint16(hdr[6:8]))
		lenCompSize := int(binary.BigEndian.Uint16(hdr[8:10]))
		litCompSize := int(binary.BigEndian.Uint16(hdr[10:12]))
		offCompSize := int(binary.BigEndian.Uint16(hdr[12:14]))
		flags := hdr[14]
		uncompCorrectXOR := hdr[19]

		blockStartPos := len(out)
		blockEnd := blockStartPos + uncompSize
		if blockEnd > outLen {
			blockEnd = outLen
		}

		if flags&0x40 != 0 {
			nextBlock = br.bytePos + uncompSize
			for len(out) < blockEnd {
				b, err := br.readByte()
				if err != nil {
					return nil, err
				}
				win[len(out)&winMask] = b
				out = append(out, b)
			}
		} else {
			litStart := br.bytePos + offCompSize
			lenStart := litStart + litCompSize
			nextBlock = lenStart + lenCompSize

			offCode, err := readDDnCode(br)
			if err != nil {
				return nil, err
			}
			offsets := make([]int, numOffsets)
			for i := 0; i < numOffsets; i++ {
				slot, err := br.decodeDDPrefix(offCode)
				if err != nil {
					return nil, err
				}
				if slot < 4 {
					offsets[i] = slot + 1
				} else {
					nb := slot/2 - 1
					base := ((2 + (slot & 1)) << uint(nb)) + 1
					ex, err := br.readBits(nb)
					if err != nil {
						return nil, err
					}
					offsets[i] = base + int(ex)
				}
			}

			br.seekByte(litStart)
			literals := make([]byte, numLiterals)
			if flags&0x80 != 0 {
				litCode, err := readDDnCode(br)
				if err != nil {
					return nil, err
				}
				for i := 0; i < numLiterals; i++ {
					sym, err := br.decodeDDPrefix(litCode)
					if err != nil {
						return nil, err
					}
					literals[i] = byte(sym)
				}
			} else {
				if br.bytePos+numLiterals > len(src) {
					return nil, fmt.Errorf("diskdoubler: truncated DDn literals")
				}
				copy(literals, src[br.bytePos:br.bytePos+numLiterals])
			}

			br.seekByte(lenStart)
			lenCode, err := readDDnCode(br)
			if err != nil {
				return nil, err
			}

			litIdx := 0
			offIdx := 0
			for len(out) < blockEnd {
				code, err := br.decodeDDPrefix(lenCode)
				if err != nil {
					return nil, err
				}
				if code == 0 {
					if litIdx >= len(literals) {
						return nil, fmt.Errorf("diskdoubler: DDn literal underflow")
					}
					b := literals[litIdx]
					litIdx++
					win[len(out)&winMask] = b
					out = append(out, b)
				} else if code < 128 {
					length := code + 2
					if offIdx >= len(offsets) {
						return nil, fmt.Errorf("diskdoubler: DDn offset underflow")
					}
					offset := offsets[offIdx]
					offIdx++
					if offset <= 0 || offset > len(out) {
						return nil, fmt.Errorf("diskdoubler: DDn invalid offset %d at %d", offset, len(out))
					}
					if len(out)+length > blockEnd {
						length = blockEnd - len(out)
					}
					for k := 0; k < length; k++ {
						b := win[(len(out)-offset)&winMask]
						win[len(out)&winMask] = b
						out = append(out, b)
					}
				} else {
					length := 1 << uint(code-128)
					if len(out)+length > blockEnd {
						length = blockEnd - len(out)
					}
					if litIdx+length > len(literals) {
						return nil, fmt.Errorf("diskdoubler: DDn literal run underflow")
					}
					for k := 0; k < length; k++ {
						b := literals[litIdx]
						litIdx++
						win[len(out)&winMask] = b
						out = append(out, b)
					}
				}
			}
		}

		if uncompSize <= winSize && len(out)-blockStartPos == uncompSize {
			var x byte
			for i := blockStartPos; i < len(out); i++ {
				x ^= out[i]
			}
			if x != uncompCorrectXOR {
				return nil, fmt.Errorf("diskdoubler: DDn block XOR checksum mismatch")
			}
		}
	}
	return out, nil
}

func decodeForkData(r io.ReaderAt, fileSize int64, fk ddFork) ([]byte, error) {
	if fk.size == 0 {
		return []byte{}, nil
	}
	raw, err := archiveutil.ReadSlice(r, fileSize, fk.dataOff, fk.compSize)
	if err != nil {
		return nil, err
	}

	xorVal := byte(0)
	if fk.info1 >= 0x2A && (fk.info2&0x80) == 0 {
		xorVal = 0x5A
	}

	var out []byte
	switch fk.method & 0x7F {
	case 0: // Store
		out = raw
		if int64(len(out)) > fk.size {
			out = out[:fk.size]
		}

	case 1: // Unix Compress (LZW matching XADCompressHandle)
		if len(raw) < 3 {
			return nil, fmt.Errorf("diskdoubler: truncated Compress header")
		}
		m1 := raw[0] ^ xorVal
		m2 := raw[1] ^ xorVal
		flags := raw[2] ^ xorVal
		out, err = decodeDDCompress(raw[3:], flags, int(fk.size))
		if err != nil {
			return nil, fmt.Errorf("diskdoubler: Compress decode: %w", err)
		}
		if xorVal != 0 {
			for i := range out {
				out[i] ^= xorVal
			}
		}
		wantSum := uint16(int(fk.crc) - int(m1) - int(m2) - int(flags))
		if got := crc16.Sum16(out); got != wantSum {
			return nil, fmt.Errorf("diskdoubler: Compress checksum mismatch (got 0x%04x, want 0x%04x)", got, wantSum)
		}

	case 2, 5: // Method 2 / 5 (Splay-tree)
		numTrees := 256
		stream := raw
		if (fk.method & 0x7F) == 5 {
			if len(raw) < 1 {
				return nil, fmt.Errorf("diskdoubler: truncated method 5 header")
			}
			numTrees = int(raw[0])
			if numTrees == 0 {
				numTrees = 256
			}
			stream = raw[1:]
		}
		out, err = decodeMethod2(stream, int(fk.size), numTrees)
		if err != nil {
			return nil, err
		}
		if xorVal != 0 {
			for i := range out {
				out[i] ^= xorVal
			}
		}
		if got := crc16.Sum16(out); got != fk.crc {
			return nil, fmt.Errorf("diskdoubler: Method %d checksum mismatch (got 0x%04x, want 0x%04x)", fk.method&0x7F, got, fk.crc)
		}

	case 6, 9: // DiskDoubler ADn
		out, err = decodeADn(raw, int(fk.size))
		if err != nil {
			return nil, err
		}

	case 7: // Stac LZS
		if len(raw) < 18 {
			return nil, fmt.Errorf("diskdoubler: truncated Stac LZS header")
		}
		numEntries := int(binary.BigEndian.Uint32(raw[6:10]))
		skip := 18 + 2*numEntries
		if skip > len(raw) {
			return nil, fmt.Errorf("diskdoubler: Stac LZS table out of bounds")
		}
		inv := make([]byte, len(raw)-skip)
		for i, b := range raw[skip:] {
			inv[i] = b ^ 0xFF
		}
		out, _, err = lzstac.Decode(inv, lzstac.Options{MaxOutput: fk.size})
		if err != nil {
			return nil, fmt.Errorf("diskdoubler: Stac LZS decode: %w", err)
		}
		for i := range out {
			out[i] ^= 0xFF
		}

	case 8: // Compact Pro (LZH blockSize 0xfff0 + RLE8182)
		if len(raw) < 16 {
			return nil, fmt.Errorf("diskdoubler: truncated Compact Pro header")
		}
		var sub int
		for i := 0; i < 16; i++ {
			sub += int(raw[i])
		}
		useLZH := sub == 0
		out, err = cpt.DecodeBlock(raw[16:], fk.size, useLZH, 0xFFF0)
		if err != nil {
			return nil, fmt.Errorf("diskdoubler: Compact Pro decode: %w", err)
		}
		if got := crc16.ChecksumARC(out); got != fk.crc {
			return nil, fmt.Errorf("diskdoubler: Compact Pro CRC16 mismatch (got 0x%04x, want 0x%04x)", got, fk.crc)
		}

	case 10: // DiskDoubler DDn
		out, err = decodeDDn(raw, int(fk.size))
		if err != nil {
			return nil, err
		}

	default:
		return nil, fmt.Errorf("diskdoubler: unsupported compression method %d", fk.method&0x7F)
	}

	switch fk.deltaType {
	case 0:
	case 1:
		var acc byte
		for i, b := range out {
			acc += b
			out[i] = acc
		}
	default:
		return nil, fmt.Errorf("diskdoubler: unsupported delta type %d", fk.deltaType)
	}

	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	forks, err := parseArchive(r, size, opts.OriginalName)
	if err != nil {
		return err
	}
	for _, fk := range forks {
		if fk.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    fk.name,
				IsDir:   true,
				ModTime: fk.modTime,
			}, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		out, err := decodeForkData(r, size, fk)
		if err != nil {
			return fmt.Errorf("diskdoubler: %q: %w", fk.name, err)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           fk.name,
			Size:           int64(len(out)),
			CompressedSize: fk.compSize,
			ModTime:        fk.modTime,
			Method:         methodName(fk.method),
		}, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}
