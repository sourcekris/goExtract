package cpt

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	lzhBlockSize   = 0x1fff0
	lzhWindowSize  = 8192
	maxDirDepth    = 64
	maxEntries     = 65535
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Classic Macintosh Compact Pro (.cpt) archives,
// supporting nested folders, RLE8182 and LZH+RLE8182 forks, and uninverted IEEE CRC-32 checks.
type Format struct{}

func (f *Format) ID() string           { return "cpt" }
func (f *Format) Name() string         { return "Compact Pro" }
func (f *Format) Extensions() []string { return []string{"cpt"} }
func (f *Format) Headerless() bool     { return false }

type cptFile struct {
	path        string
	isDir       bool
	modTime     time.Time
	flags       uint16
	crc         uint32 // uninverted IEEE CRC-32 of (rsrcFork || dataFork)
	fileOffset  int64
	rsrcLen     int64
	dataLen     int64
	rsrcCompLen int64
	dataCompLen int64
}

func uninvertedCRC32(data []byte) uint32 {
	return archiveutil.CRC32Uninverted(data)
}

func parseDirectory(r io.ReaderAt, size int64) ([]cptFile, error) {
	if size < 15 {
		return nil, errors.New("cpt: file too small")
	}
	var hdr [8]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if hdr[0] != 0x01 {
		return nil, errors.New("cpt: invalid marker byte")
	}
	dirOff := int64(binary.BigEndian.Uint32(hdr[4:8]))
	if dirOff < 8 || dirOff+7 > size {
		return nil, fmt.Errorf("cpt: directory offset %d out of range", dirOff)
	}

	var dirHdr [7]byte
	if _, err := r.ReadAt(dirHdr[:], dirOff); err != nil {
		return nil, err
	}
	wantCRC := binary.BigEndian.Uint32(dirHdr[0:4])
	numEntries := int(binary.BigEndian.Uint16(dirHdr[4:6]))
	commentLen := int(dirHdr[6])
	if dirOff+7+int64(commentLen) > size {
		return nil, errors.New("cpt: truncated comment")
	}

	// Read and CRC-verify the entire directory block in one bounded pass.
	pos := dirOff + 4
	h := crc32.NewIEEE()
	h.Write(dirHdr[4:7])
	pos += 3

	if commentLen > 0 {
		cbuf := make([]byte, commentLen)
		if _, err := r.ReadAt(cbuf, pos); err != nil {
			return nil, err
		}
		h.Write(cbuf)
		pos += int64(commentLen)
	}

	// Collect raw entry bytes while updating CRC, then parse tree structure.
	entriesStart := pos
	var tmp [256]byte
	for i := 0; i < numEntries; i++ {
		if pos+1 > size {
			return nil, errors.New("cpt: truncated directory entry")
		}
		if _, err := r.ReadAt(tmp[:1], pos); err != nil {
			return nil, err
		}
		nameByte := tmp[0]
		nameLen := int(nameByte & 0x7F)
		metaLen := 45
		if nameByte&0x80 != 0 {
			metaLen = 2
		}
		recLen := 1 + nameLen + metaLen
		if pos+int64(recLen) > size {
			return nil, errors.New("cpt: truncated directory record")
		}
		if _, err := r.ReadAt(tmp[:recLen], pos); err != nil {
			return nil, err
		}
		h.Write(tmp[:recLen])
		pos += int64(recLen)
	}

	if gotCRC := ^h.Sum32(); gotCRC != wantCRC {
		return nil, fmt.Errorf("cpt: directory CRC-32 mismatch (expected %08X, got %08X)", wantCRC, gotCRC)
	}

	rawDir := make([]byte, int(pos-entriesStart))
	if len(rawDir) > 0 {
		if _, err := r.ReadAt(rawDir, entriesStart); err != nil {
			return nil, err
		}
	}

	var files []cptFile
	off := 0
	var walk func(parent string, rem int, depth int) error
	walk = func(parent string, rem int, depth int) error {
		if depth > maxDirDepth {
			return errors.New("cpt: directory nesting too deep")
		}
		for rem > 0 {
			if off >= len(rawDir) {
				return errors.New("cpt: unexpected end of directory")
			}
			nameByte := rawDir[off]
			off++
			nameLen := int(nameByte & 0x7F)
			if off+nameLen > len(rawDir) {
				return errors.New("cpt: truncated entry name")
			}
			name := strings.ReplaceAll(string(rawDir[off:off+nameLen]), ":", "/")
			name = strings.TrimSpace(name)
			off += nameLen
			if name == "" {
				name = "unnamed"
			}
			fullPath := name
			if parent != "" {
				fullPath = parent + "/" + name
			}

			if nameByte&0x80 != 0 {
				if off+2 > len(rawDir) {
					return errors.New("cpt: truncated folder header")
				}
				subCount := int(binary.BigEndian.Uint16(rawDir[off : off+2]))
				off += 2
				if subCount > rem-1 {
					return fmt.Errorf("cpt: folder %q entry count %d exceeds remaining %d", fullPath, subCount, rem-1)
				}
				files = append(files, cptFile{path: fullPath, isDir: true})
				if err := walk(fullPath, subCount, depth+1); err != nil {
					return err
				}
				rem -= subCount + 1
				continue
			}

			if off+45 > len(rawDir) {
				return errors.New("cpt: truncated file metadata")
			}
			meta := rawDir[off : off+45]
			off += 45

			fileOff := int64(binary.BigEndian.Uint32(meta[1:5]))
			modTime := archtime.FromMac1904(binary.BigEndian.Uint32(meta[17:21]))
			fileCRC := binary.BigEndian.Uint32(meta[23:27])
			flags := binary.BigEndian.Uint16(meta[27:29])
			rsrcLen := int64(binary.BigEndian.Uint32(meta[29:33]))
			dataLen := int64(binary.BigEndian.Uint32(meta[33:37]))
			rsrcCompLen := int64(binary.BigEndian.Uint32(meta[37:41]))
			dataCompLen := int64(binary.BigEndian.Uint32(meta[41:45]))

			if _, err := archiveutil.CheckOutputSize(rsrcLen+dataLen, 0); err != nil {
				return fmt.Errorf("cpt: %w", err)
			}
			if fileOff < 8 || fileOff+rsrcCompLen+dataCompLen > size {
				return fmt.Errorf("cpt: file %q payload out of bounds", fullPath)
			}

			files = append(files, cptFile{
				path:        fullPath,
				modTime:     modTime,
				flags:       flags,
				crc:         fileCRC,
				fileOffset:  fileOff,
				rsrcLen:     rsrcLen,
				dataLen:     dataLen,
				rsrcCompLen: rsrcCompLen,
				dataCompLen: dataCompLen,
			})
			rem--
		}
		return nil
	}

	if err := walk("", numEntries, 0); err != nil {
		return nil, err
	}
	return files, nil
}

// --- Compact Pro RLE8182 ---

func decodeRLE8182(r io.Reader, expectedLen int64) ([]byte, error) {
	if expectedLen == 0 {
		return []byte{}, nil
	}
	out, err := archiveutil.AllocOutput(expectedLen)
	if err != nil {
		return nil, err
	}
	var src []byte
	var pos int
	var readByte func() (byte, error)
	if br, ok := r.(*bytes.Reader); ok {
		src = make([]byte, br.Len())
		_, _ = io.ReadFull(br, src)
		readByte = func() (byte, error) {
			if pos >= len(src) {
				return 0, io.ErrUnexpectedEOF
			}
			b := src[pos]
			pos++
			return b, nil
		}
	} else {
		var tmp [1]byte
		readByte = func() (byte, error) {
			n, err := r.Read(tmp[:])
			if n == 0 {
				if err == nil {
					return 0, io.ErrUnexpectedEOF
				}
				return 0, err
			}
			return tmp[0], nil
		}
	}

	var saved byte
	repeat := 0
	halfEscaped := false
	written := 0

	for written < len(out) {
		if repeat > 0 {
			out[written] = saved
			written++
			repeat--
			continue
		}
		var b byte
		if halfEscaped {
			b = 0x81
			halfEscaped = false
		} else {
			var err error
			b, err = readByte()
			if err != nil {
				return nil, fmt.Errorf("cpt: rle8182: %w", err)
			}
		}

		if b != 0x81 {
			saved = b
			out[written] = b
			written++
			continue
		}

		b2, err := readByte()
		if err != nil {
			return nil, fmt.Errorf("cpt: rle8182 escape: %w", err)
		}
		if b2 == 0x82 {
			cnt, err := readByte()
			if err != nil {
				return nil, fmt.Errorf("cpt: rle8182 count: %w", err)
			}
			if cnt == 0 {
				out[written] = 0x81
				written++
				saved = 0x82
				repeat = 1
			} else if cnt >= 2 {
				out[written] = saved
				written++
				repeat = int(cnt) - 2
			}
		} else if b2 == 0x81 {
			halfEscaped = true
			saved = 0x81
			out[written] = 0x81
			written++
		} else {
			out[written] = 0x81
			written++
			saved = b2
			repeat = 1
		}
	}
	return out, nil
}

// --- Compact Pro LZH (8 KiB LZSS + 3 canonical MSB-first Huffman tables per block) ---

type cptPrefixCode struct {
	single    bool
	singleVal int
	maxBits   int
	count     [16]int
	maxCode   [16]int
	valOffset [16]int
	symbols   []int
}

func buildCPTPrefixCode(lengths []int) (*cptPrefixCode, error) {
	c := &cptPrefixCode{}
	total := 0
	for _, l := range lengths {
		if l < 0 || l > 15 {
			return nil, fmt.Errorf("cpt: invalid huffman length %d", l)
		}
		if l > 0 {
			c.count[l]++
			if l > c.maxBits {
				c.maxBits = l
			}
			total++
		}
	}
	if total == 0 {
		return c, nil
	}
	c.symbols = make([]int, total)
	var offs [16]int
	idx := 0
	code := 0
	for bits := 1; bits <= c.maxBits; bits++ {
		c.maxCode[bits] = code + c.count[bits] - 1
		c.valOffset[bits] = idx - code
		offs[bits] = idx
		idx += c.count[bits]
		code = (code + c.count[bits]) << 1
	}
	for sym, l := range lengths {
		if l > 0 {
			c.symbols[offs[l]] = sym
			offs[l]++
		}
	}
	return c, nil
}

type lzhBitStream struct {
	data    []byte
	bytePos int
	cur     byte
	nbits   int
}

func (s *lzhBitStream) readByte() (byte, error) {
	if s.nbits == 0 {
		if s.bytePos >= len(s.data) {
			return 0, io.ErrUnexpectedEOF
		}
		b := s.data[s.bytePos]
		s.bytePos++
		return b, nil
	}
	v, err := s.readBits(8)
	return byte(v), err
}

func (s *lzhBitStream) readBit() (uint32, error) {
	if s.nbits == 0 {
		if s.bytePos >= len(s.data) {
			return 0, io.ErrUnexpectedEOF
		}
		s.cur = s.data[s.bytePos]
		s.bytePos++
		s.nbits = 8
	}
	s.nbits--
	return uint32((s.cur >> uint(s.nbits)) & 1), nil
}

func (s *lzhBitStream) readBits(n int) (uint32, error) {
	var v uint32
	for i := 0; i < n; i++ {
		b, err := s.readBit()
		if err != nil {
			return 0, err
		}
		v = (v << 1) | b
	}
	return v, nil
}

func (s *lzhBitStream) skipToByteBoundary() {
	s.nbits = 0
}

func (s *lzhBitStream) skipBytes(n int) error {
	if s.bytePos+n > len(s.data) {
		return io.ErrUnexpectedEOF
	}
	s.bytePos += n
	return nil
}

func (s *lzhBitStream) decodeSym(c *cptPrefixCode) (int, error) {
	if c.single {
		return c.singleVal, nil
	}
	if c.maxBits == 0 {
		return 0, errors.New("cpt: empty huffman table")
	}
	code := 0
	for bits := 1; bits <= c.maxBits; bits++ {
		b, err := s.readBit()
		if err != nil {
			return 0, err
		}
		code = (code << 1) | int(b)
		if c.count[bits] > 0 && code <= c.maxCode[bits] {
			return c.symbols[code+c.valOffset[bits]], nil
		}
	}
	return 0, errors.New("cpt: invalid huffman code")
}

func (s *lzhBitStream) parseCodeTable(size int) (*cptPrefixCode, error) {
	nb, err := s.readByte()
	if err != nil {
		return nil, err
	}
	numBytes := int(nb)
	if numBytes*2 > size {
		return nil, fmt.Errorf("cpt: code table size %d exceeds %d", numBytes*2, size)
	}
	lengths := make([]int, size)
	for i := 0; i < numBytes; i++ {
		v, err := s.readByte()
		if err != nil {
			return nil, err
		}
		lengths[2*i] = int(v >> 4)
		lengths[2*i+1] = int(v & 0x0F)
	}
	return buildCPTPrefixCode(lengths)
}

// lzhReader streams bytes from a Compact Pro LZH stream into decodeRLE8182.
type lzhReader struct {
	bs         lzhBitStream
	win        [lzhWindowSize]byte
	pos        int
	matchSrc   int
	matchRem   int
	blockSize  int
	blockCount int
	blockStart int
	litCode    *cptPrefixCode
	lenCode    *cptPrefixCode
	offCode    *cptPrefixCode
	eof        bool
}

func newLZHReader(data []byte, blkSize int) *lzhReader {
	if blkSize <= 0 {
		blkSize = lzhBlockSize
	}
	return &lzhReader{
		bs:         lzhBitStream{data: data},
		blockSize:  blkSize,
		blockCount: blkSize,
	}
}

func (l *lzhReader) Read(p []byte) (int, error) {
	out := 0
	for out < len(p) {
		if l.matchRem > 0 {
			b := l.win[l.matchSrc&(lzhWindowSize-1)]
			l.matchSrc++
			l.matchRem--
			l.win[l.pos&(lzhWindowSize-1)] = b
			l.pos++
			p[out] = b
			out++
			continue
		}
		if l.eof {
			if out > 0 {
				return out, nil
			}
			return 0, io.EOF
		}

		if l.blockCount >= l.blockSize {
			if l.blockStart > 0 {
				l.bs.skipToByteBoundary()
				skip := 2
				if (l.bs.bytePos-l.blockStart)&1 != 0 {
					skip = 3
				}
				if err := l.bs.skipBytes(skip); err != nil {
					l.eof = true
					if out > 0 {
						return out, nil
					}
					return 0, io.EOF
				}
			}
			var err error
			if l.litCode, err = l.bs.parseCodeTable(256); err != nil {
				return out, err
			}
			if l.lenCode, err = l.bs.parseCodeTable(64); err != nil {
				return out, err
			}
			if l.offCode, err = l.bs.parseCodeTable(128); err != nil {
				return out, err
			}
			l.blockCount = 0
			l.blockStart = l.bs.bytePos
		}

		flag, err := l.bs.readBit()
		if err != nil {
			l.eof = true
			if out > 0 {
				return out, nil
			}
			return 0, io.EOF
		}
		if flag == 1 {
			l.blockCount += 2
			sym, err := l.bs.decodeSym(l.litCode)
			if err != nil {
				return out, err
			}
			b := byte(sym)
			l.win[l.pos&(lzhWindowSize-1)] = b
			l.pos++
			p[out] = b
			out++
		} else {
			l.blockCount += 3
			mLen, err := l.bs.decodeSym(l.lenCode)
			if err != nil {
				return out, err
			}
			hiOff, err := l.bs.decodeSym(l.offCode)
			if err != nil {
				return out, err
			}
			loOff, err := l.bs.readBits(6)
			if err != nil {
				return out, err
			}
			offset := (hiOff << 6) | int(loOff)
			l.matchSrc = l.pos - offset
			l.matchRem = mLen
		}
	}
	return out, nil
}

// DecodeBlock decompresses a Compact Pro RLE8182 or LZH+RLE8182 stream with
// a caller-specified LZH block size (0x1fff0 for Compact Pro, 0xfff0 for DiskDoubler method 8).
func DecodeBlock(raw []byte, origLen int64, useLZH bool, blkSize int) ([]byte, error) {
	if origLen == 0 {
		return []byte{}, nil
	}
	var src io.Reader
	if useLZH {
		src = newLZHReader(raw, blkSize)
	} else {
		src = bytes.NewReader(raw)
	}
	return decodeRLE8182(src, origLen)
}

func decodeFork(r io.ReaderAt, fileSize, offset, compLen, origLen int64, useLZH bool) ([]byte, error) {
	if origLen == 0 {
		return []byte{}, nil
	}
	raw, err := archiveutil.ReadSlice(r, fileSize, offset, compLen)
	if err != nil {
		return nil, err
	}
	return DecodeBlock(raw, origLen, useLZH, lzhBlockSize)
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseDirectory(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "Compact Pro",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	files, err := parseDirectory(r, size)
	if err != nil {
		return nil, err
	}
	var out []format.Entry
	for _, cf := range files {
		if cf.isDir {
			out = append(out, format.Entry{Name: cf.path, IsDir: true})
			continue
		}
		if cf.dataLen > 0 || cf.rsrcLen == 0 {
			m := "RLE"
			if cf.flags&4 != 0 {
				m = "LZH+RLE"
			}
			out = append(out, format.Entry{
				Name:           cf.path,
				Size:           cf.dataLen,
				CompressedSize: cf.dataCompLen,
				ModTime:        cf.modTime,
				Method:         m,
			})
		}
		if cf.rsrcLen > 0 {
			m := "RLE (rsrc)"
			if cf.flags&2 != 0 {
				m = "LZH+RLE (rsrc)"
			}
			out = append(out, format.Entry{
				Name:           cf.path + ".rsrc",
				Size:           cf.rsrcLen,
				CompressedSize: cf.rsrcCompLen,
				ModTime:        cf.modTime,
				Method:         m,
			})
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	files, err := parseDirectory(r, size)
	if err != nil {
		return err
	}
	for _, cf := range files {
		if cf.isDir {
			if err := sink.WriteEntry(format.Entry{Name: cf.path, IsDir: true}, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if cf.flags&1 != 0 {
			return fmt.Errorf("cpt: entry %q is encrypted (not supported)", cf.path)
		}

		var rsrcBytes, dataBytes []byte
		if cf.rsrcLen > 0 {
			rsrcBytes, err = decodeFork(r, size, cf.fileOffset, cf.rsrcCompLen, cf.rsrcLen, cf.flags&2 != 0)
			if err != nil {
				return fmt.Errorf("cpt: resource fork %q: %w", cf.path, err)
			}
		}
		if cf.dataLen > 0 {
			dataBytes, err = decodeFork(r, size, cf.fileOffset+cf.rsrcCompLen, cf.dataCompLen, cf.dataLen, cf.flags&4 != 0)
			if err != nil {
				return fmt.Errorf("cpt: data fork %q: %w", cf.path, err)
			}
		}

		// Verify shared uninverted IEEE CRC-32 over rsrcFork || dataFork.
		h := crc32.NewIEEE()
		h.Write(rsrcBytes)
		h.Write(dataBytes)
		if gotCRC := ^h.Sum32(); gotCRC != cf.crc {
			return fmt.Errorf("cpt: entry %q CRC-32 mismatch (expected %08X, got %08X)", cf.path, cf.crc, gotCRC)
		}

		if cf.dataLen > 0 || cf.rsrcLen == 0 {
			m := "RLE"
			if cf.flags&4 != 0 {
				m = "LZH+RLE"
			}
			entry := format.Entry{
				Name:           cf.path,
				Size:           cf.dataLen,
				CompressedSize: cf.dataCompLen,
				ModTime:        cf.modTime,
				Method:         m,
				CRC:            cf.crc,
				HasCRC:         cf.rsrcLen == 0,
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(dataBytes)); err != nil {
				return err
			}
		}
		if cf.rsrcLen > 0 {
			m := "RLE (rsrc)"
			if cf.flags&2 != 0 {
				m = "LZH+RLE (rsrc)"
			}
			entry := format.Entry{
				Name:           cf.path + ".rsrc",
				Size:           cf.rsrcLen,
				CompressedSize: cf.rsrcCompLen,
				ModTime:        cf.modTime,
				Method:         m,
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(rsrcBytes)); err != nil {
				return err
			}
		}
	}
	return nil
}
