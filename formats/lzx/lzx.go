package lzx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/ringbuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	globalHeaderLen = 10
	memberHeaderLen = 31
	methodStore     = 0
	methodLZX       = 2
)

func init() {
	format.Register(&Format{})
}

// Format implements Amiga LZX (.lzx) archive extraction (Store & LZX method 2,
// including merged/solid file blocks).
type Format struct{}

func (f *Format) ID() string           { return "lzx" }
func (f *Format) Name() string         { return "Amiga LZX" }
func (f *Format) Extensions() []string { return []string{"lzx"} }
func (f *Format) Headerless() bool     { return false }

type lzxFile struct {
	name        string
	size        int64
	solidOffset int64
	dataCRC     uint32
	modTime     time.Time
}

type lzxBlock struct {
	method     byte
	dataOffset int64
	compSize   int64
	totalSize  int64
	files      []lzxFile
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < globalHeaderLen+memberHeaderLen {
		return format.ProbeResult{}
	}
	var hdr [globalHeaderLen]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[0:3], []byte("LZX")) {
		return format.ProbeResult{}
	}
	blocks, err := parseArchive(r, size)
	if err != nil || len(blocks) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func decodeLZXTime(d uint32) time.Time {
	day := int((d >> 27) & 31)
	month := time.Month(((d >> 23) & 15) + 1)
	year := int((d>>17)&63) + 1970
	hour := int((d >> 12) & 31)
	minute := int((d >> 6) & 63)
	sec := int(d & 63)

	if year >= 2028 {
		year += 2000 - 2028
	} else if year < 1978 {
		year += 2034 - 1970
	}
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || sec > 59 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, sec, 0, time.UTC)
}

func parseArchive(r io.ReaderAt, size int64) ([]lzxBlock, error) {
	if size < globalHeaderLen {
		return nil, fmt.Errorf("lzx: archive too small (%d bytes)", size)
	}
	var ghdr [globalHeaderLen]byte
	if _, err := r.ReadAt(ghdr[:], 0); err != nil {
		return nil, fmt.Errorf("lzx: read header: %w", err)
	}
	if !bytes.Equal(ghdr[0:3], []byte("LZX")) {
		return nil, fmt.Errorf("lzx: invalid magic %q", ghdr[0:3])
	}

	var blocks []lzxBlock
	var pending []lzxFile
	var solidSize int64

	pos := int64(globalHeaderLen)
	for pos+memberHeaderLen <= size {
		var mhdr [memberHeaderLen]byte
		if _, err := r.ReadAt(mhdr[:], pos); err != nil {
			break
		}
		fileSize := int64(binary.LittleEndian.Uint32(mhdr[2:6]))
		compSize := int64(binary.LittleEndian.Uint32(mhdr[6:10]))
		method := mhdr[11]
		commentLen := int(mhdr[14])
		dateRaw := binary.LittleEndian.Uint32(mhdr[18:22])
		dataCRC := binary.LittleEndian.Uint32(mhdr[22:26])
		hdrCRCReported := binary.LittleEndian.Uint32(mhdr[26:30])
		nameLen := int(mhdr[30])

		if method != methodStore && method != methodLZX {
			return nil, fmt.Errorf("lzx: unsupported compression method %d at offset %d", method, pos)
		}
		if nameLen == 0 {
			return nil, fmt.Errorf("lzx: zero filename length at offset %d", pos)
		}

		hdrTotal := int64(memberHeaderLen + nameLen + commentLen)
		if pos+hdrTotal > size {
			return nil, fmt.Errorf("lzx: truncated member header at offset %d", pos)
		}
		fullHdr := make([]byte, hdrTotal)
		if _, err := r.ReadAt(fullHdr, pos); err != nil {
			return nil, err
		}
		// Verify member header CRC-32 with bytes 26..30 zeroed.
		checkHdr := make([]byte, len(fullHdr))
		copy(checkHdr, fullHdr)
		checkHdr[26], checkHdr[27], checkHdr[28], checkHdr[29] = 0, 0, 0, 0
		if got := crc32.ChecksumIEEE(checkHdr); got != hdrCRCReported {
			return nil, fmt.Errorf("lzx: header CRC-32 mismatch at offset %d (expected %08X, got %08X)", pos, hdrCRCReported, got)
		}

		name := strings.ReplaceAll(string(bytes.TrimRight(fullHdr[31:31+nameLen], "\x00")), "\\", "/")
		dataOff := pos + hdrTotal
		if dataOff+compSize > size {
			return nil, fmt.Errorf("lzx: member %q data exceeds archive bounds", name)
		}

		pending = append(pending, lzxFile{
			name:        name,
			size:        fileSize,
			solidOffset: solidSize,
			dataCRC:     dataCRC,
			modTime:     decodeLZXTime(dateRaw),
		})
		solidSize += fileSize

		if compSize > 0 {
			blocks = append(blocks, lzxBlock{
				method:     method,
				dataOffset: dataOff,
				compSize:   compSize,
				totalSize:  solidSize,
				files:      pending,
			})
			pending = nil
			solidSize = 0
		}
		pos = dataOff + compSize
	}

	// Handle trailing zero-byte files (e.g. empty files with compSize == 0).
	if len(pending) > 0 {
		if solidSize != 0 {
			return nil, fmt.Errorf("lzx: truncated solid block (%d uncompressed bytes missing data)", solidSize)
		}
		blocks = append(blocks, lzxBlock{
			method: methodStore,
			files:  pending,
		})
	}

	if len(blocks) == 0 {
		return nil, fmt.Errorf("lzx: no members found")
	}
	return blocks, nil
}

func methodName(m byte) string {
	switch m {
	case methodStore:
		return "Store"
	case methodLZX:
		return "LZX"
	default:
		return fmt.Sprintf("Method %d", m)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	blocks, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	var out []format.Entry
	for _, blk := range blocks {
		for _, fl := range blk.files {
			var approxComp int64
			if blk.totalSize > 0 {
				approxComp = (fl.size * blk.compSize) / blk.totalSize
			}
			out = append(out, format.Entry{
				Name:           fl.name,
				Size:           fl.size,
				CompressedSize: approxComp,
				ModTime:        fl.modTime,
				Method:         methodName(blk.method),
				CRC:            fl.dataCRC,
				HasCRC:         true,
			})
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	blocks, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, blk := range blocks {
		var solidData []byte
		if blk.totalSize > 0 {
			const maxLZXBlockBytes int64 = 256 << 20
			if blk.totalSize > maxLZXBlockBytes || blk.compSize > maxLZXBlockBytes {
				return fmt.Errorf("lzx: solid block exceeds safety limit (%d bytes)", maxLZXBlockBytes)
			}
			sr := io.NewSectionReader(r, blk.dataOffset, blk.compSize)
			switch blk.method {
			case methodStore:
				solidData, err = io.ReadAll(io.LimitReader(sr, blk.totalSize+1))
				if err != nil {
					return fmt.Errorf("lzx: read stored block: %w", err)
				}
				if int64(len(solidData)) > blk.totalSize {
					return fmt.Errorf("lzx: stored block exceeds declared size %d", blk.totalSize)
				}
			case methodLZX:
				var buf bytes.Buffer
				if err := decodeLZXStream(sr, &buf, blk.totalSize); err != nil {
					return fmt.Errorf("lzx: decompress block: %w", err)
				}
				solidData = buf.Bytes()
			default:
				return fmt.Errorf("lzx: unsupported compression method %d", blk.method)
			}
		}

		for _, fl := range blk.files {
			if fl.solidOffset+fl.size > int64(len(solidData)) {
				return fmt.Errorf("lzx: truncated output for %q", fl.name)
			}
			raw := solidData[fl.solidOffset : fl.solidOffset+fl.size]
			if got := crc32.ChecksumIEEE(raw); got != fl.dataCRC {
				return fmt.Errorf("lzx: CRC-32 mismatch for %q (expected %08X, got %08X)", fl.name, fl.dataCRC, got)
			}
			var approxComp int64
			if blk.totalSize > 0 {
				approxComp = (fl.size * blk.compSize) / blk.totalSize
			}
			entry := format.Entry{
				Name:           fl.name,
				Size:           fl.size,
				CompressedSize: approxComp,
				ModTime:        fl.modTime,
				Method:         methodName(blk.method),
				CRC:            fl.dataCRC,
				HasCRC:         true,
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- Amiga LZX method 2 decompressor (ported from MacPaw/XADMaster XADLZXHandle.m) ---

var lzxExtraBits = [32]int{
	0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
	7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
}

var lzxBaseTable = [32]int{
	0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192,
	256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288,
	16384, 24576, 32768, 49152,
}

// wordSwapReader swaps each adjacent pair of bytes (matching Amiga LZX 16-bit LE word packing).
type wordSwapReader struct {
	r    io.Reader
	buf  [2]byte
	have bool
	odd  byte
}

func (w *wordSwapReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := 0
	for n < len(p) {
		if w.have {
			p[n] = w.odd
			n++
			w.have = false
			continue
		}
		got, err := io.ReadFull(w.r, w.buf[:])
		if got == 2 {
			p[n] = w.buf[1]
			n++
			w.odd = w.buf[0]
			w.have = true
			continue
		}
		if got == 1 {
			p[n] = 0
			n++
			w.odd = w.buf[0]
			w.have = true
			continue
		}
		if n > 0 {
			return n, nil
		}
		if err == io.ErrUnexpectedEOF {
			return 0, io.EOF
		}
		return 0, err
	}
	return n, nil
}

type lzxHuffTree struct {
	maxBits   int
	count     [17]int
	maxCode   [17]int
	valOffset [17]int
	symbols   []int
}

func buildLZXTree(lengths []int, maxBitsLimit int) (*lzxHuffTree, error) {
	t := &lzxHuffTree{}
	total := 0
	for _, l := range lengths {
		if l < 0 || l > maxBitsLimit {
			return nil, fmt.Errorf("lzx: invalid Huffman length %d", l)
		}
		if l > 0 {
			t.count[l]++
			if l > t.maxBits {
				t.maxBits = l
			}
			total++
		}
	}
	if total == 0 {
		return t, nil
	}
	t.symbols = make([]int, total)
	var offs [17]int
	idx := 0
	code := 0
	for bits := 1; bits <= t.maxBits; bits++ {
		t.maxCode[bits] = code + t.count[bits] - 1
		t.valOffset[bits] = idx - code
		offs[bits] = idx
		idx += t.count[bits]
		code = (code + t.count[bits]) << 1
	}
	for sym, l := range lengths {
		if l > 0 {
			t.symbols[offs[l]] = sym
			offs[l]++
		}
	}
	return t, nil
}

func (t *lzxHuffTree) decode(br *bitreader.LSBReader) (int, error) {
	if t.maxBits == 0 {
		return 0, errors.New("lzx: decode from empty Huffman tree")
	}
	code := 0
	for bits := 1; bits <= t.maxBits; bits++ {
		b, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		code = (code << 1) | int(b)
		if t.count[bits] > 0 && code <= t.maxCode[bits] {
			return t.symbols[code+t.valOffset[bits]], nil
		}
	}
	return 0, errors.New("lzx: invalid Huffman symbol")
}

func readDeltaLengths(br *bitreader.LSBReader, lengths []int, altMode bool) error {
	fix := 0
	if altMode {
		fix = 1
	}
	var preLengths [20]int
	for i := 0; i < 20; i++ {
		v, err := br.ReadBits(4)
		if err != nil {
			return err
		}
		preLengths[i] = int(v)
	}
	preTree, err := buildLZXTree(preLengths[:], 15)
	if err != nil {
		return err
	}

	for i := 0; i < len(lengths); {
		val, err := preTree.decode(br)
		if err != nil {
			return err
		}
		var n, length int
		switch {
		case val <= 16:
			n = 1
			length = (lengths[i] + 17 - val) % 17
		case val == 17:
			v, err := br.ReadBits(4)
			if err != nil {
				return err
			}
			n = int(v) + 4 - fix
			length = 0
		case val == 18:
			v, err := br.ReadBits(5 + fix)
			if err != nil {
				return err
			}
			n = int(v) + 20 - fix
			length = 0
		case val == 19:
			v, err := br.ReadBits(1)
			if err != nil {
				return err
			}
			n = int(v) + 4 - fix
			newVal, err := preTree.decode(br)
			if err != nil {
				return err
			}
			length = (lengths[i] + 17 - newVal) % 17
		default:
			return fmt.Errorf("lzx: invalid precode value %d", val)
		}
		if i+n > len(lengths) {
			return errors.New("lzx: delta length run overflows table")
		}
		for j := 0; j < n; j++ {
			lengths[i+j] = length
		}
		i += n
	}
	return nil
}

func decodeLZXStream(r io.Reader, w io.Writer, origLen int64) error {
	br := bitreader.NewLSB(&wordSwapReader{r: r})
	rb := ringbuf.New(65536, 0, w, origLen)

	var mainLengths [768]int
	var mainTree, offsetTree *lzxHuffTree
	var blockType uint32
	var blockEnd int64
	lastOffs := 1

	for !rb.Done() {
		if rb.Written >= blockEnd {
			bt, err := br.ReadBits(3)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			blockType = bt
			if blockType < 1 || blockType > 3 {
				return fmt.Errorf("lzx: invalid block type %d", blockType)
			}
			offsetTree = nil
			if blockType == 3 {
				var offLens [8]int
				for i := 0; i < 8; i++ {
					v, err := br.ReadBits(3)
					if err != nil {
						return err
					}
					offLens[i] = int(v)
				}
				offsetTree, err = buildLZXTree(offLens[:], 7)
				if err != nil {
					return err
				}
			}

			bHi, err := br.ReadBits(8)
			if err != nil {
				return err
			}
			bMid, err := br.ReadBits(8)
			if err != nil {
				return err
			}
			bLo, err := br.ReadBits(8)
			if err != nil {
				return err
			}
			blockSize := int64((bHi << 16) | (bMid << 8) | bLo)
			blockEnd = rb.Written + blockSize

			if blockType == 1 {
				// Uncompressed block (verbatim bytes from original byte order).
				return errors.New("lzx: uncompressed block type 1 is not supported")
			}

			if err := readDeltaLengths(br, mainLengths[0:256], false); err != nil {
				return err
			}
			if err := readDeltaLengths(br, mainLengths[256:768], true); err != nil {
				return err
			}
			mainTree, err = buildLZXTree(mainLengths[:], 16)
			if err != nil {
				return err
			}
		}

		sym, err := mainTree.decode(br)
		if err != nil {
			return err
		}
		if sym < 256 {
			if err := rb.WriteByte(byte(sym)); err != nil {
				return err
			}
			continue
		}

		offsClass := sym & 31
		offs := lzxBaseTable[offsClass]
		offsBits := lzxExtraBits[offsClass]
		if offs == 0 {
			offs = lastOffs
		} else if blockType == 3 && offsBits >= 3 {
			hi, err := br.ReadBits(offsBits - 3)
			if err != nil {
				return err
			}
			lo, err := offsetTree.decode(br)
			if err != nil {
				return err
			}
			offs += (int(hi) << 3) + lo
		} else if offsBits > 0 {
			extra, err := br.ReadBits(offsBits)
			if err != nil {
				return err
			}
			offs += int(extra)
		}

		lenClass := ((sym - 256) >> 5) & 15
		length := lzxBaseTable[lenClass] + 3
		lenBits := lzxExtraBits[lenClass]
		if lenBits > 0 {
			extra, err := br.ReadBits(lenBits)
			if err != nil {
				return err
			}
			length += int(extra)
		}

		lastOffs = offs
		if err := rb.CopyFromDist(offs, length); err != nil {
			return err
		}
	}

	return nil
}
