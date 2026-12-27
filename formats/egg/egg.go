package egg

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	"github.com/ulikunitz/xz/lzma"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magicEGG           uint32 = 0x41474745 // "EGGA"
	magicFile          uint32 = 0x0a8590e3
	magicBlock         uint32 = 0x02b50c13
	magicEncrypt       uint32 = 0x08d1470f
	magicWinFileInfo   uint32 = 0x2c86950b
	magicPosixFileInfo uint32 = 0x1ee922e5
	magicFilename      uint32 = 0x0a8591ac
	magicComment       uint32 = 0x04c63672
	magicSplit         uint32 = 0x24f5a262
	magicSolid         uint32 = 0x24e5a060
	magicEnd           uint32 = 0x08e28222

	methodStore   uint8 = 0
	methodDeflate uint8 = 1
	methodBZip2   uint8 = 2
	methodAZO     uint8 = 3
	methodLZMA    uint8 = 4

	maxExtraFields = 100
	maxBlocks      = 65536
)

func init() {
	format.Register(&Format{})
}

// Format implements ESTsoft EGG (.egg) archive extraction (Store, Deflate, BZip2, LZMA).
type Format struct{}

func (f *Format) ID() string           { return "egg" }
func (f *Format) Name() string         { return "ESTsoft EGG" }
func (f *Format) Extensions() []string { return []string{"egg"} }
func (f *Format) Headerless() bool     { return false }

type extraField struct {
	sig  uint32
	gpb  byte
	data []byte
}

type eggBlock struct {
	method     uint8
	hint       uint8
	uncompSize uint32
	compSize   uint32
	crc        uint32
	dataOffset int64
}

type eggFile struct {
	id          uint32
	length      uint64
	name        string
	modTime     time.Time
	isDir       bool
	isEncrypted bool
	blocks      []eggBlock
}

type eggArchive struct {
	version     uint16
	isSolid     bool
	isSplit     bool
	isEncrypted bool
	files       []eggFile
	solidBlocks []eggBlock
}

func methodName(m uint8) string {
	switch m {
	case methodStore:
		return "Store"
	case methodDeflate:
		return "Deflate"
	case methodBZip2:
		return "BZip2"
	case methodAZO:
		return "AZO"
	case methodLZMA:
		return "LZMA"
	default:
		return fmt.Sprintf("Unknown(%d)", m)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 18 {
		return format.ProbeResult{}
	}
	var hdr [6]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if binary.LittleEndian.Uint32(hdr[0:4]) != magicEGG {
		return format.ProbeResult{}
	}
	ver := binary.LittleEndian.Uint16(hdr[4:6])
	if ver == 0 || ver > 0x0100 {
		return format.ProbeResult{}
	}
	arc, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := fmt.Sprintf("v%d.%d", arc.version>>8, arc.version&0xff)
	if arc.isSolid {
		variant += " solid"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func readExtraFields(r io.ReaderAt, size int64, off int64) ([]extraField, int64, error) {
	var fields []extraField
	for i := 0; i < maxExtraFields; i++ {
		if off+4 > size {
			return nil, off, fmt.Errorf("egg: truncated extra field signature at offset %d", off)
		}
		var sigBuf [4]byte
		if _, err := r.ReadAt(sigBuf[:], off); err != nil {
			return nil, off, err
		}
		sig := binary.LittleEndian.Uint32(sigBuf[:])
		off += 4

		if sig == magicEnd {
			return fields, off, nil
		}

		if off+1 > size {
			return nil, off, fmt.Errorf("egg: truncated extra field flags at offset %d", off)
		}
		var gpbBuf [1]byte
		if _, err := r.ReadAt(gpbBuf[:], off); err != nil {
			return nil, off, err
		}
		gpb := gpbBuf[0]
		off++

		var fieldSize int64
		if gpb&1 != 0 {
			if off+4 > size {
				return nil, off, fmt.Errorf("egg: truncated 32-bit extra field size at offset %d", off)
			}
			var szBuf [4]byte
			if _, err := r.ReadAt(szBuf[:], off); err != nil {
				return nil, off, err
			}
			fieldSize = int64(binary.LittleEndian.Uint32(szBuf[:]))
			off += 4
		} else {
			if off+2 > size {
				return nil, off, fmt.Errorf("egg: truncated 16-bit extra field size at offset %d", off)
			}
			var szBuf [2]byte
			if _, err := r.ReadAt(szBuf[:], off); err != nil {
				return nil, off, err
			}
			fieldSize = int64(binary.LittleEndian.Uint16(szBuf[:]))
			off += 2
		}

		if fieldSize < 0 || off+fieldSize > size {
			return nil, off, fmt.Errorf("egg: extra field payload (%d bytes) exceeds archive bounds", fieldSize)
		}
		var payload []byte
		if fieldSize > 0 {
			payload = make([]byte, fieldSize)
			if _, err := r.ReadAt(payload, off); err != nil {
				return nil, off, err
			}
			off += fieldSize
		}

		fields = append(fields, extraField{sig: sig, gpb: gpb, data: payload})
	}
	return nil, off, errors.New("egg: too many extra fields without END marker")
}

func readBlocks(r io.ReaderAt, size int64, off int64) ([]eggBlock, int64, error) {
	var blocks []eggBlock
	for i := 0; i < maxBlocks && off+4 <= size; i++ {
		var sigBuf [4]byte
		if _, err := r.ReadAt(sigBuf[:], off); err != nil {
			return nil, off, err
		}
		if binary.LittleEndian.Uint32(sigBuf[:]) != magicBlock {
			return blocks, off, nil
		}
		if off+18 > size {
			return nil, off, fmt.Errorf("egg: truncated block header at offset %d", off)
		}
		var hdr [18]byte
		if _, err := r.ReadAt(hdr[:], off); err != nil {
			return nil, off, err
		}
		off += 18

		blk := eggBlock{
			method:     hdr[4],
			hint:       hdr[5],
			uncompSize: binary.LittleEndian.Uint32(hdr[6:10]),
			compSize:   binary.LittleEndian.Uint32(hdr[10:14]),
			crc:        binary.LittleEndian.Uint32(hdr[14:18]),
		}

		// Read block-level extra fields terminated by END.
		var err error
		_, off, err = readExtraFields(r, size, off)
		if err != nil {
			return nil, off, err
		}

		if off+int64(blk.compSize) > size {
			return nil, off, fmt.Errorf("egg: block data [%d..%d] exceeds archive size %d", off, off+int64(blk.compSize), size)
		}
		blk.dataOffset = off
		off += int64(blk.compSize)
		blocks = append(blocks, blk)
	}
	return blocks, off, nil
}

func parseArchive(r io.ReaderAt, size int64) (*eggArchive, error) {
	if size < 18 {
		return nil, fmt.Errorf("egg: archive too small (%d bytes)", size)
	}
	var ghdr [14]byte
	if _, err := r.ReadAt(ghdr[:], 0); err != nil {
		return nil, fmt.Errorf("egg: read global header: %w", err)
	}
	if binary.LittleEndian.Uint32(ghdr[0:4]) != magicEGG {
		return nil, errors.New("egg: invalid global magic")
	}
	version := binary.LittleEndian.Uint16(ghdr[4:6])
	if version > 0x0100 {
		return nil, fmt.Errorf("egg: unsupported format version 0x%04x", version)
	}

	arc := &eggArchive{version: version}
	extras, off, err := readExtraFields(r, size, 14)
	if err != nil {
		return nil, err
	}
	for _, ef := range extras {
		switch ef.sig {
		case magicSolid:
			arc.isSolid = true
		case magicSplit:
			arc.isSplit = true
		case magicEncrypt:
			arc.isEncrypted = true
		}
	}

	// Read File headers.
	for off+4 <= size {
		var sigBuf [4]byte
		if _, err := r.ReadAt(sigBuf[:], off); err != nil {
			return nil, err
		}
		if binary.LittleEndian.Uint32(sigBuf[:]) != magicFile {
			break
		}
		if off+16 > size {
			return nil, fmt.Errorf("egg: truncated file header at offset %d", off)
		}
		var fhdr [16]byte
		if _, err := r.ReadAt(fhdr[:], off); err != nil {
			return nil, err
		}
		off += 16

		ef := eggFile{
			id:     binary.LittleEndian.Uint32(fhdr[4:8]),
			length: binary.LittleEndian.Uint64(fhdr[8:16]),
		}

		fExtras, nextOff, err := readExtraFields(r, size, off)
		if err != nil {
			return nil, err
		}
		off = nextOff

		for _, field := range fExtras {
			switch field.sig {
			case magicFilename:
				isEnc := field.gpb&(1<<2) != 0
				isUTF8 := field.gpb&(1<<3) == 0
				isAbs := field.gpb&(1<<4) != 0
				if isEnc {
					ef.isEncrypted = true
				}
				skip := 0
				if !isUTF8 {
					skip += 2 // 16-bit locale code
				}
				if isAbs {
					skip += 4 // 32-bit parent path ID
				}
				if skip <= len(field.data) {
					ef.name = string(bytes.TrimRight(field.data[skip:], "\x00"))
				}
			case magicWinFileInfo:
				if len(field.data) >= 9 {
					ft := int64(binary.LittleEndian.Uint64(field.data[0:8]))
					ef.modTime = archtime.FromWinFiletime(ft)
					if field.data[8]&0x80 != 0 {
						ef.isDir = true
					}
				}
			case magicPosixFileInfo:
				if len(field.data) >= 20 {
					mode := binary.LittleEndian.Uint32(field.data[0:4])
					if mode&0x40000 != 0 || mode&0x4000 != 0 {
						ef.isDir = true
					}
					sec := int64(binary.LittleEndian.Uint64(field.data[12:20]))
					if sec > 0 {
						ef.modTime = time.Unix(sec, 0).UTC()
					}
				}
			case magicEncrypt:
				ef.isEncrypted = true
			}
		}
		if ef.name == "" {
			ef.name = fmt.Sprintf("file_%d", ef.id)
		}

		if !arc.isSolid {
			blocks, nextOff, err := readBlocks(r, size, off)
			if err != nil {
				return nil, err
			}
			ef.blocks = blocks
			off = nextOff
		}

		arc.files = append(arc.files, ef)
	}

	if arc.isSolid {
		blocks, nextOff, err := readBlocks(r, size, off)
		if err != nil {
			return nil, err
		}
		arc.solidBlocks = blocks
		off = nextOff
	}

	return arc, nil
}

func decodeBlock(r io.ReaderAt, blk eggBlock) ([]byte, error) {
	const maxEggBlockBytes int64 = 256 << 20
	if int64(blk.uncompSize) > maxEggBlockBytes || int64(blk.compSize) > maxEggBlockBytes {
		return nil, fmt.Errorf("egg: block size exceeds safety limit (%d/%d > %d)", blk.compSize, blk.uncompSize, maxEggBlockBytes)
	}
	sr := io.NewSectionReader(r, blk.dataOffset, int64(blk.compSize))
	limit := int64(blk.uncompSize)
	var out []byte
	var err error

	switch blk.method {
	case methodStore:
		out = make([]byte, blk.compSize)
		_, err = io.ReadFull(sr, out)
		if err != nil {
			return nil, fmt.Errorf("egg: read stored block: %w", err)
		}

	case methodDeflate:
		fr := flate.NewReader(sr)
		out, err = io.ReadAll(io.LimitReader(fr, limit+1))
		cerr := fr.Close()
		if err != nil {
			return nil, fmt.Errorf("egg: deflate decode: %w", err)
		}
		if cerr != nil {
			return nil, fmt.Errorf("egg: deflate close: %w", cerr)
		}

	case methodBZip2:
		br := bzip2.NewReader(sr)
		out, err = io.ReadAll(io.LimitReader(br, limit+1))
		if err != nil {
			return nil, fmt.Errorf("egg: bzip2 decode: %w", err)
		}

	case methodLZMA:
		if blk.compSize < 9 {
			return nil, fmt.Errorf("egg: LZMA block too short (%d bytes)", blk.compSize)
		}
		var dataHdr [9]byte
		if _, err := io.ReadFull(sr, dataHdr[:]); err != nil {
			return nil, fmt.Errorf("egg: read LZMA header: %w", err)
		}
		// EGG stores 4 prefix bytes + 5 standard LZMA property bytes.
		// Build a 13-byte LZMA-Alone header (5-byte props + 8-byte LE uncompressed size).
		var lzmaHdr [13]byte
		copy(lzmaHdr[0:5], dataHdr[4:9])
		binary.LittleEndian.PutUint64(lzmaHdr[5:13], uint64(blk.uncompSize))

		lr, err := lzma.NewReader(io.MultiReader(bytes.NewReader(lzmaHdr[:]), sr))
		if err != nil {
			return nil, fmt.Errorf("egg: init LZMA decoder: %w", err)
		}
		out, err = io.ReadAll(io.LimitReader(lr, limit+1))
		if err != nil {
			return nil, fmt.Errorf("egg: LZMA decode: %w", err)
		}

	case methodAZO:
		return nil, errors.New("egg: AZO compression method is not yet supported")

	default:
		return nil, fmt.Errorf("egg: unknown compression method %d", blk.method)
	}

	if int64(len(out)) != int64(blk.uncompSize) {
		return nil, fmt.Errorf("egg: block decoded size %d != expected %d", len(out), blk.uncompSize)
	}
	if got := crc32.ChecksumIEEE(out); got != blk.crc {
		return nil, fmt.Errorf("egg: block CRC mismatch (expected %08X, got %08X)", blk.crc, got)
	}
	return out, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}

	out := make([]format.Entry, len(arc.files))
	for i, ef := range arc.files {
		var packed int64
		var crc uint32
		var hasCRC bool
		method := "Store"

		if arc.isSolid {
			packed = -1
			if len(arc.solidBlocks) > 0 {
				method = methodName(arc.solidBlocks[0].method) + " (solid)"
			}
		} else if len(ef.blocks) > 0 {
			for _, b := range ef.blocks {
				packed += int64(b.compSize)
			}
			method = methodName(ef.blocks[0].method)
			if len(ef.blocks) == 1 {
				crc = ef.blocks[0].crc
				hasCRC = true
			}
		}

		out[i] = format.Entry{
			Name:           ef.name,
			Size:           int64(ef.length),
			CompressedSize: packed,
			ModTime:        ef.modTime,
			Method:         method,
			CRC:            crc,
			HasCRC:         hasCRC,
			IsDir:          ef.isDir,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	if arc.isSplit {
		return errors.New("egg: split multi-volume archives are not supported")
	}
	if arc.isEncrypted {
		return errors.New("egg: encrypted archives are not supported")
	}

	if arc.isSolid {
		return extractSolid(r, arc, sink)
	}

	for _, ef := range arc.files {
		if ef.isEncrypted {
			return fmt.Errorf("egg: file %q is encrypted (not supported)", ef.name)
		}
		if ef.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    ef.name,
				ModTime: ef.modTime,
				IsDir:   true,
			}, nil); err != nil {
				return err
			}
			continue
		}

		var packed int64
		var crc uint32
		var hasCRC bool
		method := "Store"
		if len(ef.blocks) > 0 {
			method = methodName(ef.blocks[0].method)
			for _, b := range ef.blocks {
				packed += int64(b.compSize)
			}
			if len(ef.blocks) == 1 {
				crc = ef.blocks[0].crc
				hasCRC = true
			}
		}

		br := &blockStreamReader{r: r, blocks: ef.blocks}
		entry := format.Entry{
			Name:           ef.name,
			Size:           int64(ef.length),
			CompressedSize: packed,
			ModTime:        ef.modTime,
			Method:         method,
			CRC:            crc,
			HasCRC:         hasCRC,
		}
		if err := sink.WriteEntry(entry, io.LimitReader(br, int64(ef.length))); err != nil {
			return err
		}
	}
	return nil
}

func extractSolid(r io.ReaderAt, arc *eggArchive, sink format.EntrySink) error {
	br := &blockStreamReader{r: r, blocks: arc.solidBlocks}
	method := "Solid"
	if len(arc.solidBlocks) > 0 {
		method = methodName(arc.solidBlocks[0].method) + " (solid)"
	}

	for _, ef := range arc.files {
		if ef.isEncrypted {
			return fmt.Errorf("egg: file %q is encrypted (not supported)", ef.name)
		}
		if ef.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    ef.name,
				ModTime: ef.modTime,
				IsDir:   true,
			}, nil); err != nil {
				return err
			}
			continue
		}

		entry := format.Entry{
			Name:           ef.name,
			Size:           int64(ef.length),
			CompressedSize: -1,
			ModTime:        ef.modTime,
			Method:         method,
		}
		lr := io.LimitReader(br, int64(ef.length))
		if err := sink.WriteEntry(entry, lr); err != nil {
			return err
		}
	}
	return nil
}

type blockStreamReader struct {
	r      io.ReaderAt
	blocks []eggBlock
	idx    int
	buf    []byte
}

func (b *blockStreamReader) Read(p []byte) (int, error) {
	for len(b.buf) == 0 {
		if b.idx >= len(b.blocks) {
			return 0, io.EOF
		}
		decoded, err := decodeBlock(b.r, b.blocks[b.idx])
		if err != nil {
			return 0, err
		}
		b.idx++
		b.buf = decoded
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}
