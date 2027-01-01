// Package adf implements file extraction for Amiga Disk File (.adf) OFS and FFS
// floppy disk images (880 KiB DD and 1,760 KiB HD).
package adf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	blockSize       = 512
	adfSizeDD       = 901120  // 1760 blocks
	adfSizeHD       = 1802240 // 3520 blocks
	maxBlocks       = 3520
	maxNestingLevel = 16

	tHeader = 2
	tData   = 8
	tList   = 16

	stRoot    = 1
	stUserDir = 2
	stFile    = -3
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga OFS/FFS disk images (.adf).
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "adf" }
func (f *Format) Name() string         { return "Amiga Disk Image (ADF)" }
func (f *Format) Extensions() []string { return []string{"adf"} }
func (f *Format) Headerless() bool     { return false }

type adfHeader struct {
	isFFS     bool
	flags     byte
	rootBlock int64
	numBlocks int64
}

func testRootBlock(r io.ReaderAt, size int64, blk int64) bool {
	if blk < 2 || (blk+1)*blockSize > size {
		return false
	}
	var head, tail [4]byte
	if _, err := r.ReadAt(head[:], blk*blockSize); err != nil {
		return false
	}
	if _, err := r.ReadAt(tail[:], blk*blockSize+blockSize-4); err != nil {
		return false
	}
	return binary.BigEndian.Uint32(head[:]) == tHeader && int32(binary.BigEndian.Uint32(tail[:])) == stRoot
}

func parseHeader(r io.ReaderAt, size int64) (*adfHeader, error) {
	if size != adfSizeDD && size != adfSizeHD {
		return nil, fmt.Errorf("adf: unsupported size %d", size)
	}
	var boot [12]byte
	if _, err := r.ReadAt(boot[:], 0); err != nil {
		return nil, err
	}
	if boot[0] != 'D' || boot[1] != 'O' || boot[2] != 'S' || boot[3] > 5 {
		return nil, fmt.Errorf("adf: invalid DOS boot signature")
	}
	flags := boot[3] & 0x07
	reportedRoot := int64(binary.BigEndian.Uint32(boot[8:12]))

	numBlocks := size / blockSize
	if numBlocks > maxBlocks {
		numBlocks = maxBlocks
	}

	var rootBlk int64 = -1
	defaultRoot := int64(880)
	if size >= adfSizeHD {
		defaultRoot = 1760
	}
	if testRootBlock(r, size, defaultRoot) {
		rootBlk = defaultRoot
	} else if testRootBlock(r, size, reportedRoot) {
		rootBlk = reportedRoot
	}
	if rootBlk < 0 {
		return nil, fmt.Errorf("adf: valid root block not found")
	}

	return &adfHeader{
		isFFS:     (flags & 0x01) != 0,
		flags:     flags,
		rootBlock: rootBlk,
		numBlocks: numBlocks,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	v := "Amiga OFS"
	if h.isFFS {
		v = "Amiga FFS"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    v,
	}
}

func amigaTime(buf []byte) time.Time {
	days := int64(binary.BigEndian.Uint32(buf[0:4]))
	mins := int64(binary.BigEndian.Uint32(buf[4:8]))
	ticks := int64(binary.BigEndian.Uint32(buf[8:12]))
	if days == 0 {
		return time.Time{}
	}
	// Epoch 1978-01-01 00:00:00 UTC
	unixSec := int64((6*365+2*366)*86400) + days*86400 + mins*60 + ticks/50
	return time.Unix(unixSec, (ticks%50)*20_000_000).UTC()
}

type adfEntry struct {
	name          string
	isDir         bool
	size          int64
	modTime       time.Time
	headerBlk     int64
	firstDataBlk  int64
	firstExtBlk   int64
	highSeq       int64
	blocksTbl     []int64
}

type walker struct {
	r       io.ReaderAt
	size    int64
	hdr     *adfHeader
	used    []bool
	entries []adfEntry
}

func (w *walker) claim(blk int64) bool {
	if blk < 0 || blk >= w.hdr.numBlocks {
		return false
	}
	if w.used[blk] {
		return false
	}
	w.used[blk] = true
	return true
}

func (w *walker) readBlock(blk int64) ([blockSize]byte, error) {
	var b [blockSize]byte
	if blk < 0 || (blk+1)*blockSize > w.size {
		return b, fmt.Errorf("adf: block %d out of range", blk)
	}
	_, err := w.r.ReadAt(b[:], blk*blockSize)
	return b, err
}

func sanitizeName(raw []byte) string {
	s := strings.ReplaceAll(string(raw), "/", "_")
	s = strings.ReplaceAll(s, `\`, "_")
	s = strings.TrimSpace(s)
	if s == "" || s == "." || s == ".." {
		return "unnamed"
	}
	return s
}

func (w *walker) walkHeader(blk int64, parentPath string, depth int) error {
	if depth > maxNestingLevel {
		return nil
	}
	if !w.claim(blk) {
		return nil
	}
	b, err := w.readBlock(blk)
	if err != nil {
		return err
	}
	blkType := int32(binary.BigEndian.Uint32(b[0:4]))
	if blkType != tHeader {
		return nil
	}
	secType := int32(binary.BigEndian.Uint32(b[blockSize-4 : blockSize]))
	modTime := amigaTime(b[blockSize-92 : blockSize-80])

	switch secType {
	case stRoot, stUserDir:
		var htSize int64
		curPath := parentPath
		if secType == stRoot {
			htSize = int64(binary.BigEndian.Uint32(b[12:16]))
			if htSize <= 0 || htSize > 72 {
				htSize = 72
			}
		} else {
			htSize = (blockSize / 4) - 56 // 72
			fnLen := int(b[blockSize-80])
			if fnLen > 30 {
				fnLen = 30
			}
			dirName := sanitizeName(b[blockSize-79 : blockSize-79+fnLen])
			if curPath == "" {
				curPath = dirName
			} else {
				curPath = path.Join(curPath, dirName)
			}
			w.entries = append(w.entries, adfEntry{
				name:    curPath,
				isDir:   true,
				modTime: modTime,
			})
		}

		for k := int64(0); k < htSize; k++ {
			bucket := int64(binary.BigEndian.Uint32(b[24+4*k : 28+4*k]))
			for bucket > 0 {
				if bucket >= w.hdr.numBlocks {
					break
				}
				// Read next-in-chain before recursing
				nb, err := w.readBlock(bucket)
				if err != nil {
					break
				}
				nextInChain := int64(binary.BigEndian.Uint32(nb[blockSize-16 : blockSize-12]))
				if err := w.walkHeader(bucket, curPath, depth+1); err != nil {
					return err
				}
				if nextInChain == bucket {
					break
				}
				bucket = nextInChain
			}
		}

	case stFile:
		headerKey := int64(binary.BigEndian.Uint32(b[4:8]))
		if headerKey != blk {
			return nil
		}
		highSeq := int64(binary.BigEndian.Uint32(b[8:12]))
		firstData := int64(binary.BigEndian.Uint32(b[16:20]))
		fsize := int64(binary.BigEndian.Uint32(b[blockSize-188 : blockSize-184]))
		if _, err := archiveutil.CheckOutputSize(fsize, 0); err != nil {
			return fmt.Errorf("adf: %w", err)
		}
		fnLen := int(b[blockSize-80])
		if fnLen > 30 {
			fnLen = 30
		}
		fn := sanitizeName(b[blockSize-79 : blockSize-79+fnLen])
		fullPath := fn
		if parentPath != "" {
			fullPath = path.Join(parentPath, fn)
		}
		firstExt := int64(binary.BigEndian.Uint32(b[blockSize-8 : blockSize-4]))

		tblCap := (blockSize / 4) - 56 // 72
		tbl := make([]int64, tblCap)
		for k := 0; k < tblCap; k++ {
			tbl[k] = int64(binary.BigEndian.Uint32(b[24+4*k : 28+4*k]))
		}
		w.entries = append(w.entries, adfEntry{
			name:         fullPath,
			size:         fsize,
			modTime:      modTime,
			headerBlk:    blk,
			firstDataBlk: firstData,
			firstExtBlk:  firstExt,
			highSeq:      highSeq,
			blocksTbl:    tbl,
		})
	}
	return nil
}

func (w *walker) readFileData(e adfEntry) ([]byte, error) {
	if e.size == 0 {
		return []byte{}, nil
	}
	out := make([]byte, 0, e.size)

	if !w.hdr.isFFS {
		// OFS linked data block chain
		cur := e.firstDataBlk
		seq := int64(1)
		for cur > 0 && int64(len(out)) < e.size {
			if !w.claim(cur) {
				return nil, fmt.Errorf("adf: invalid or reused OFS data block %d", cur)
			}
			b, err := w.readBlock(cur)
			if err != nil {
				return nil, err
			}
			if int32(binary.BigEndian.Uint32(b[0:4])) != tData {
				return nil, fmt.Errorf("adf: bad OFS data block type at %d", cur)
			}
			if int64(binary.BigEndian.Uint32(b[4:8])) != e.headerBlk {
				return nil, fmt.Errorf("adf: bad OFS header key at %d", cur)
			}
			if int64(binary.BigEndian.Uint32(b[8:12])) != seq {
				return nil, fmt.Errorf("adf: bad OFS sequence at %d", cur)
			}
			dSize := int64(binary.BigEndian.Uint32(b[12:16]))
			if dSize > blockSize-24 || int64(len(out))+dSize > e.size {
				return nil, fmt.Errorf("adf: invalid OFS data size %d at %d", dSize, cur)
			}
			next := int64(binary.BigEndian.Uint32(b[16:20]))
			out = append(out, b[24:24+dSize]...)
			cur = next
			seq++
		}
		return out, nil
	}

	// FFS blocks table + extension block chain
	readFromTbl := func(tbl []int64, highSeq int64) error {
		if highSeq > int64(len(tbl)) {
			return fmt.Errorf("adf: highSeq %d > %d", highSeq, len(tbl))
		}
		for k := int64(0); k < highSeq && int64(len(out)) < e.size; k++ {
			blk := tbl[int64(len(tbl))-1-k]
			if !w.claim(blk) {
				return fmt.Errorf("adf: invalid or reused FFS data block %d", blk)
			}
			b, err := w.readBlock(blk)
			if err != nil {
				return err
			}
			need := e.size - int64(len(out))
			if need > blockSize {
				need = blockSize
			}
			out = append(out, b[:need]...)
		}
		return nil
	}

	if err := readFromTbl(e.blocksTbl, e.highSeq); err != nil {
		return nil, err
	}

	extBlk := e.firstExtBlk
	tblCap := (blockSize / 4) - 56
	extTbl := make([]int64, tblCap)
	for extBlk > 0 && int64(len(out)) < e.size {
		if !w.claim(extBlk) {
			return nil, fmt.Errorf("adf: invalid or reused ext block %d", extBlk)
		}
		b, err := w.readBlock(extBlk)
		if err != nil {
			return nil, err
		}
		if int32(binary.BigEndian.Uint32(b[0:4])) != tList {
			return nil, fmt.Errorf("adf: bad ext block type at %d", extBlk)
		}
		hs := int64(binary.BigEndian.Uint32(b[8:12]))
		for k := 0; k < tblCap; k++ {
			extTbl[k] = int64(binary.BigEndian.Uint32(b[24+4*k : 28+4*k]))
		}
		if err := readFromTbl(extTbl, hs); err != nil {
			return nil, err
		}
		extBlk = int64(binary.BigEndian.Uint32(b[blockSize-8 : blockSize-4]))
	}
	if int64(len(out)) < e.size {
		return nil, fmt.Errorf("adf: truncated FFS file %q (%d < %d)", e.name, len(out), e.size)
	}
	return out, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	w := &walker{r: r, size: size, hdr: hdr, used: make([]bool, hdr.numBlocks)}
	if err := w.walkHeader(hdr.rootBlock, "", 0); err != nil {
		return nil, err
	}
	m := "OFS"
	if hdr.isFFS {
		m = "FFS"
	}
	out := make([]format.Entry, len(w.entries))
	for i, e := range w.entries {
		meth := m
		if e.isDir {
			meth = ""
		}
		out[i] = format.Entry{
			Name:           e.name,
			IsDir:          e.isDir,
			Size:           e.size,
			CompressedSize: e.size,
			ModTime:        e.modTime,
			Method:         meth,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	w := &walker{r: r, size: size, hdr: hdr, used: make([]bool, hdr.numBlocks)}
	if err := w.walkHeader(hdr.rootBlock, "", 0); err != nil {
		return err
	}
	m := "OFS"
	if hdr.isFFS {
		m = "FFS"
	}
	for _, e := range w.entries {
		if e.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    e.name,
				IsDir:   true,
				ModTime: e.modTime,
			}, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		data, err := w.readFileData(e)
		if err != nil {
			return fmt.Errorf("adf: %q: %w", e.name, err)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           e.name,
			Size:           int64(len(data)),
			CompressedSize: int64(len(data)),
			ModTime:        e.modTime,
			Method:         m,
		}, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
