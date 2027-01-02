// Package xx34 implements extraction for XX3402 multi-block XXencoded files
// (*XX3402-<size>-<DDMMYY>--<lineLen>--<blockLines>-<sum>-<name>--<n>-OF--<m>).
package xx34

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	xxAlphabet    = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	headerPrefix  = "*XX3402-"
	maxProbeBytes = 16 << 10
)

var xxDecodeTable [256]int8

func init() {
	for i := range xxDecodeTable {
		xxDecodeTable[i] = -1
	}
	for i := 0; i < len(xxAlphabet); i++ {
		xxDecodeTable[xxAlphabet[i]] = int8(i)
	}
	format.Register(&Format{})
}

// Format implements format.Format for XX3402 multi-block XXencoded files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "xx34" }
func (f *Format) Name() string         { return "XX3402 Multi-Block XXencode" }
func (f *Format) Extensions() []string { return []string{"xx34", "xx", "xxe"} }
func (f *Format) Headerless() bool     { return false }

type blockHeader struct {
	origSize int64
	modTime  time.Time
	name     string
	blockNum int
	totalBlk int
}

// parseBlockHeader parses lines such as:
// *XX3402-013607-080597--72--85-16200-----OBJ-LIB.ZIP--1-OF--3
func parseBlockHeader(line string) (*blockHeader, error) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, headerPrefix) {
		return nil, fmt.Errorf("xx34: missing header prefix")
	}
	rest := line[len(headerPrefix):]
	ofIdx := strings.LastIndex(rest, "-OF-")
	if ofIdx < 0 {
		return nil, fmt.Errorf("xx34: missing -OF- marker")
	}
	totalStr := strings.TrimLeft(rest[ofIdx+4:], "-")
	totalBlk, err := strconv.Atoi(totalStr)
	if err != nil || totalBlk <= 0 || totalBlk > 10000 {
		return nil, fmt.Errorf("xx34: invalid total blocks %q", totalStr)
	}
	beforeOf := rest[:ofIdx]
	// Block number is preceded by one or more '-' before "-OF-".
	i := len(beforeOf) - 1
	for i >= 0 && beforeOf[i] >= '0' && beforeOf[i] <= '9' {
		i--
	}
	blkNum, err := strconv.Atoi(beforeOf[i+1:])
	if err != nil || blkNum <= 0 || blkNum > totalBlk {
		return nil, fmt.Errorf("xx34: invalid block number in %q", beforeOf)
	}
	left := beforeOf[:i+1]
	// Format of left: <6-digit size>-<6-digit DDMMYY>--<lineLen>--<lines>-<5-digit cksum>-<padded name>--
	if len(left) < 30 {
		return nil, fmt.Errorf("xx34: header too short")
	}
	// Parse size (up to first '-')
	p1 := strings.IndexByte(left, '-')
	if p1 <= 0 {
		return nil, fmt.Errorf("xx34: missing size field")
	}
	origSize, err := strconv.ParseInt(left[:p1], 10, 64)
	if err != nil || origSize < 0 {
		return nil, fmt.Errorf("xx34: invalid size %q", left[:p1])
	}
	rem := left[p1+1:]
	// Date DDMMYY
	p2 := strings.IndexByte(rem, '-')
	if p2 != 6 {
		return nil, fmt.Errorf("xx34: invalid date field")
	}
	var modTime time.Time
	dd, e1 := strconv.Atoi(rem[0:2])
	mm, e2 := strconv.Atoi(rem[2:4])
	yy, e3 := strconv.Atoi(rem[4:6])
	if e1 == nil && e2 == nil && e3 == nil && dd >= 1 && dd <= 31 && mm >= 1 && mm <= 12 {
		year := 1900 + yy
		if yy < 80 {
			year = 2000 + yy
		}
		modTime = time.Date(year, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
	}
	// Skip --<lineLen>--<lines>-<checksum>-
	// Specifically advance through 3 numeric tokens separated by dashes.
	rem = rem[6:]
	for tok := 0; tok < 3; tok++ {
		rem = strings.TrimLeft(rem, "-")
		j := 0
		for j < len(rem) && rem[j] >= '0' && rem[j] <= '9' {
			j++
		}
		if j == 0 {
			return nil, fmt.Errorf("xx34: malformed header numeric field")
		}
		rem = rem[j:]
	}
	rawName := strings.Trim(rem, "-")
	name, err := archiveutil.CleanName([]byte(rawName))
	if err != nil || name == "" {
		name = "xx34.out"
	}
	return &blockHeader{
		origSize: origSize,
		modTime:  modTime,
		name:     name,
		blockNum: blkNum,
		totalBlk: totalBlk,
	}, nil
}

type decodedFile struct {
	name     string
	origSize int64
	modTime  time.Time
	data     []byte
}

func decodeAll(r io.ReaderAt, size int64, extractData bool) ([]decodedFile, error) {
	sr := io.NewSectionReader(r, 0, size)
	sc := bufio.NewScanner(sr)
	sc.Buffer(make([]byte, 4096), 1<<20)

	type accum struct {
		name     string
		origSize int64
		modTime  time.Time
		totalBlk int
		blocks   map[int][]byte
	}

	var order []string
	byKey := make(map[string]*accum)

	var curHdr *blockHeader
	var curBuf bytes.Buffer
	var quad [4]byte
	qn := 0

	flushQuad := func() {
		if qn >= 2 {
			curBuf.WriteByte((quad[0] << 2) | (quad[1] >> 4))
		}
		if qn >= 3 {
			curBuf.WriteByte((quad[1] << 4) | (quad[2] >> 2))
		}
		if qn >= 4 {
			curBuf.WriteByte((quad[2] << 6) | quad[3])
		}
		qn = 0
	}

	commitBlock := func() {
		if curHdr == nil {
			return
		}
		flushQuad()
		key := fmt.Sprintf("%s|%d|%d", curHdr.name, curHdr.origSize, curHdr.totalBlk)
		a, ok := byKey[key]
		if !ok {
			a = &accum{
				name:     curHdr.name,
				origSize: curHdr.origSize,
				modTime:  curHdr.modTime,
				totalBlk: curHdr.totalBlk,
				blocks:   make(map[int][]byte),
			}
			byKey[key] = a
			order = append(order, key)
		}
		if extractData {
			a.blocks[curHdr.blockNum] = append([]byte(nil), curBuf.Bytes()...)
		} else {
			a.blocks[curHdr.blockNum] = nil
		}
		curHdr = nil
		curBuf.Reset()
		qn = 0
	}

	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n ")
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, headerPrefix) {
			if curHdr != nil {
				commitBlock()
			}
			h, err := parseBlockHeader(trimmed)
			if err != nil {
				return nil, err
			}
			if _, err := archiveutil.CheckOutputSize(h.origSize, 0); err != nil {
				return nil, fmt.Errorf("xx34: %w", err)
			}
			curHdr = h
			curBuf.Reset()
			qn = 0
			continue
		}
		if curHdr == nil {
			continue
		}
		if strings.HasPrefix(trimmed, "***** END OF BLOCK") {
			commitBlock()
			continue
		}
		if trimmed == "" || !extractData {
			continue
		}
		for i := 0; i < len(trimmed); i++ {
			v := xxDecodeTable[trimmed[i]]
			if v < 0 {
				return nil, fmt.Errorf("xx34: invalid character 0x%02x in block %d", trimmed[i], curHdr.blockNum)
			}
			quad[qn] = byte(v)
			qn++
			if qn == 4 {
				curBuf.WriteByte((quad[0] << 2) | (quad[1] >> 4))
				curBuf.WriteByte((quad[1] << 4) | (quad[2] >> 2))
				curBuf.WriteByte((quad[2] << 6) | quad[3])
				qn = 0
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("xx34: read error: %w", err)
	}
	if curHdr != nil {
		commitBlock()
	}
	if len(order) == 0 {
		return nil, fmt.Errorf("xx34: no XX3402 blocks found")
	}

	out := make([]decodedFile, 0, len(order))
	for _, key := range order {
		a := byKey[key]
		for blk := 1; blk <= a.totalBlk; blk++ {
			if _, ok := a.blocks[blk]; !ok {
				return nil, fmt.Errorf("xx34: %s: missing block %d of %d", a.name, blk, a.totalBlk)
			}
		}
		var data []byte
		if extractData {
			capHint, err := archiveutil.CheckOutputSize(a.origSize, 0)
			if err != nil {
				return nil, fmt.Errorf("xx34: %s: %w", a.name, err)
			}
			var combined bytes.Buffer
			if capHint > 0 {
				combined.Grow(capHint)
			}
			for blk := 1; blk <= a.totalBlk; blk++ {
				combined.Write(a.blocks[blk])
			}
			if int64(combined.Len()) < a.origSize {
				return nil, fmt.Errorf("xx34: %s: decoded length %d < expected %d", a.name, combined.Len(), a.origSize)
			}
			data = combined.Bytes()[:a.origSize]
		}
		out = append(out, decodedFile{
			name:     a.name,
			origSize: a.origSize,
			modTime:  a.modTime,
			data:     data,
		})
	}
	return out, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 40 {
		return format.ProbeResult{}
	}
	scanLen := size
	if scanLen > maxProbeBytes {
		scanLen = maxProbeBytes
	}
	buf, err := archiveutil.ReadSlice(r, size, 0, scanLen)
	if err != nil {
		return format.ProbeResult{}
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(buf), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), headerPrefix) {
			if _, err := parseBlockHeader(line); err == nil {
				return format.ProbeResult{Confidence: format.ConfidenceExact}
			}
		}
	}
	return format.ProbeResult{}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	files, err := decodeAll(r, size, false)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(files))
	for i, df := range files {
		out[i] = format.Entry{
			Name:    df.name,
			Size:    df.origSize,
			ModTime: df.modTime,
			Method:  "XX3402",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	files, err := decodeAll(r, size, true)
	if err != nil {
		return err
	}
	for _, df := range files {
		if err := sink.WriteEntry(format.Entry{
			Name:    df.name,
			Size:    df.origSize,
			ModTime: df.modTime,
			Method:  "XX3402",
		}, bytes.NewReader(df.data)); err != nil {
			return err
		}
	}
	return nil
}
