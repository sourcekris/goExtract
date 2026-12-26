// Package freeze implements extraction for Freeze v1 (1F 9E) and v2 (1F 9F)
// compressed files (.f / .F).
package freeze

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic1   = 0x1f
	magic2v1 = 0x9e
	magic2v2 = 0x9f

	threshold = 2
	endOf     = 256
	maxFreq   = 0x8000

	winSize1   = 4096
	lookAhead1 = 60
	nChar1     = 256 - threshold + lookAhead1 + 1 // 315

	winSize2   = 8192
	lookAhead2 = 256
	nChar2     = 256 - threshold + lookAhead2 + 1 // 511
)

var table1 = [9]int{0, 0, 0, 1, 3, 8, 12, 24, 16}

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Freeze (.f) compressed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "freeze" }
func (f *Format) Name() string         { return "Freeze (.f)" }
func (f *Format) Extensions() []string { return []string{"f"} }
func (f *Format) Headerless() bool     { return false }

func parseV2Header(hdr [3]byte) ([9]int, error) {
	var tbl [9]int
	v := int(hdr[0]) | (int(hdr[1]) << 8)
	tbl[1] = v & 1
	v >>= 1
	tbl[2] = v & 3
	v >>= 2
	tbl[3] = v & 7
	v >>= 3
	tbl[4] = v & 0xf
	v >>= 4
	tbl[5] = v & 0x1f
	v >>= 5
	if v&1 != 0 || hdr[2]&0xc0 != 0 {
		return tbl, fmt.Errorf("freeze: invalid v2 header bits")
	}
	tbl[6] = int(hdr[2] & 0x3f)

	i := 62 - (tbl[1] + tbl[2] + tbl[3] + tbl[4] + tbl[5] + tbl[6])
	j := 256 - (128*tbl[1] + 64*tbl[2] + 32*tbl[3] + 16*tbl[4] + 8*tbl[5] + 4*tbl[6])
	j -= i
	if j < 0 || i < j {
		return tbl, fmt.Errorf("freeze: inconsistent v2 position table")
	}
	tbl[7] = j
	tbl[8] = i - j
	return tbl, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 4 {
		return format.ProbeResult{}
	}
	var head [5]byte
	n := int64(len(head))
	if size < n {
		n = size
	}
	if _, err := r.ReadAt(head[:n], 0); err != nil {
		return format.ProbeResult{}
	}
	if head[0] != magic1 {
		return format.ProbeResult{}
	}
	if head[1] == magic2v1 {
		return format.ProbeResult{Confidence: format.ConfidenceHeuristic, Variant: "v1"}
	}
	if head[1] == magic2v2 && size >= 5 {
		if _, err := parseV2Header([3]byte{head[2], head[3], head[4]}); err == nil {
			return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "v2"}
		}
	}
	return format.ProbeResult{}
}

func outputName(sourceName string) string {
	base := filepath.Base(sourceName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "melted.bin"
	}
	if strings.HasSuffix(strings.ToLower(base), ".f") && len(base) > 2 {
		return base[:len(base)-2]
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	res := f.Probe(r, size)
	if res.Confidence == format.ConfidenceNone {
		return nil, fmt.Errorf("freeze: invalid header")
	}
	meth := "Freeze-v2"
	if res.Variant == "v1" {
		meth = "Freeze-v1"
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           -1,
		CompressedSize: size,
		Method:         meth,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return fmt.Errorf("freeze: read: %w", err)
	}
	if len(data) < 3 || data[0] != magic1 || (data[1] != magic2v1 && data[1] != magic2v2) {
		return fmt.Errorf("freeze: invalid magic")
	}

	var out []byte
	var meth string
	if data[1] == magic2v1 {
		meth = "Freeze-v1"
		out, err = melt(data[2:], true, table1)
	} else {
		if len(data) < 5 {
			return fmt.Errorf("freeze: truncated v2 header")
		}
		tbl, herr := parseV2Header([3]byte{data[2], data[3], data[4]})
		if herr != nil {
			return herr
		}
		meth = "Freeze-v2"
		out, err = melt(data[5:], false, tbl)
	}
	if err != nil {
		return err
	}

	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: size,
		Method:         meth,
	}, bytes.NewReader(out))
}

type freezeDecoder struct {
	data    []byte
	pos     int
	bitbuf  uint32
	bitlen  int
	overrun int

	t     int
	root  int
	chars int
	freq  []uint32
	son   []int
	prnt  []int

	code [256]int
	dlen [256]int
}

func (d *freezeDecoder) fillBits() {
	for d.bitlen <= 24 {
		var b uint32
		if d.pos < len(d.data) {
			b = uint32(d.data[d.pos])
			d.pos++
		} else {
			d.overrun++
		}
		d.bitbuf |= b << uint(24-d.bitlen)
		d.bitlen += 8
	}
}

func (d *freezeDecoder) getBit() int {
	bit := int(d.bitbuf >> 31)
	d.bitbuf <<= 1
	d.bitlen--
	return bit
}

func (d *freezeDecoder) getByte() int {
	b := int(d.bitbuf >> 24)
	d.bitbuf <<= 8
	d.bitlen -= 8
	return b
}

func (d *freezeDecoder) getNBits(n int) int {
	if n <= 0 {
		return 0
	}
	v := int(d.bitbuf >> uint(32-n))
	d.bitbuf <<= uint(n)
	d.bitlen -= n
	return v
}

func (d *freezeDecoder) startHuff(nChar int) {
	d.chars = nChar
	d.t = nChar*2 - 1
	d.root = d.t - 1
	d.freq = make([]uint32, d.t+1)
	d.son = make([]int, d.t)
	d.prnt = make([]int, d.t+nChar)

	for i := 0; i < nChar; i++ {
		d.freq[i] = 1
		d.son[i] = i + d.t
		d.prnt[i+d.t] = i
	}
	i, j := 0, nChar
	for j <= d.root {
		d.freq[j] = d.freq[i] + d.freq[i+1]
		d.son[j] = i
		d.prnt[i] = j
		d.prnt[i+1] = j
		i += 2
		j++
	}
	d.freq[d.t] = 0xffff
	d.prnt[d.root] = 0
}

func (d *freezeDecoder) reconst() {
	j := 0
	for i := 0; i < d.t; i++ {
		if d.son[i] >= d.t {
			d.freq[j] = (d.freq[i] + 1) / 2
			d.son[j] = d.son[i]
			j++
		}
	}
	for i, j := 0, d.chars; j < d.t; i, j = i+2, j+1 {
		f := d.freq[i] + d.freq[i+1]
		d.freq[j] = f
		k := j - 1
		for k >= 0 && f < d.freq[k] {
			k--
		}
		k++
		copy(d.freq[k+1:j+1], d.freq[k:j])
		d.freq[k] = f
		copy(d.son[k+1:j+1], d.son[k:j])
		d.son[k] = i
	}
	for i := 0; i < d.t; i++ {
		k := d.son[i]
		if k >= d.t {
			d.prnt[k] = i
		} else {
			d.prnt[k] = i
			d.prnt[k+1] = i
		}
	}
}

func (d *freezeDecoder) update(c int) {
	if d.freq[d.root] == maxFreq {
		d.reconst()
	}
	c = d.prnt[c+d.t]
	for {
		d.freq[c]++
		k := d.freq[c]
		l := c + 1
		if k > d.freq[l] {
			for k > d.freq[l+1] {
				l++
			}
			d.freq[c] = d.freq[l]
			d.freq[l] = k

			i := d.son[c]
			d.prnt[i] = l
			if i < d.t {
				d.prnt[i+1] = l
			}

			j := d.son[l]
			d.son[l] = i
			d.prnt[j] = c
			if j < d.t {
				d.prnt[j+1] = c
			}
			d.son[c] = j
			c = l
		}
		c = d.prnt[c]
		if c == 0 {
			break
		}
	}
}

func (d *freezeDecoder) initPosTable(tbl [9]int, isV1 bool) error {
	var plen [64]int
	num := 0
	j := 0
	for i := 1; i <= 8; i++ {
		num += tbl[i] << uint(8-i)
		for k := tbl[i]; k > 0; k-- {
			if j >= 64 {
				return fmt.Errorf("freeze: position table overflow")
			}
			plen[j] = i
			j++
		}
	}
	if num != 256 {
		return fmt.Errorf("freeze: invalid position table sum %d", num)
	}
	sub := 1
	if isV1 {
		sub = 2
	}
	k := 0
	for idx := 0; idx < j; idx++ {
		cnt := 1 << uint(8-plen[idx])
		dl := plen[idx] - sub
		if dl < 0 {
			return fmt.Errorf("freeze: invalid position code length %d", plen[idx])
		}
		for c := 0; c < cnt; c++ {
			d.code[k] = idx
			d.dlen[k] = dl
			k++
		}
	}
	return nil
}

func (d *freezeDecoder) decodeChar() (int, bool) {
	if d.overrun >= 4 {
		return endOf, false
	}
	d.fillBits()
	c := d.root
	for {
		c = d.son[c]
		if c >= d.t {
			break
		}
		c += d.getBit()
	}
	sym := c - d.t
	d.update(sym)
	return sym, true
}

func (d *freezeDecoder) decodePos(isV1 bool) int {
	d.fillBits()
	i := d.getByte()
	dl := d.dlen[i]
	if isV1 {
		j := (d.code[i] << 6) | ((i << uint(dl)) & 0x3f)
		return j | d.getNBits(dl)
	}
	j := (d.code[i] << 7) | ((i << uint(dl)) & 0x7f)
	return j | d.getNBits(dl)
}

func melt(src []byte, isV1 bool, tbl [9]int) ([]byte, error) {
	winSize := winSize2
	lookAhead := lookAhead2
	nChar := nChar2
	if isV1 {
		winSize = winSize1
		lookAhead = lookAhead1
		nChar = nChar1
	}
	winMask := winSize - 1

	d := &freezeDecoder{data: src}
	d.startHuff(nChar)
	if err := d.initPosTable(tbl, isV1); err != nil {
		return nil, err
	}

	win := make([]byte, winSize)
	for i := winSize - lookAhead; i < winSize; i++ {
		win[i] = ' '
	}
	r := 0
	var out []byte

	for {
		c, ok := d.decodeChar()
		if !ok {
			return nil, fmt.Errorf("freeze: unexpected end of compressed stream")
		}
		if c == endOf {
			break
		}
		if c < 256 {
			win[r] = byte(c)
			r = (r + 1) & winMask
			out = append(out, byte(c))
			if _, err := archiveutil.CheckOutputSize(int64(len(out)), 0); err != nil {
				return nil, fmt.Errorf("freeze: %w", err)
			}
		} else {
			pos := d.decodePos(isV1)
			i := (r - pos - 1) & winMask
			length := c - 256 + threshold
			for k := 0; k < length; k++ {
				b := win[(i+k)&winMask]
				win[r] = b
				r = (r + 1) & winMask
				out = append(out, b)
			}
			if _, err := archiveutil.CheckOutputSize(int64(len(out)), 0); err != nil {
				return nil, fmt.Errorf("freeze: %w", err)
			}
		}
	}
	return out, nil
}
