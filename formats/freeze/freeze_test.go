package freeze

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

type freezeEncoder struct {
	d      freezeDecoder
	out    []byte
	bitbuf uint32
	bitlen int
	pCode  [64]int
	pLen   [64]int
}

func newFreezeEncoder(nChar int, tbl [9]int) *freezeEncoder {
	e := &freezeEncoder{}
	e.d.startHuff(nChar)
	j := 0
	for i := 1; i <= 8; i++ {
		for k := tbl[i]; k > 0; k-- {
			e.pLen[j] = i
			j++
		}
	}
	num := j
	for i, idx := 0, 0; ; {
		e.pCode[idx] = i
		i++
		idx++
		if idx == num {
			break
		}
		i <<= uint(e.pLen[idx] - e.pLen[idx-1])
	}
	return e
}

func (e *freezeEncoder) putLowBits(v uint32, n int) {
	if n == 0 {
		return
	}
	mask := (uint32(1) << uint(n)) - 1
	e.bitbuf |= (v & mask) << uint(32-n-e.bitlen)
	e.bitlen += n
	for e.bitlen >= 8 {
		e.out = append(e.out, byte(e.bitbuf>>24))
		e.bitbuf <<= 8
		e.bitlen -= 8
	}
}

func (e *freezeEncoder) flushTail() {
	if e.bitlen > 0 {
		e.out = append(e.out, byte(e.bitbuf>>24))
		e.bitbuf = 0
		e.bitlen = 0
	}
}

func (e *freezeEncoder) encodeChar(c int) {
	k := e.d.prnt[c+e.d.t]
	var hcode uint32
	length := 0
	for {
		hcode |= uint32(k&1) << uint(length)
		length++
		k = e.d.prnt[k]
		if k == e.d.root {
			break
		}
	}
	if length > 16 {
		e.putLowBits(hcode>>16, length-16)
		e.putLowBits(hcode&0xffff, 16)
	} else {
		e.putLowBits(hcode, length)
	}
	e.d.update(c)
}

func (e *freezeEncoder) encodePos(pos int, isV1 bool) {
	if isV1 {
		hi := pos >> 6
		e.putLowBits(uint32(e.pCode[hi]), e.pLen[hi])
		e.putLowBits(uint32(pos&0x3f), 6)
	} else {
		hi := pos >> 7
		e.putLowBits(uint32(e.pCode[hi]), e.pLen[hi])
		e.putLowBits(uint32(pos&0x7f), 7)
	}
}

func buildFreezeV2(literals []byte, matchDist, matchLen int) []byte {
	tbl := [9]int{0, 0, 0, 1, 2, 6, 19, 34, 0}
	hdrVal := (tbl[5] & 0x1f)
	hdrVal = (hdrVal << 4) | (tbl[4] & 0xf)
	hdrVal = (hdrVal << 3) | (tbl[3] & 7)
	hdrVal = (hdrVal << 2) | (tbl[2] & 3)
	hdrVal = (hdrVal << 1) | (tbl[1] & 1)

	enc := newFreezeEncoder(nChar2, tbl)
	for _, b := range literals {
		enc.encodeChar(int(b))
	}
	if matchLen >= 3 {
		enc.encodeChar(256 + matchLen - threshold)
		enc.encodePos(matchDist-1, false)
	}
	enc.encodeChar(endOf)
	enc.flushTail()

	var buf bytes.Buffer
	buf.Write([]byte{magic1, magic2v2, byte(hdrVal & 0xff), byte(hdrVal >> 8), byte(tbl[6] & 0x3f)})
	buf.Write(enc.out)
	return buf.Bytes()
}

func buildFreezeV1(literals []byte, matchDist, matchLen int) []byte {
	enc := newFreezeEncoder(nChar1, table1)
	for _, b := range literals {
		enc.encodeChar(int(b))
	}
	if matchLen >= 3 {
		enc.encodeChar(256 + matchLen - threshold)
		enc.encodePos(matchDist-1, true)
	}
	enc.encodeChar(endOf)
	enc.flushTail()

	var buf bytes.Buffer
	buf.Write([]byte{magic1, magic2v1})
	buf.Write(enc.out)
	return buf.Bytes()
}

func TestFreezeV1AndV2RoundTrip(t *testing.T) {
	f := New()

	v2Arc := buildFreezeV2([]byte("FREEZE_TEST_"), 12, 12)
	want := []byte("FREEZE_TEST_FREEZE_TEST_")
	r2 := bytes.NewReader(v2Arc)
	if res := f.Probe(r2, int64(len(v2Arc))); res.Confidence < format.ConfidenceExact {
		t.Fatalf("v2 Probe failed: %+v", res)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r2, int64(len(v2Arc)), sink, format.ExtractOptions{OriginalName: "demo.txt.F"}); err != nil {
		t.Fatalf("v2 Extract failed: %v", err)
	}
	if got := sink.Files["demo.txt"]; !bytes.Equal(got, want) {
		t.Fatalf("v2 mismatch: got %q want %q", got, want)
	}

	v1Arc := buildFreezeV1([]byte("OLD_FREEZE!"), 11, 11)
	want1 := []byte("OLD_FREEZE!OLD_FREEZE!")
	r1 := bytes.NewReader(v1Arc)
	if res := f.Probe(r1, int64(len(v1Arc))); res.Confidence < format.ConfidenceHeuristic {
		t.Fatalf("v1 Probe failed: %+v", res)
	}
	sink1 := testutil.NewMemorySink()
	if err := f.Extract(r1, int64(len(v1Arc)), sink1, format.ExtractOptions{OriginalName: "old.dat.f"}); err != nil {
		t.Fatalf("v1 Extract failed: %v", err)
	}
	if got := sink1.Files["old.dat"]; !bytes.Equal(got, want1) {
		t.Fatalf("v1 mismatch: got %q want %q", got, want1)
	}
}
