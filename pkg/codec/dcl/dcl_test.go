package dcl

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

// lsbWriter packs bits LSB-first for constructing valid DCL test streams.
type lsbWriter struct {
	buf   uint64
	nbits uint
	out   bytes.Buffer
}

func (w *lsbWriter) writeBits(val uint32, n int) {
	w.buf |= uint64(val) << w.nbits
	w.nbits += uint(n)
	for w.nbits >= 8 {
		w.out.WriteByte(byte(w.buf & 0xff))
		w.buf >>= 8
		w.nbits -= 8
	}
}

func (w *lsbWriter) flush() []byte {
	if w.nbits > 0 {
		w.out.WriteByte(byte(w.buf & 0xff))
		w.buf = 0
		w.nbits = 0
	}
	return w.out.Bytes()
}

type symCode struct {
	code uint32 // inverted canonical code (MSB-first)
	bits int
}

func buildEncoderTable(h *huffTable, size int) []symCode {
	enc := make([]symCode, size)
	code := 0
	idx := 0
	for length := 1; length <= maxBits; length++ {
		cnt := int(h.count[length])
		for i := 0; i < cnt; i++ {
			sym := int(h.symbol[idx])
			enc[sym] = symCode{code: uint32(code), bits: length}
			code++
			idx++
		}
		code <<= 1
	}
	return enc
}

func (w *lsbWriter) writeHuff(sc symCode) {
	// Write MSB-to-LSB of inverted canonical code, inverting each bit back for DCL stream order.
	for i := sc.bits - 1; i >= 0; i-- {
		bit := ((sc.code >> uint(i)) & 1) ^ 1
		w.writeBits(bit, 1)
	}
}

func TestReferenceVector(t *testing.T) {
	// Classic Ben Rudiak-Gould / Mark Adler test vector: "AIAIAIAIAIAIA".
	input := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}

	rc, err := NewReader(bytes.NewReader(input))
	if err != nil {
		t.Fatalf("NewReader error: %v", err)
	}
	defer rc.Close()

	// Read 1 byte at a time to verify incremental streaming state across small buffers.
	var got bytes.Buffer
	one := make([]byte, 1)
	for {
		n, err := rc.Read(one)
		if n > 0 {
			got.Write(one[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("Read error: %v", err)
		}
	}
	if got.String() != "AIAIAIAIAIAIA" {
		t.Fatalf("got %q, want %q", got.String(), "AIAIAIAIAIAIA")
	}
}

type eofWithDataReader struct {
	data []byte
	done bool
}

func (r *eofWithDataReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.done = true
	return n, io.EOF
}

func TestReaderHandlesDataWithEOF(t *testing.T) {
	// Regression test: JoshVarga/blast failed when Read() returned (n > 0, io.EOF).
	input := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
	rc, err := NewReader(&eofWithDataReader{data: input})
	if err != nil {
		t.Fatalf("NewReader error: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll error: %v", err)
	}
	if string(got) != "AIAIAIAIAIAIA" {
		t.Fatalf("got %q, want %q", string(got), "AIAIAIAIAIAIA")
	}
}

func TestCodedLiteralsAndWindowWraparound(t *testing.T) {
	// Test coded-literal (ASCII) mode (lit=1), 4 KiB dictionary (dict=6),
	// len=2 special 2-bit distance rule, long overlapped match, and >4 KiB window wraparound.
	litEnc := buildEncoderTable(&literalTable, 256)
	lenEnc := buildEncoderTable(&lengthTable, 16)
	distEnc := buildEncoderTable(&distanceTable, 64)

	var bw lsbWriter
	bw.writeBits(1, 8) // coded literals
	bw.writeBits(6, 8) // 4 KiB dictionary (dictBits=6)

	var want bytes.Buffer

	writeLit := func(b byte) {
		bw.writeBits(0, 1)
		bw.writeHuff(litEnc[b])
		want.WriteByte(b)
	}
	writeMatch := func(dist, length int) {
		bw.writeBits(1, 1)
		// Pick length symbol.
		sym := -1
		for s := 0; s < 16; s++ {
			maxL := lenBase[s] + (1 << uint(lenExtra[s])) - 1
			if s == 15 {
				maxL = 518
			}
			if length >= lenBase[s] && length <= maxL {
				sym = s
				break
			}
		}
		if sym < 0 {
			t.Fatalf("invalid test match length %d", length)
		}
		bw.writeHuff(lenEnc[sym])
		if lenExtra[sym] > 0 {
			bw.writeBits(uint32(length-lenBase[sym]), lenExtra[sym])
		}

		eb := 6
		if length == 2 {
			eb = 2
		}
		d := dist - 1
		bw.writeHuff(distEnc[d>>uint(eb)])
		bw.writeBits(uint32(d&((1<<uint(eb))-1)), eb)

		cur := want.Bytes()
		for i := 0; i < length; i++ {
			cur = append(cur, cur[len(cur)-dist])
		}
		want.Reset()
		want.Write(cur)
	}

	// Emit "XY", then len=2 match at dist=2 (exercises special 2-bit distance rule).
	writeLit('X')
	writeLit('Y')
	writeMatch(2, 2) // "XYXY"

	// Emit > 5000 bytes using overlapped matches to wrap past the 4096-byte sliding window.
	for _, b := range []byte("PKWARE-DCL-STREAM!") {
		writeLit(b)
	}
	for i := 0; i < 12; i++ {
		writeMatch(18, 400)
	}
	// Reference across the 4096-byte boundary (dist=3000, len=100).
	writeMatch(3000, 100)

	// End of stream code: sym 15 (base=264) + 255 = 519.
	bw.writeBits(1, 1)
	bw.writeHuff(lenEnc[15])
	bw.writeBits(255, 8)

	stream := bw.flush()
	rc, err := NewReader(bytes.NewReader(stream))
	if err != nil {
		t.Fatalf("NewReader error: %v", err)
	}
	defer rc.Close()

	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll error: %v", err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("decoded len=%d, want len=%d (mismatch)", len(got), want.Len())
	}
	if !strings.HasPrefix(string(got), "XYXYPKWARE-DCL-STREAM!") {
		t.Fatalf("unexpected prefix: %q", string(got[:32]))
	}
}

func TestHeaderAndStreamErrorsNoPanic(t *testing.T) {
	if _, err := NewReader(bytes.NewReader([]byte{0x02, 0x04})); !errors.Is(err, ErrHeader) {
		t.Fatalf("expected ErrHeader, got %v", err)
	}
	if _, err := NewReader(bytes.NewReader([]byte{0x00, 0x03})); !errors.Is(err, ErrDictionary) {
		t.Fatalf("expected ErrDictionary, got %v", err)
	}
	if _, err := NewReader(bytes.NewReader([]byte{0x00, 0x07})); !errors.Is(err, ErrDictionary) {
		t.Fatalf("expected ErrDictionary, got %v", err)
	}
	if _, err := NewReader(bytes.NewReader([]byte{})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
	}

	// Distance too far back on first symbol (no history yet).
	var bw lsbWriter
	lenEnc := buildEncoderTable(&lengthTable, 16)
	distEnc := buildEncoderTable(&distanceTable, 64)
	bw.writeBits(0, 8)
	bw.writeBits(4, 8)
	bw.writeBits(1, 1)
	bw.writeHuff(lenEnc[0]) // len=3
	bw.writeHuff(distEnc[0])
	bw.writeBits(0, 4) // dist=1 when winPos=0
	rc, err := NewReader(bytes.NewReader(bw.flush()))
	if err != nil {
		t.Fatalf("NewReader unexpected error: %v", err)
	}
	if _, err := io.ReadAll(rc); !errors.Is(err, ErrDistanceTooFar) {
		t.Fatalf("expected ErrDistanceTooFar, got %v", err)
	}

	// Fuzz-like malformed streams (all-zeros, all-ones, truncated) must never panic.
	malformed := [][]byte{
		{0x00, 0x04, 0x00, 0x00, 0x00, 0x00},
		{0x01, 0x06, 0x00, 0x00, 0x00, 0x00},
		{0x00, 0x05, 0xff, 0xff, 0xff, 0xff},
		{0x01, 0x04, 0xff, 0xff, 0xff, 0xff},
		{0x00, 0x04, 0x82},
	}
	for i, m := range malformed {
		rc, err := NewReader(bytes.NewReader(m))
		if err != nil {
			continue
		}
		_, err = io.ReadAll(rc)
		if err == nil {
			t.Errorf("malformed case %d unexpectedly succeeded without error", i)
		}
		_ = rc.Close()
	}
}

type dclTestSink struct {
	got []byte
}

func (s *dclTestSink) WriteEntry(_ format.Entry, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.got = data
	return nil
}

func TestExtractEntryVerifiesSize(t *testing.T) {
	// Reference DCL stream decoding to 13 bytes: "AIAIAIAIAIAIA".
	input := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}

	// Exact size (13) succeeds.
	var okSink dclTestSink
	if err := ExtractEntry(bytes.NewReader(input), 0, int64(len(input)), format.Entry{Name: "a.bin", Size: 13}, &okSink); err != nil {
		t.Fatalf("ExtractEntry exact size failed: %v", err)
	}
	if string(okSink.got) != "AIAIAIAIAIAIA" {
		t.Fatalf("got %q, want AIAIAIAIAIAIA", string(okSink.got))
	}

	// Unknown size (-1, e.g. TSC) succeeds.
	if err := ExtractEntry(bytes.NewReader(input), 0, int64(len(input)), format.Entry{Name: "a.bin", Size: -1}, &okSink); err != nil {
		t.Fatalf("ExtractEntry unknown size (-1) failed: %v", err)
	}

	// Too-small declared size (10 < 13) fails before WriteEntry commits.
	var badSink dclTestSink
	if err := ExtractEntry(bytes.NewReader(input), 0, int64(len(input)), format.Entry{Name: "a.bin", Size: 10}, &badSink); err == nil {
		t.Fatalf("expected error when decoded DCL stream exceeds declared Size=10")
	}

	// Too-large declared size (20 > 13) fails on EOF size check before WriteEntry commits.
	if err := ExtractEntry(bytes.NewReader(input), 0, int64(len(input)), format.Entry{Name: "a.bin", Size: 20}, &badSink); err == nil {
		t.Fatalf("expected error when decoded DCL stream is shorter than declared Size=20")
	}
}
