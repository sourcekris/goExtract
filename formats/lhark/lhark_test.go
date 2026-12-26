package lhark_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/formats/lhark"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

type msbWriter struct {
	buf   bytes.Buffer
	cur   byte
	nbits int
}

func (w *msbWriter) writeBits(val uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		w.cur = (w.cur << 1) | byte((val>>uint(i))&1)
		w.nbits++
		if w.nbits == 8 {
			w.buf.WriteByte(w.cur)
			w.cur = 0
			w.nbits = 0
		}
	}
}

func (w *msbWriter) bytes() []byte {
	if w.nbits > 0 {
		w.buf.WriteByte(w.cur << uint(8-w.nbits))
		w.cur = 0
		w.nbits = 0
	}
	return w.buf.Bytes()
}

func buildLHALevel1(method, name string, packed, orig []byte, osID byte) []byte {
	var hdr bytes.Buffer
	hdr.WriteString(method)
	var u32 [4]byte
	var u16 [2]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(len(packed)))
	hdr.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], uint32(len(orig)))
	hdr.Write(u32[:])
	hdr.Write([]byte{0x6c, 0x92, 0x26, 0x54}) // DOS time/date
	hdr.WriteByte(0x20)                       // attr
	hdr.WriteByte(0x01)                       // level 1
	hdr.WriteByte(byte(len(name)))
	hdr.WriteString(name)
	binary.LittleEndian.PutUint16(u16[:], crc16.ChecksumARC(orig))
	hdr.Write(u16[:])
	hdr.WriteByte(osID)
	hdr.Write([]byte{0, 0}) // nextExt = 0

	hb := hdr.Bytes()
	var sum byte
	for _, b := range hb {
		sum += b
	}
	var out bytes.Buffer
	out.WriteByte(byte(len(hb)))
	out.WriteByte(sum)
	out.Write(hb)
	out.Write(packed)
	out.WriteByte(0)
	return out.Bytes()
}

func TestLHARKGoldenFixture(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, "H4sIAP2X1mEC/5NapZuTYaDLysDAAMI5k9RCFBgZDbR1FRgYfDwcg7wZAGxWh3IiAAAA")
	f := &lhark.Format{}
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "LHARK" {
		t.Fatalf("Probe(LHARK) = %+v, want Exact variant LHARK", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(LHARK) error: %v", err)
	}
	if string(sink.Files["0"]) != "LHARK" {
		t.Fatalf("Extract(LHARK) '0' = %q, want LHARK", string(sink.Files["0"]))
	}
}

// TestLHARKCustomLH7AndLevel2ExtHeaders constructs a valid LHARK -lh7- stream
// exercising LHARK's 6-bit offset tree count, extended match length (code >= 264),
// and LHARK offset encoding (ocode >= 4), and verifies CRC-verified autodetection.
func TestLHARKCustomLH7AndLevel2ExtHeaders(t *testing.T) {
	// Target output: "ABCD" + 12 bytes copied from distance 4 ("ABCDABCDABCD") = 16 bytes.
	// Wait: let's exercise ocode=4 (distance = ((2 + 0) << 1) + 0 + 1 = 5!) and code=264 (length = ((4+0)<<1) + 0 + 3 = 11!):
	// Emit "ABCDE" (5 literals) -> then copy dist=5, len=11 -> "ABCDEABCDEABCDEA" (16 bytes)!
	orig := []byte("ABCDEABCDEABCDEA")

	// Build a minimal LHARK -lh7- block:
	// blockSize = 6 commands ('A','B','C','D','E', then match code 264)
	// meta tree: single symbol? Need lengths for 265 symbols:
	// Use meta tree with 2 symbols (len 1 each): meta[0] = code 0 (skip 1), meta[2] = code 1 (skip 20+9b), meta[5] = len 3?
	// Even simpler! Build a 2-block stream using single-symbol trees:
	// Wait: each block can have a single literal/match symbol with zero bits!
	// Block 1..5: single lit 'A'..'E' (blockSize=1, meta single=0, lit single=ch, off single=0 [6 bits!])
	// Block 6: blockSize=1, meta single=0, lit single=264 (extra 1 bit=0 -> len=11), off single=4 (6-bit val=4, extra 1 bit=0 -> offset=4 -> dist=5)!
	var bw msbWriter
	for _, ch := range []byte("ABCDE") {
		bw.writeBits(1, 16)          // blockSize = 1
		bw.writeBits(0, 5)           // meta count = 0 (single)
		bw.writeBits(0, 5)           // meta val = 0
		bw.writeBits(0, 9)           // lit count = 0 (single)
		bw.writeBits(uint32(ch), 9)  // lit val = ch
		bw.writeBits(0, 6)           // LHARK off count = 0 (6 bits!)
		bw.writeBits(0, 6)           // LHARK off val = 0 (6 bits!)
	}
	// Block 6: match code 264 (len = ((4+0)<<1) + 0 + 3 = 11), off code 4 (offset = ((2+0)<<1) + 0 = 4 -> dist = 5)
	bw.writeBits(1, 16)   // blockSize = 1
	bw.writeBits(0, 5)    // meta single
	bw.writeBits(0, 5)
	bw.writeBits(0, 9)    // lit single
	bw.writeBits(264, 9)  // code 264 -> extraBits = (264-260)/4 = 1
	bw.writeBits(0, 6)    // LHARK off single (6 bits!)
	bw.writeBits(4, 6)    // ocode 4 -> extraBits = (4-2)/2 = 1
	bw.writeBits(0, 1)    // length extra bit = 0 -> len = 11
	bw.writeBits(0, 1)    // offset extra bit = 0 -> offset = 4 (dist = 5)

	packed := bw.bytes()
	arc := buildLHALevel1("-lh7-", "TEST.BIN", packed, orig, ' ')

	f := &lhark.Format{}
	r := bytes.NewReader(arc)
	sz := int64(len(arc))

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract LHARK -lh7- failed: %v", err)
	}
	if !bytes.Equal(sink.Files["TEST.BIN"], orig) {
		t.Fatalf("LHARK -lh7- output = %q, want %q", sink.Files["TEST.BIN"], orig)
	}

	// Verify Level 2 header with directory (0x02 with 0xFF separator) + filename (0x01) extended headers.
	var l2 bytes.Buffer
	extDirPayload := []byte{'a', 0xff, 'b'} // "a/b"
	extDirSize := uint16(1 + len(extDirPayload) + 2)
	extFilePayload := []byte("hello.txt")
	extFileSize := uint16(1 + len(extFilePayload) + 2)
	totalHdr := uint16(26 + extDirSize + extFileSize)
	l2Payload := []byte("level2 stored")

	var u16 [2]byte
	var u32 [4]byte
	binary.LittleEndian.PutUint16(u16[:], totalHdr)
	l2.Write(u16[:])
	l2.WriteString("-lh0-")
	binary.LittleEndian.PutUint32(u32[:], uint32(len(l2Payload)))
	l2.Write(u32[:])
	l2.Write(u32[:])
	binary.LittleEndian.PutUint32(u32[:], 1700000000)
	l2.Write(u32[:])
	l2.WriteByte(0x20) // reserved/attr
	l2.WriteByte(0x02) // level 2
	binary.LittleEndian.PutUint16(u16[:], crc16.ChecksumARC(l2Payload))
	l2.Write(u16[:])
	l2.WriteByte('U') // OS ID
	binary.LittleEndian.PutUint16(u16[:], extDirSize)
	l2.Write(u16[:])

	// Ext header 1: dir
	l2.WriteByte(0x02)
	l2.Write(extDirPayload)
	binary.LittleEndian.PutUint16(u16[:], extFileSize)
	l2.Write(u16[:])

	// Ext header 2: file
	l2.WriteByte(0x01)
	l2.Write(extFilePayload)
	binary.LittleEndian.PutUint16(u16[:], 0)
	l2.Write(u16[:])

	l2.Write(l2Payload)
	l2.WriteByte(0)

	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(l2.Bytes()), int64(l2.Len()), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract LHA level-2 failed: %v", err)
	}
	if string(sink2.Files["a/b/hello.txt"]) != "level2 stored" {
		t.Fatalf("a/b/hello.txt = %q, want 'level2 stored'", string(sink2.Files["a/b/hello.txt"]))
	}
}

func encodeTestLH1(t *testing.T) ([]byte, []byte) {
	t.Helper()
	const nChar = 256 + 58
	const tNodes = nChar*2 - 1
	const root = tNodes - 1
	var freq [tNodes + 1]uint16
	var prnt [tNodes + nChar]uint16
	var son [tNodes]uint16

	for i := 0; i < nChar; i++ {
		freq[i] = 1
		son[i] = uint16(i + tNodes)
		prnt[i+tNodes] = uint16(i)
	}
	for i, j := 0, nChar; j <= root; i, j = i+2, j+1 {
		freq[j] = freq[i] + freq[i+1]
		son[j] = uint16(i)
		prnt[i] = uint16(j)
		prnt[i+1] = uint16(j)
	}
	freq[tNodes] = 0xffff

	update := func(c int) {
		c = int(prnt[c+tNodes])
		for {
			freq[c]++
			k := freq[c]
			l := c + 1
			if k > freq[l] {
				for k > freq[l] {
					l++
				}
				l--
				freq[c] = freq[l]
				freq[l] = k
				i := int(son[c])
				prnt[i] = uint16(l)
				if i < tNodes {
					prnt[i+1] = uint16(l)
				}
				j := int(son[l])
				son[l] = uint16(i)
				prnt[j] = uint16(c)
				if j < tNodes {
					prnt[j+1] = uint16(c)
				}
				son[c] = uint16(j)
				c = l
			}
			c = int(prnt[c])
			if c == 0 {
				break
			}
		}
	}

	var bw msbWriter
	encodeSym := func(sym int) {
		var bits []uint32
		node := int(prnt[sym+tNodes])
		for node != root {
			parent := int(prnt[node])
			if node == int(son[parent]) {
				bits = append(bits, 0)
			} else {
				bits = append(bits, 1)
			}
			node = parent
		}
		for i := len(bits) - 1; i >= 0; i-- {
			bw.writeBits(bits[i], 1)
		}
		update(sym)
	}

	for _, b := range []byte("HELLO ") {
		encodeSym(int(b))
	}
	encodeSym(253 + 6) // match length 6 at dist 6 (offset 5 -> i=2, extra=1)
	bw.writeBits(2, 8)
	bw.writeBits(1, 1)
	return bw.bytes(), []byte("HELLO HELLO ")
}

func TestLHiceLH1Support(t *testing.T) {
	f := &lhark.Format{}
	hasIce := false
	for _, ext := range f.Extensions() {
		if ext == "ice" {
			hasIce = true
		}
	}
	if !hasIce {
		t.Fatalf("expected lhark.Extensions() to include 'ice', got %v", f.Extensions())
	}

	lh1Payload, want := encodeTestLH1(t)
	iceArc := buildLHALevel1("-lh1-", "ICE.TXT", lh1Payload, want, 'M')
	pr := f.Probe(bytes.NewReader(iceArc), int64(len(iceArc)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(LHice -lh1-) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(iceArc), int64(len(iceArc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(LHice -lh1-) failed: %v", err)
	}
	if !bytes.Equal(sink.Files["ICE.TXT"], want) {
		t.Fatalf("ICE.TXT = %q, want %q", sink.Files["ICE.TXT"], want)
	}
}
