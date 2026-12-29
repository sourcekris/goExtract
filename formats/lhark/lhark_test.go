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

func TestLHALevel3QuirksAndRareMethods(t *testing.T) {
	f := &lhark.Format{}

	t.Run("OS2_Level3_Subdir", func(t *testing.T) {
		data := testutil.DecodeGzipBase64(t, "H4sIAAAAAAAA/2Jh0M3JSNFlgAKembf8FJgZGIx8GRgY2EEi71lZGRgYGHkYGBiYikuTUjKL/osyMDDUMzBsYGRAA2iG8cEMC4UZ1rYUbJgIkmEQyoiAoQa6fCADGRgYXk0DGTrd0CgOZijrBJA4o4erj4+/XkhECE7TFaCmg4zwWXXLD8TOSM3JyVcozy/KSVHk5WIABAAA//+gGQLyDwEAAA==")
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("Extract(h3_subdir) error: %v", err)
		}
		if got := string(sink.Files["subdir/subdir2/HELLO.TXT"]); got != "hello world!\r\n" {
			t.Fatalf("subdir/subdir2/HELLO.TXT = %q", got)
		}
	})

	t.Run("OSK_Level2_OffBy2_Subdir", func(t *testing.T) {
		data := testutil.DecodeGzipBase64(t, "H4sIAAAAAAAA/zJk0M3JSNFlgIILCjo+CkwMDN6sDAH7/7MzBIIEuRiYikuTUjKL/jMzMDIwWBKhRQiuBUIZQbQ6gbQa6PIwMDCAcEK/rbcCU8V0kFZ1BpxaeRgYM1JzcvL1SipKGBjATIXy/KKcFC4GQAAAAP//fRmDN78AAAA=")
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("Extract(osk h2_subdir) error: %v", err)
		}
		if got := string(sink.Files["subdir/subdir2/hello.txt"]); got != "hello world\n" {
			t.Fatalf("subdir/subdir2/hello.txt = %q", got)
		}
	})

	t.Run("OSK_Level0_EmptyDirSkip", func(t *testing.T) {
		data := testutil.DecodeGzipBase64(t, "H4sIAAAAAAAA/1KboZuTkaLLAAcPbQRAlDfDBQUdHxDe/x/EJ1adPq9uToaBLg8DAwMPWJ2ijQIDZ0ZqTk6+XklFScV0b4aEfltvEFYHy4OlFMrzi3JSuBgAAQAA//8OPy2DjgAAAA==")
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("Extract(osk h0_subdir) error: %v", err)
		}
		if got := string(sink.Files["hello.txt"]); got != "hello world\n" {
			t.Fatalf("hello.txt = %q", got)
		}
	})

	t.Run("MorphOS_NulCommentFilename", func(t *testing.T) {
		data := testutil.DecodeGzipBase64(t, "H4sIAAAAAAAA/3Jk0M3JMNCVZWBgAGEDlsdRDAzauakliSmJJYl6JRUlDCEZmcUKmcUKiQrJ+bm5qXklCvl5CiUZqQppmTmpejsuIuRBAgrlmSUZCjADuBgAAQAA//8gXCBtYQAAAA==")
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("Extract(morphos h0_metadata) error: %v", err)
		}
		if len(sink.Files["metadata.txt"]) != 29 {
			t.Fatalf("metadata.txt len = %d, want 29", len(sink.Files["metadata.txt"]))
		}
	})

	t.Run("Method_LH2_DynamicHuffman", func(t *testing.T) {
		data := testutil.DecodeGzipBase64(t, "H4sIAAAAAAAA/wBhBZ76UAAtbGgyLRAFAAAlCwAAm+6LYSACV9FNBwBGtgMAAA4AAUxJQ0VOU0UuTUlUGwBBJWofRU3W1wGVOyxFTdbXAZU7LEVN1tcBBgAA0J4IAAAYLCnyCIbw7wgWk++ZG+nV7MQz287NBzM0PTbaK+A41aWzoXfb6fXGuEtZ3gO5uUX4DOxZOqKundyMu1bFKLhjLPry0KcKooSqYaSabHJhJasJxR8IlUznysR0oVSdmgvj5T2pOWKCZmj9ZcG6JeJW0V2KaJxnbeiVpYKVRlYFT1+uRruycNllmAtDjqeY8KVZo2QvA9w7e+RSGemXB7AJM53ExXC0F5GrArqSOyaDc1NEiSNALSM/eel/SiDwzBJ7UGAvCOQ1Y8hSM0tcPR8r0J8b3qIP+4CBc6Ih/gWuowfPHFgHARy0ETWJWzpox4J8UDiUNcT7aYeZ++iHPfyf/A7/7fFq5snenHw+jPK0A9k4idaKovzQlYTut/L71r+5Z7+ZXgTyAcWFm4fmj53dvhY/sH9auhxTt9Rr+19/JDavpzJcTUtr2R8UfG6uUQomgVhIFRG1ODO232S8o8IG8We3alO6gfTfVONb4exT6iL0fZglU/Mip8tmtVdhvDpi5LHFiwRvOQbqXyKbbNXcXhpH5eheNwQuVVCk5aUNXPlGYWXa467EzMMZ1urUbn3vImNlEpkOqP1Stji6vBJrJ6E5dFUWmbE+tyda3qx7TDkLSj3VNdh1OEpKat2VJkXjjN8XfORZiHOlL1CaJGk7KxTwMlV4Do5ttezCzTd4V2okqcNiGs/H7KwtwpdT7KRhmpt8v7r9TdffhGP+wfbR2qqo+swHrCg+5Ymuei9zIiJ0R1Zc8GomxAWToPzRAVQJRL+P9Cf3jLl4Eao71QGFlnXzUxddEj9s0mV8w4UKD1U96GjuLRRDnDEpZJcE+p7772a03IP8BQS8vu1aIPOLxjORC91+/ZFg+prMeRLihnuDPFWoNS+3DJLSz+ZURL2G42Ka0LsDSJo++Oos6tpLP0IOjbJlOgJl4OpCETGqnuJoXvTRF/xMOQT7C+c3k4lnBm1PSzVie2rNJbz6ppD6h1OJJtBvskB7Zj7z51drFwmPHRBZN4LNzU2zg7gr79h0wfGGiuK7sDwcj/TncUPe6NnSnR6nAlrzwnqRy9PO68o6AGl86bPnXpIf871pqZJuu9IsA8SPPVbHfdtOGEBOTtfftv/tfa0TgLYfbfpYe+OWqs+/+RX3YlgU0F17hxri1hEdqOwHXr7Dh8MB0YBNdBdsA23YwnN4WQ3TbbAxSv1gABSzybCrMzm45fCWZcoGv6AJM9YoRQEXR4/15q5aKH2Ycgdk9S40eUsylut3Z559MNsNfD2+aG6+esuhUhWqi+dLXDNwthl7qztZN1yVj9V72RjtgEd2eMjD+AHjobwGe/yfakgX+geGRSvBTjVcuvNblTzf/3ahO6Z8fkJm3pTfIx+3WssQgZCUqIr6p6YW6HF66EXO07o2eHzPWv3/ucQazmWtLv9+OJunqAy+i5eYodC6lPHf3dEBYaxZ04/e7brbSCZNx4tPZ4+/NHGbtYRcS9M4uOnJp81MjVLV+EmDnF/rOLxYRxhKjCr9xL/yM/O0IJtpqk+4kcENwD54+K7vtY6kT8dMswN2ZMcPV+GmJ14yhZ2nB7Avkq5h7+me79Pddtyl/tYgZC9Z4iufHJh1sc9yX6Ce7/vKTWu71AUb33v1TYuN2qrEyzMcz/637Gr/kNt3j/ILqfKSqwoROq5GK9cn8y5h+GivdO3hRL1hE/Uhd8/AXH3cp2x5Zu/U/LOiZ6ZZSDsbgKbmLCoAAQAA//8vNrXAYQUAAA==")
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("Extract(-lh2-) error: %v", err)
		}
		if len(sink.Files["LICENSE.MIT"]) != 2853 {
			t.Fatalf("LICENSE.MIT len = %d, want 2853", len(sink.Files["LICENSE.MIT"]))
		}
	})

	t.Run("Method_LH3_StaticHuffman", func(t *testing.T) {
		data := testutil.DecodeGzipBase64(t, "H4sIAAAAAAAA/3zLWzzbhwLA8X+qh1ZKddVVaD/SY1RDWOU0qpROyQSJhGDmoDtp6lKstEGEuBcV1N2ZVmlc4iPJNEujQXU7aaNEUnFrBEkmLp1bcVjE2M7z2cO+L7+nHw6Ax8cg4C5/AwBrMAA0rJd8Az0UKsMYACi+HgAYAyB/9HVvbJC3AwZNsAC+sI6z9MZMvgfVuNr/X/UBICfoCAAcjgBsAeAoB6yCff8oGip2uRkywXak4r9TPOff/lqhlWSHTLDh1CAXdqef3dcK7T+BPzmKrWGzw4mnRWbCy9LkY3OoogdDq0OSY1IJjL4sOwGC/nn4ayD3hdoCLN6pZipZzNJPOWfiXMhmbc1SyGPyqPLeDa3p7W14QvcePAQhSZkRH+BK7bqpDoLSrn8nJUZ0Ti1HhshIKx1z03GTGAVh/anKui+Ux/xh/IXeyI3ZuhExJLoCRyhIB2F+yzVfXHs1WhIChsEcBDxudjmsIeDsCnfP8RJtMqS3hLOhJmOKy0OJ1TUOD0bER0Q6o9MMxxmlc01nz29h6CalTRgmIw55/OFOvHKYYJPx4ZP5w+0WebkJrm9ePkfE5rGl3caudqTpRlh9LPvRt4fqzBjMBpHmYI3HiSA3Qb+ySL1KQXCskCs5MvBmEeeiJUaiWp3nzidoEnJudkPGZRAX4j6nYdhLzOf3TH9InIBz2ywYqYv5WH2mXHVJIP7PM/m0MDjvMAUkhHUWTUwzOVx5HxHoNk0vKyO39fdsRkK8ST/xBVFblF7PP674xrq2b9IIlW1wp0E1M+go2ePz48tpfcHulEvYa/dDNU/C0DMBA6xXpC/Br59o/Du++1clwQ5VX/3QhqkuIcDK+37QS5v/1MVTmN+ydYJ10fsCwhzhScq7bJzl9JSwp/wyuZ0+mjnqG1Bbt/AYF1es88N23Bt08twzqS3Fa31NO0bql9bAOBv0BqgAmTpXNOGThfuWhMxoqsIKglWNye8+w7UY3vK5FSX55E6wQeCRJyGFD05veyjrzN+acJsGu6L9Bq74+0x8zLY9T6hoKD1c8c7WOM2N+2545U2Q9Rwt2P9O4T1uDMXgeg69zFMvbSzX9Bd8hpPXCTNaR5UEimvdzXUgujmXVNzoePW9/AXI/HjhxmzVcwfF/WNr0zHjaK3RuR1hwbVF16v4JG6rgiKlsxutyvjGlz4Nd2znIg5NncroeT+rM0T+Yy8pmqcYm5I9rg20LA6VmKcPx9fP6U2EN4hmUhBE+6cjS/xZrdvHO4084nr1jfUg1JnKxDKL3XgtOHxRqLitxWcdCEQxpSt9zl6A+9yvpIhu+bNxfvP1FzOZtNSpQY9yPYbRKrXaHmyc8YGTakKVd3Haesw8Xqf8wTIL3s7Rff6NurOIpOt6q0tOlYfdX1AqVXaiazEQXjcdErMYzm3hDDKGj1PJEllpfNJPrasMWtA6pirT/mRRIu0zlqWrkfQoMvfsdvpjkSbl5Ogq05B1YG8mWXtJykekjapHdZpE2drugKN9b+4vbkJ9utsU74AajT54/2Nk1Pru4uTaiu6/F3fuvuxpvjuAsoIkCA2kAp8CevHo5r0q5YKt1YUvluDut1Ro0tDvlXPuXDW5mSAVXCjcr9mi4M/Tia1nHec3M62ZwTDsOj1h2AZ0Rj/9fAWy+scmEyivEK7zGsvF3vx9Lwd6Zkkxm7X/dydfo8Be8CMjJGsM27GDrfxY6ROBXvTvN8xB0ApMq67Yn7R4W6BTJauh+YEG2ZEJ1/ulCMLdtjByrPvq6inqa89mRsZZz2WXcz9fjd5vqez9tZzjLD7lb2V2XltlOYzyQAVAUI27Ncp6dYDwDdVlt7N/aNJOHfaz5iuN12W7tnq35Ye+lhvNG3i+vNZwx+nZDoJhi9D49dJE7jDgfwEAAP//RM0dQYoFAAA=")
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("Extract(-lh3-) error: %v", err)
		}
		if len(sink.Files["LICENSE.MIT"]) != 2853 {
			t.Fatalf("LICENSE.MIT len = %d, want 2853", len(sink.Files["LICENSE.MIT"]))
		}
	})

	t.Run("ShiftJISFilenameAndShortPreamble", func(t *testing.T) {
		// Shift-JIS filename containing a 0x5C ('\') trail byte (0x95 0x5C = '表') must not
		// be split into a bogus subdirectory, and a 25-byte non-EXE distribution preamble
		// (like "2705684811\x00...") must still probe and extract cleanly.
		sjisName := string([]byte{0x95, 0x5C, '.', 'T', 'X', 'T'})
		payload := []byte("shift-jis payload")
		arc := buildLHALevel1("-lh0-", sjisName, payload, payload, 'M')
		preamble := make([]byte, 25)
		copy(preamble, "2705684811")
		withPreamble := append(preamble, arc...)

		if pr := f.Probe(bytes.NewReader(withPreamble), int64(len(withPreamble))); pr.Confidence != format.ConfidenceExact {
			t.Fatalf("Probe(preamble+ShiftJIS) = %+v", pr)
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(bytes.NewReader(withPreamble), int64(len(withPreamble)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("Extract(preamble+ShiftJIS) error: %v", err)
		}
		if !bytes.Equal(sink.Files[sjisName], payload) {
			t.Fatalf("expected key %x in %v", []byte(sjisName), sink.Files)
		}
	})
}
