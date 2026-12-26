package stuffit

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"sort"
	"testing"

	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	if e.IsDir {
		return nil
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

// --- Test encoders for StuffIt compression methods ---

func encodeRLE90(src []byte) []byte {
	var out bytes.Buffer
	for i := 0; i < len(src); {
		b := src[i]
		if b == 0x90 {
			out.Write([]byte{0x90, 0x00})
			i++
			continue
		}
		run := 1
		for i+run < len(src) && src[i+run] == b && run < 255 {
			run++
		}
		if run >= 4 {
			out.WriteByte(b)
			out.Write([]byte{0x90, byte(run)})
			i += run
		} else {
			out.WriteByte(b)
			i++
		}
	}
	return out.Bytes()
}

type lsbBitWriter struct {
	buf   bytes.Buffer
	cur   byte
	nbits int
}

func (w *lsbBitWriter) writeBit(b uint32) {
	w.cur |= byte((b & 1) << uint(w.nbits))
	w.nbits++
	if w.nbits == 8 {
		w.buf.WriteByte(w.cur)
		w.cur = 0
		w.nbits = 0
	}
}

func (w *lsbBitWriter) writeBits(v uint32, n int) {
	for i := 0; i < n; i++ {
		w.writeBit((v >> uint(i)) & 1)
	}
}

func (w *lsbBitWriter) writeCanonicalMSB(code uint32, length int) {
	for i := length - 1; i >= 0; i-- {
		w.writeBit((code >> uint(i)) & 1)
	}
}

func (w *lsbBitWriter) flush() []byte {
	if w.nbits > 0 {
		w.buf.WriteByte(w.cur)
		w.cur = 0
		w.nbits = 0
	}
	return w.buf.Bytes()
}

// encodeMethod13Preset1 encodes plain using StuffIt Method 13 Preset 1 with both
// literals and a back-reference match.
func encodeMethod13Preset1(plain []byte) []byte {
	buildCodes := func(lengths []int) ([]uint32, []int) {
		var counts [33]int
		maxLen := 0
		for _, l := range lengths {
			if l > 0 {
				counts[l]++
				if l > maxLen {
					maxLen = l
				}
			}
		}
		var next [33]uint32
		var c uint32
		for bits := 1; bits <= maxLen; bits++ {
			next[bits] = c
			c = (c + uint32(counts[bits])) << 1
		}
		codes := make([]uint32, len(lengths))
		for s, l := range lengths {
			if l > 0 {
				codes[s] = next[l]
				next[l]++
			}
		}
		return codes, lengths
	}

	c1, l1 := buildCodes(m13FirstLengths[0])
	c2, l2 := buildCodes(m13SecondLengths[0])
	co, lo := buildCodes(m13OffsetLengths[0])

	var bw lsbBitWriter
	bw.writeBits(0x10, 8) // preset 1

	useSecond := false
	writeSym := func(sym int) {
		if useSecond {
			bw.writeCanonicalMSB(c2[sym], l2[sym])
		} else {
			bw.writeCanonicalMSB(c1[sym], l1[sym])
		}
	}

	for i := 0; i < len(plain); {
		if i >= 8 && i+8 <= len(plain) && bytes.Equal(plain[i:i+8], plain[i-8:i]) {
			writeSym(0x100 + (8 - 3)) // match len 8
			useSecond = true
			// offset = 8 -> bitlen = 3 -> (1<<2) + 3 + 1 = 8
			bw.writeCanonicalMSB(co[3], lo[3])
			bw.writeBits(3, 2)
			i += 8
			continue
		}
		writeSym(int(plain[i]))
		useSecond = false
		i++
	}
	writeSym(0x140) // EOF
	return bw.flush()
}

// --- Arsenic encoder for round-trip verification ---

type arsenicEnc struct {
	low     uint64
	rng     uint64
	buf     bytes.Buffer
	curByte byte
	nbits   int
	pending int
}

func newArsenicEnc() *arsenicEnc {
	return &arsenicEnc{rng: arsenicOne}
}

func (e *arsenicEnc) emitBit(b byte) {
	e.curByte = (e.curByte << 1) | (b & 1)
	e.nbits++
	if e.nbits == 8 {
		e.buf.WriteByte(e.curByte)
		e.curByte = 0
		e.nbits = 0
	}
}

func (e *arsenicEnc) emitWithPending(b byte) {
	e.emitBit(b)
	inv := b ^ 1
	for e.pending > 0 {
		e.emitBit(inv)
		e.pending--
	}
}

func (e *arsenicEnc) encodeSym(m *arithModel, sym int) {
	idx := 0
	cum := 0
	for i := 0; i < m.numSymbols; i++ {
		if m.symbols[i].symbol == sym {
			idx = i
			break
		}
		cum += m.symbols[i].freq
	}
	renorm := e.rng / uint64(m.totalFreq)
	lowIncr := renorm * uint64(cum)
	e.low += lowIncr
	if cum+m.symbols[idx].freq == m.totalFreq {
		e.rng -= lowIncr
	} else {
		e.rng = uint64(m.symbols[idx].freq) * renorm
	}

	for e.rng <= arsenicHalf {
		if e.low >= arsenicOne {
			e.emitWithPending(1)
			e.low -= arsenicOne
		} else if e.low+e.rng <= arsenicOne {
			e.emitWithPending(0)
		} else {
			e.pending++
			e.low -= arsenicHalf
		}
		e.low <<= 1
		e.rng <<= 1
	}
	m.bump(idx)
}

func (e *arsenicEnc) encodeBits(m *arithModel, v uint32, bits int) {
	for i := 0; i < bits; i++ {
		e.encodeSym(m, int((v>>uint(i))&1))
	}
}

func (e *arsenicEnc) finish() []byte {
	// Flush remaining 26-bit state cleanly (26 bits = 1 carry bit + 25 low bits).
	e.pending++
	if e.low < arsenicHalf {
		e.emitWithPending(0)
	} else {
		e.emitWithPending(1)
	}
	for i := 0; i < arsenicNumBits; i++ {
		e.emitBit(0)
	}
	for e.nbits != 0 {
		e.emitBit(0)
	}
	return e.buf.Bytes()
}

func encodeArsenic(plain []byte) []byte {
	// RLE4 pre-filter
	var rle bytes.Buffer
	var last byte
	cnt := 0
	for i := 0; i < len(plain); {
		b := plain[i]
		rle.WriteByte(b)
		if i == 0 || b != last {
			last = b
			cnt = 1
			i++
		} else {
			cnt++
			i++
			if cnt == 4 {
				extra := 0
				for i < len(plain) && plain[i] == last && extra < 255 {
					extra++
					i++
				}
				rle.WriteByte(byte(extra))
				cnt = 0
			}
		}
	}
	src := rle.Bytes()
	n := len(src)

	// Forward BWT
	rot := make([]int, n)
	for i := range rot {
		rot[i] = i
	}
	sort.Slice(rot, func(i, j int) bool {
		a, b := rot[i], rot[j]
		for k := 0; k < n; k++ {
			ca, cb := src[(a+k)%n], src[(b+k)%n]
			if ca != cb {
				return ca < cb
			}
		}
		return a < b
	})
	bwt := make([]byte, n)
	primary := 0
	for i, r := range rot {
		if r == 0 {
			primary = i
		}
		bwt[i] = src[(r+n-1)%n]
	}

	// MTF encode
	var tbl [256]byte
	for i := 0; i < 256; i++ {
		tbl[i] = byte(i)
	}
	mtfOut := make([]int, n)
	for i, b := range bwt {
		idx := 0
		for tbl[idx] != b {
			idx++
		}
		mtfOut[i] = idx
		if idx > 0 {
			copy(tbl[1:idx+1], tbl[0:idx])
			tbl[0] = b
		}
	}

	enc := newArsenicEnc()
	initModel := initArithModel(0, 1, 1, 256)
	selModel := initArithModel(0, 10, 8, 1024)
	mtfModels := [7]arithModel{
		initArithModel(2, 3, 8, 1024),
		initArithModel(4, 7, 4, 1024),
		initArithModel(8, 15, 4, 1024),
		initArithModel(16, 31, 4, 1024),
		initArithModel(32, 63, 2, 1024),
		initArithModel(64, 127, 2, 1024),
		initArithModel(128, 255, 1, 1024),
	}

	enc.encodeBits(&initModel, 'A', 8)
	enc.encodeBits(&initModel, 's', 8)
	enc.encodeBits(&initModel, 0, 4) // blockbits = 9 (512)
	enc.encodeSym(&initModel, 0)     // not end of blocks
	enc.encodeSym(&initModel, 0)     // not randomized
	enc.encodeBits(&initModel, uint32(primary), 9)

	for i := 0; i < len(mtfOut); {
		if mtfOut[i] == 0 {
			z := 0
			for i < len(mtfOut) && mtfOut[i] == 0 {
				z++
				i++
			}
			// Bijective base-2 encoding
			for z > 0 {
				if z&1 != 0 {
					enc.encodeSym(&selModel, 0)
					z = (z - 1) >> 1
				} else {
					enc.encodeSym(&selModel, 1)
					z = (z - 2) >> 1
				}
			}
			continue
		}
		s := mtfOut[i]
		i++
		switch {
		case s == 1:
			enc.encodeSym(&selModel, 2)
		case s <= 3:
			enc.encodeSym(&selModel, 3)
			enc.encodeSym(&mtfModels[0], s)
		case s <= 7:
			enc.encodeSym(&selModel, 4)
			enc.encodeSym(&mtfModels[1], s)
		case s <= 15:
			enc.encodeSym(&selModel, 5)
			enc.encodeSym(&mtfModels[2], s)
		case s <= 31:
			enc.encodeSym(&selModel, 6)
			enc.encodeSym(&mtfModels[3], s)
		case s <= 63:
			enc.encodeSym(&selModel, 7)
			enc.encodeSym(&mtfModels[4], s)
		case s <= 127:
			enc.encodeSym(&selModel, 8)
			enc.encodeSym(&mtfModels[5], s)
		default:
			enc.encodeSym(&selModel, 9)
			enc.encodeSym(&mtfModels[6], s)
		}
	}
	enc.encodeSym(&selModel, 10) // end of block
	enc.encodeSym(&initModel, 1) // end of blocks
	enc.encodeBits(&initModel, crc32.ChecksumIEEE(plain), 32)
	return enc.finish()
}

func buildClassicMember(rsrcMethod, dataMethod byte, name string, rsrcRaw, rsrcComp, dataRaw, dataComp []byte) []byte {
	var hdr [sitClassicHdrSize]byte
	hdr[0] = rsrcMethod
	hdr[1] = dataMethod
	hdr[2] = byte(len(name))
	copy(hdr[3:34], name)
	copy(hdr[66:70], "TEXT")
	copy(hdr[70:74], "ttxt")
	binary.BigEndian.PutUint32(hdr[76:80], 2800000000)
	binary.BigEndian.PutUint32(hdr[80:84], 2800000000)
	binary.BigEndian.PutUint32(hdr[84:88], uint32(len(rsrcRaw)))
	binary.BigEndian.PutUint32(hdr[88:92], uint32(len(dataRaw)))
	binary.BigEndian.PutUint32(hdr[92:96], uint32(len(rsrcComp)))
	binary.BigEndian.PutUint32(hdr[96:100], uint32(len(dataComp)))
	binary.BigEndian.PutUint16(hdr[100:102], crc16.ChecksumARC(rsrcRaw))
	binary.BigEndian.PutUint16(hdr[102:104], crc16.ChecksumARC(dataRaw))
	binary.BigEndian.PutUint16(hdr[110:112], crc16.ChecksumARC(hdr[:110]))

	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(rsrcComp)
	out.Write(dataComp)
	return out.Bytes()
}

func TestStuffItClassicMethods(t *testing.T) {
	storeData := []byte("Classic StuffIt Store payload.")
	rsrcData := []byte("RSRC\x01\x02\x03\x04")
	rleData := []byte("AAAAAAAAABBBBBCCCC\x90Hello RLE90 StuffIt!")
	m13Data := bytes.Repeat([]byte("Stuff13!"), 10)
	arsenicData := []byte("Arsenic BWT+MTF+RLE4 test: AAAAAAAA BBBBBB CCCCCCCC banana bandana banana!")

	m13Comp := encodeMethod13Preset1(m13Data)
	arsenicComp := encodeArsenic(arsenicData)
	rleComp := encodeRLE90(rleData)

	var body bytes.Buffer
	// Start folder "sub"
	body.Write(buildClassicMember(0x20, 0x20, "sub", nil, nil, nil, nil))
	body.Write(buildClassicMember(0, 0, "store.txt", rsrcData, rsrcData, storeData, storeData))
	body.Write(buildClassicMember(0, 1, "rle.txt", nil, nil, rleData, rleComp))
	body.Write(buildClassicMember(0, 13, "m13.txt", nil, nil, m13Data, m13Comp))
	body.Write(buildClassicMember(0, 15, "arsenic.txt", nil, nil, arsenicData, arsenicComp))
	// End folder
	body.Write(buildClassicMember(0x21, 0x21, "sub", nil, nil, nil, nil))

	var arc bytes.Buffer
	var hdr [22]byte
	copy(hdr[0:4], "SIT!")
	binary.BigEndian.PutUint16(hdr[4:6], 4)
	binary.BigEndian.PutUint32(hdr[6:10], uint32(22+body.Len()))
	copy(hdr[10:14], "rLau")
	hdr[14] = 1
	arc.Write(hdr[:])
	arc.Write(body.Bytes())

	raw := arc.Bytes()
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v, want Exact", pr.Confidence)
	}

	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}

	if !bytes.Equal(sink.files["sub/store.txt"], storeData) {
		t.Fatalf("sub/store.txt mismatch")
	}
	if !bytes.Equal(sink.files["sub/store.txt.rsrc"], rsrcData) {
		t.Fatalf("sub/store.txt.rsrc mismatch")
	}
	if !bytes.Equal(sink.files["sub/rle.txt"], rleData) {
		t.Fatalf("sub/rle.txt mismatch")
	}
	if !bytes.Equal(sink.files["sub/m13.txt"], m13Data) {
		t.Fatalf("sub/m13.txt mismatch: got %q", sink.files["sub/m13.txt"])
	}
	if !bytes.Equal(sink.files["sub/arsenic.txt"], arsenicData) {
		t.Fatalf("sub/arsenic.txt mismatch: got %q", sink.files["sub/arsenic.txt"])
	}
}

func TestStuffIt5Format(t *testing.T) {
	banner := "StuffIt (c)1997-2002 Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n"
	var arc bytes.Buffer
	var hdr [100]byte
	copy(hdr[0:80], banner)
	hdr[82] = 5 // version 5
	hdr[83] = 0 // flags
	binary.BigEndian.PutUint16(hdr[92:94], 1)   // 1 root entry (folder)
	binary.BigEndian.PutUint32(hdr[94:98], 100) // first entry at offset 100
	arc.Write(hdr[:])

	// Root directory entry at offset 100 with 1 child file.
	dirOff := uint32(arc.Len())
	dirName := "folder"
	var dh [48]byte
	binary.BigEndian.PutUint32(dh[0:4], sit5ID)
	dh[4] = 1
	binary.BigEndian.PutUint16(dh[6:8], uint16(48+len(dirName)))
	dh[9] = sit5FlagDir
	binary.BigEndian.PutUint16(dh[30:32], uint16(len(dirName)))
	binary.BigEndian.PutUint16(dh[46:48], 1) // 1 child
	arc.Write(dh[:])
	arc.WriteString(dirName)
	arc.Write(make([]byte, 14+22)) // block 2 for version 1

	// Directory sentinel (datalength == 0xFFFFFFFF)
	var sent [48]byte
	binary.BigEndian.PutUint32(sent[0:4], sit5ID)
	sent[4] = 1
	binary.BigEndian.PutUint16(sent[6:8], 48)
	sent[9] = sit5FlagDir
	binary.BigEndian.PutUint32(sent[34:38], 0xFFFFFFFF)
	arc.Write(sent[:])

	// Child file inside "folder" with Arsenic data + stored resource fork.
	fileName := "hello.txt"
	fileData := []byte("StuffIt 5 Arsenic payload with repeated text: 11111111 22222222!")
	fileComp := encodeArsenic(fileData)
	rsrcData := []byte("RES5")

	var fh [48]byte
	binary.BigEndian.PutUint32(fh[0:4], sit5ID)
	fh[4] = 1
	binary.BigEndian.PutUint16(fh[6:8], uint16(48+len(fileName)))
	fh[9] = 0
	binary.BigEndian.PutUint32(fh[26:30], dirOff)
	binary.BigEndian.PutUint16(fh[30:32], uint16(len(fileName)))
	binary.BigEndian.PutUint32(fh[34:38], uint32(len(fileData)))
	binary.BigEndian.PutUint32(fh[38:42], uint32(len(fileComp)))
	fh[46] = 15 // Arsenic
	arc.Write(fh[:])
	arc.WriteString(fileName)

	// Block 2 (version 1 -> 14 + 22 = 36 bytes) with hasRsrc bit set.
	b2 := make([]byte, 36)
	binary.BigEndian.PutUint16(b2[0:2], 0x0001)
	arc.Write(b2)
	var rh [14]byte
	binary.BigEndian.PutUint32(rh[0:4], uint32(len(rsrcData)))
	binary.BigEndian.PutUint32(rh[4:8], uint32(len(rsrcData)))
	binary.BigEndian.PutUint16(rh[8:10], crc16.ChecksumARC(rsrcData))
	rh[12] = 0 // Store
	arc.Write(rh[:])
	arc.Write(rsrcData)
	arc.Write(fileComp)

	raw := arc.Bytes()
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "StuffIt 5" {
		t.Fatalf("Probe = %+v, want Exact / StuffIt 5", pr)
	}

	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.files["folder/hello.txt"], fileData) {
		t.Fatalf("folder/hello.txt mismatch: got %q", sink.files["folder/hello.txt"])
	}
	if !bytes.Equal(sink.files["folder/hello.txt.rsrc"], rsrcData) {
		t.Fatalf("folder/hello.txt.rsrc mismatch")
	}
}
