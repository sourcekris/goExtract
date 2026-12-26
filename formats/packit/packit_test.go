package packit

import (
	"bytes"
	"encoding/binary"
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

type bitWriterMSB struct {
	buf   bytes.Buffer
	cur   byte
	nbits int
}

func (w *bitWriterMSB) writeBit(b uint8) {
	w.cur = (w.cur << 1) | (b & 1)
	w.nbits++
	if w.nbits == 8 {
		w.buf.WriteByte(w.cur)
		w.cur = 0
		w.nbits = 0
	}
}

func (w *bitWriterMSB) writeByte(v byte) {
	for i := 7; i >= 0; i-- {
		w.writeBit((v >> uint(i)) & 1)
	}
}

func (w *bitWriterMSB) flush() []byte {
	if w.nbits > 0 {
		w.buf.WriteByte(w.cur << uint(8-w.nbits))
		w.cur = 0
		w.nbits = 0
	}
	return w.buf.Bytes()
}

type encNode struct {
	freq        int
	isLeaf      bool
	val         byte
	left, right *encNode
}

// encodePackItHuffman builds a real PackIt / StuffIt Method 3 pre-order Huffman stream.
func encodePackItHuffman(data []byte) []byte {
	var freqs [256]int
	for _, b := range data {
		freqs[b]++
	}
	var nodes []*encNode
	for b := 0; b < 256; b++ {
		if freqs[b] > 0 {
			nodes = append(nodes, &encNode{freq: freqs[b], isLeaf: true, val: byte(b)})
		}
	}
	if len(nodes) == 0 {
		nodes = append(nodes, &encNode{freq: 1, isLeaf: true, val: 0})
	}
	for len(nodes) > 1 {
		sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].freq < nodes[j].freq })
		a, b := nodes[0], nodes[1]
		nodes = append(nodes[2:], &encNode{freq: a.freq + b.freq, left: a, right: b})
	}
	root := nodes[0]

	var codes [256][]uint8
	var bw bitWriterMSB
	var walk func(n *encNode, prefix []uint8)
	walk = func(n *encNode, prefix []uint8) {
		if n.isLeaf {
			bw.writeBit(1)
			bw.writeByte(n.val)
			cp := make([]uint8, len(prefix))
			copy(cp, prefix)
			codes[n.val] = cp
			return
		}
		bw.writeBit(0)
		walk(n.left, append(prefix, 0))
		walk(n.right, append(prefix, 1))
	}
	walk(root, nil)

	for _, b := range data {
		for _, bit := range codes[b] {
			bw.writeBit(bit)
		}
	}
	return bw.flush()
}

func buildMemberPlain(name string, data, rsrc []byte) []byte {
	var hdr [hdrSize]byte
	hdr[0] = byte(len(name))
	copy(hdr[1:64], name)
	copy(hdr[64:68], "TEXT")
	copy(hdr[68:72], "ttxt")
	binary.BigEndian.PutUint32(hdr[76:80], uint32(len(data)))
	binary.BigEndian.PutUint32(hdr[80:84], uint32(len(rsrc)))
	binary.BigEndian.PutUint32(hdr[84:88], 2600000000)
	binary.BigEndian.PutUint32(hdr[88:92], 2600000000)
	binary.BigEndian.PutUint16(hdr[92:94], crc16.ChecksumXMODEM(hdr[:92]))

	forkCRC := crc16.UpdateXMODEM(crc16.ChecksumXMODEM(data), rsrc)
	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(data)
	out.Write(rsrc)
	var cb [2]byte
	binary.BigEndian.PutUint16(cb[:], forkCRC)
	out.Write(cb[:])
	return out.Bytes()
}

func TestPackItStoreAndHuffman(t *testing.T) {
	data1 := []byte("Hello Classic Macintosh PackIt store fork!\n")
	rsrc1 := []byte{0x00, 0x00, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}
	data2 := bytes.Repeat([]byte("PackIt Huffman compression test data! "), 12)

	var arc bytes.Buffer
	arc.WriteString("PMag")
	arc.Write(buildMemberPlain("readme.txt", data1, rsrc1))
	arc.WriteString("PMa4")
	arc.Write(encodePackItHuffman(buildMemberPlain("huff.txt", data2, nil)))
	arc.WriteString("PEnd")

	raw := arc.Bytes()
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v, want Exact", pr.Confidence)
	}

	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List error: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("len(entries) = %d, want 3", len(entries))
	}

	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.files["readme.txt"], data1) {
		t.Fatalf("readme.txt mismatch")
	}
	if !bytes.Equal(sink.files["readme.txt.rsrc"], rsrc1) {
		t.Fatalf("readme.txt.rsrc mismatch")
	}
	if !bytes.Equal(sink.files["huff.txt"], data2) {
		t.Fatalf("huff.txt mismatch")
	}

	// Verify PMa4-first archive probes cleanly too.
	var arc2 bytes.Buffer
	arc2.WriteString("PMa4")
	arc2.Write(encodePackItHuffman(buildMemberPlain("onlyhuff.txt", data2, nil)))
	arc2.WriteString("PEnd")
	raw2 := arc2.Bytes()
	if pr2 := f.Probe(bytes.NewReader(raw2), int64(len(raw2))); pr2.Confidence != format.ConfidenceExact {
		t.Fatalf("PMa4-first Probe = %v, want Exact", pr2.Confidence)
	}
}

func TestPackItCorruptAndTruncated(t *testing.T) {
	f := &Format{}
	raw := append([]byte("PMag"), buildMemberPlain("a.txt", []byte("abc"), nil)...)
	raw[20] ^= 0xFF // break header CRC
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone for corrupt header CRC, got %v", pr.Confidence)
	}
	if _, err := f.List(bytes.NewReader(raw[:20]), 20, format.ExtractOptions{}); err == nil {
		t.Fatal("expected error for truncated archive")
	}
}
