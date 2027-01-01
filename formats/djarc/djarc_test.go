package djarc

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func compressDJLZW(data []byte) []byte {
	var out bytes.Buffer
	var bitBuf uint32
	nBits := 0
	codeBits := lzwMinBits

	writeCode := func(code uint16) {
		bitBuf |= uint32(code) << uint(nBits)
		nBits += codeBits
		for nBits >= 8 {
			out.WriteByte(byte(bitBuf))
			bitBuf >>= 8
			nBits -= 8
		}
	}

	writeCode(lzwCodeClear)
	if len(data) == 0 {
		writeCode(lzwCodeEOI)
		if nBits > 0 {
			out.WriteByte(byte(bitBuf))
		}
		return out.Bytes()
	}

	dict := make(map[uint32]uint16, 4096)
	nextCode := lzwFirstDyn
	cur := uint16(data[0])

	for i := 1; i < len(data); i++ {
		b := data[i]
		key := (uint32(cur) << 8) | uint32(b)
		if c, ok := dict[key]; ok {
			cur = c
			continue
		}
		writeCode(cur)
		if nextCode < lzwMaxCodes {
			dict[key] = uint16(nextCode)
			nextCode++
			if nextCode > (1<<uint(codeBits)) && codeBits < lzwMaxBits {
				codeBits++
			}
		} else {
			writeCode(lzwCodeClear)
			clear(dict)
			nextCode = lzwFirstDyn
			codeBits = lzwMinBits
		}
		cur = uint16(b)
	}
	writeCode(cur)
	writeCode(lzwCodeEOI)
	if nBits > 0 {
		out.WriteByte(byte(bitBuf))
	}
	return out.Bytes()
}

func buildTestDJComp(name string, data []byte, method uint16) []byte {
	var buf bytes.Buffer
	var hdr [compHeaderSize]byte
	copy(hdr[0:8], magicComp)
	copy(hdr[8:22], name)
	binary.LittleEndian.PutUint16(hdr[22:24], method)
	binary.LittleEndian.PutUint32(hdr[24:28], uint32(len(data)))
	buf.Write(hdr[:])
	if method == methodLZW {
		buf.Write(compressDJLZW(data))
	} else {
		buf.Write(data)
	}
	return buf.Bytes()
}

func buildTestDJArc(files []struct {
	name   string
	data   []byte
	wrap   bool
	method uint16
}) []byte {
	blobs := make([][]byte, len(files))
	for i, fi := range files {
		if fi.wrap {
			blobs[i] = buildTestDJComp(fi.name, fi.data, fi.method)
		} else {
			blobs[i] = fi.data
		}
	}

	var buf bytes.Buffer
	buf.WriteString(magicArc)
	var cnt [2]byte
	binary.LittleEndian.PutUint16(cnt[:], uint16(len(files)))
	buf.Write(cnt[:])

	off := uint32(arcHeaderSize + len(files)*arcDirEntrySz)
	for i, fi := range files {
		var ent [arcDirEntrySz]byte
		binary.LittleEndian.PutUint32(ent[0:4], off)
		binary.LittleEndian.PutUint32(ent[4:8], uint32(len(blobs[i])))
		copy(ent[8:21], fi.name)
		buf.Write(ent[:])
		off += uint32(len(blobs[i]))
	}
	for _, b := range blobs {
		buf.Write(b)
	}
	return buf.Bytes()
}

func TestDJArcAndStandaloneDJComp(t *testing.T) {
	var big bytes.Buffer
	for i := 0; i < 400; i++ {
		big.WriteString("Electric Crayon DJcomp LZW test record number ")
		big.WriteByte('0' + byte(i%10))
		big.WriteString(" ABABABABAAAA\r\n")
	}

	arc := buildTestDJArc([]struct {
		name   string
		data   []byte
		wrap   bool
		method uint16
	}{
		{name: "RAW.TXT", data: []byte("unwrapped stored entry"), wrap: false},
		{name: "STORE.TXT", data: []byte("DJcomp stored entry"), wrap: true, method: methodStore},
		{name: "COMP.SDT", data: big.Bytes(), wrap: true, method: methodLZW},
	})

	f := New()
	r := bytes.NewReader(arc)
	pr := f.Probe(r, int64(len(arc)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "DJarc" {
		t.Fatalf("Probe = %+v, want Exact DJarc", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["RAW.TXT"]) != "unwrapped stored entry" {
		t.Fatalf("RAW.TXT mismatch")
	}
	if string(sink.Files["STORE.TXT"]) != "DJcomp stored entry" {
		t.Fatalf("STORE.TXT mismatch")
	}
	if !bytes.Equal(sink.Files["COMP.SDT"], big.Bytes()) {
		t.Fatalf("COMP.SDT mismatch")
	}

	// Standalone DJcomp stream.
	solo := buildTestDJComp("SOLO.FNT", big.Bytes()[:1024], methodLZW)
	sr := bytes.NewReader(solo)
	pr = f.Probe(sr, int64(len(solo)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "DJcomp" {
		t.Fatalf("standalone Probe = %+v, want Exact DJcomp", pr)
	}
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(sr, int64(len(solo)), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("standalone Extract failed: %v", err)
	}
	if !bytes.Equal(sink2.Files["SOLO.FNT"], big.Bytes()[:1024]) {
		t.Fatalf("SOLO.FNT mismatch")
	}
}

func TestDJArcTruncatedNoPanic(t *testing.T) {
	arc := buildTestDJArc([]struct {
		name   string
		data   []byte
		wrap   bool
		method uint16
	}{
		{name: "ONE.BIN", data: []byte("DJarc truncation fuzz payload"), wrap: true, method: methodLZW},
	})
	f := New()
	for i := 0; i < len(arc); i++ {
		tr := bytes.NewReader(arc[:i])
		_ = f.Probe(tr, int64(i))
		_ = f.Extract(tr, int64(i), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
