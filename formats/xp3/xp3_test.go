package xp3

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"hash/adler32"
	"testing"
	"unicode/utf16"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:i*2+2], c)
	}
	return b
}

func zlibPack(data []byte) []byte {
	var b bytes.Buffer
	zw := zlib.NewWriter(&b)
	_, _ = zw.Write(data)
	_ = zw.Close()
	return b.Bytes()
}

func wrapChunk(tag string, body []byte) []byte {
	var b bytes.Buffer
	b.WriteString(tag)
	_ = binary.Write(&b, binary.LittleEndian, uint64(len(body)))
	b.Write(body)
	return b.Bytes()
}

func TestXP3StoreAndZlibCompressedIndex(t *testing.T) {
	f1 := []byte("KiriKiri XP3 stored script!")
	f2 := bytes.Repeat([]byte("KiriKiri XP3 zlib segment payload! "), 10)
	f2Pack := zlibPack(f2)

	var arc bytes.Buffer
	arc.Write(xp3Magic)
	arc.Write(make([]byte, 8)) // placeholder index offset

	off1 := uint64(arc.Len())
	arc.Write(f1)
	off2 := uint64(arc.Len())
	arc.Write(f2Pack)
	idxOff := uint64(arc.Len())

	buildFileChunk := func(name string, orig, packed []byte, off uint64, comp uint32) []byte {
		var info bytes.Buffer
		_ = binary.Write(&info, binary.LittleEndian, uint32(0)) // flags
		_ = binary.Write(&info, binary.LittleEndian, uint64(len(orig)))
		_ = binary.Write(&info, binary.LittleEndian, uint64(len(packed)))
		u16 := encodeUTF16LE(name)
		_ = binary.Write(&info, binary.LittleEndian, uint16(len(u16)/2))
		info.Write(u16)

		var segm bytes.Buffer
		_ = binary.Write(&segm, binary.LittleEndian, comp)
		_ = binary.Write(&segm, binary.LittleEndian, off)
		_ = binary.Write(&segm, binary.LittleEndian, uint64(len(orig)))
		_ = binary.Write(&segm, binary.LittleEndian, uint64(len(packed)))

		var adlr [4]byte
		binary.LittleEndian.PutUint32(adlr[:], adler32.Checksum(orig))

		var sub bytes.Buffer
		sub.Write(wrapChunk("info", info.Bytes()))
		sub.Write(wrapChunk("segm", segm.Bytes()))
		sub.Write(wrapChunk("adlr", adlr[:]))
		return wrapChunk("File", sub.Bytes())
	}

	var rawIdx bytes.Buffer
	rawIdx.Write(buildFileChunk("script/init.tjs", f1, f1, off1, 0))
	rawIdx.Write(buildFileChunk("data/dialog.ks", f2, f2Pack, off2, 1))
	zIdx := zlibPack(rawIdx.Bytes())

	arc.WriteByte(1) // compressed index
	_ = binary.Write(&arc, binary.LittleEndian, uint64(len(zIdx)))
	_ = binary.Write(&arc, binary.LittleEndian, uint64(rawIdx.Len()))
	arc.Write(zIdx)

	raw := arc.Bytes()
	binary.LittleEndian.PutUint64(raw[11:19], idxOff)

	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%d, %v)", len(entries), err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if !bytes.Equal(sink.Files["script/init.tjs"], f1) || !bytes.Equal(sink.Files["data/dialog.ks"], f2) {
		t.Fatalf("extracted XP3 files mismatch")
	}
}
