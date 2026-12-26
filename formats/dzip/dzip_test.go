package dzip

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

type testMember struct {
	name  string
	data  []byte
	ftype uint32
}

func buildDzip(members []testMember) []byte {
	var body bytes.Buffer
	body.Write(make([]byte, 12))

	var des []dirEntry
	for _, m := range members {
		de := dirEntry{
			ptr:   uint32(body.Len()),
			real:  uint32(len(m.data)),
			ftype: m.ftype,
			name:  m.name,
			date:  (20 << 25) | (0 << 21) | (15 << 16) | (12 << 11) | (30 << 5),
		}
		switch m.ftype {
		case typeDir:
			de.real = 0
			de.size = 0
		case typeStore:
			de.size = uint32(len(m.data))
			de.inter = uint32(len(m.data))
			de.crc = archiveutil.CRC32Uninverted(m.data)
			body.Write(m.data)
		case typeNormal, typeTxt:
			var zb bytes.Buffer
			zw := zlib.NewWriter(&zb)
			_, _ = zw.Write(m.data)
			_ = zw.Close()
			de.size = uint32(zb.Len())
			de.inter = uint32(len(m.data))
			de.crc = archiveutil.CRC32Uninverted(m.data)
			body.Write(zb.Bytes())
		}
		des = append(des, de)
	}

	dirOff := uint32(body.Len())
	for _, de := range des {
		nameBytes := append([]byte(de.name), 0)
		var rec [deDiskSize]byte
		binary.LittleEndian.PutUint32(rec[0:4], de.ptr)
		binary.LittleEndian.PutUint32(rec[4:8], de.size)
		binary.LittleEndian.PutUint32(rec[8:12], de.real)
		binary.LittleEndian.PutUint16(rec[12:14], uint16(len(nameBytes)))
		binary.LittleEndian.PutUint16(rec[14:16], de.pak)
		binary.LittleEndian.PutUint32(rec[16:20], de.crc)
		binary.LittleEndian.PutUint32(rec[20:24], de.ftype)
		binary.LittleEndian.PutUint32(rec[24:28], de.date)
		binary.LittleEndian.PutUint32(rec[28:32], de.inter)
		body.Write(rec[:])
		body.Write(nameBytes)
	}

	raw := body.Bytes()
	raw[0] = 'D'
	raw[1] = 'Z'
	raw[2] = 3
	raw[3] = 2
	binary.LittleEndian.PutUint32(raw[4:8], dirOff)
	binary.LittleEndian.PutUint32(raw[8:12], uint32(len(des)))
	return raw
}

func TestDzipRoundTrip(t *testing.T) {
	arc := buildDzip([]testMember{
		{name: "docs", ftype: typeDir},
		{name: `docs\readme.txt`, data: []byte("Hello Dzip compressed text!"), ftype: typeNormal},
		{name: "raw.bin", data: []byte{1, 2, 3, 4, 5, 6}, ftype: typeStore},
	})

	f := New()
	r := bytes.NewReader(arc)
	if res := f.Probe(r, int64(len(arc))); res.Confidence < format.ConfidenceExact {
		t.Fatalf("Probe failed: %+v", res)
	}
	entries, err := f.List(r, int64(len(arc)), format.ExtractOptions{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("List unexpected: %+v %v", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["docs/readme.txt"], []byte("Hello Dzip compressed text!")) {
		t.Fatalf("docs/readme.txt mismatch: %q", sink.Files["docs/readme.txt"])
	}
	if !bytes.Equal(sink.Files["raw.bin"], []byte{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("raw.bin mismatch: %v", sink.Files["raw.bin"])
	}
}

func TestDzipCRCMismatch(t *testing.T) {
	arc := buildDzip([]testMember{
		{name: "bad.bin", data: []byte("corrupt me"), ftype: typeStore},
	})
	arc[12] ^= 0xff
	f := New()
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC error, got nil")
	}
}
