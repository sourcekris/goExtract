package exepack

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if m.files == nil {
		m.files = make(map[string][]byte)
	}
	m.files[e.Name] = data
	return nil
}

func buildSyntheticEXEPACK() []byte {
	// Minimal EXEPACK EXE:
	// startCode = 32 (hdrPar = 2)
	// Compressed code = 16 bytes (regCS = 1, skipLen = 1 -> compLen = 16)
	//   uncompLen = 16 (destLen = 1 -> uncompLen = 16): opcode 0xB1 (final run), count=16, fill='E'
	// EXEPACK header at 32 + 16 = 48 (regIP = 16, ends with "RB" at 62..64)
	// Decoder at ep = 64, len = 240: epilog at ep+210, relocPtr pattern at ep+110 pointing to 240+16=256
	// Reloc table at ep+240 = 304: 16 segments of 0 relocs (32 bytes) -> total exepackSize = 16+240+32 = 288
	// Total file size = 48 + 288 = 336 bytes.
	const (
		startCode   = 32
		hdrPos      = 48
		ep          = 64
		decoderLen  = 270
		relocPos    = ep + decoderLen
		relocSize   = 32
		totalSize   = relocPos + relocSize
		exepackSize = totalSize - hdrPos
	)
	buf := make([]byte, totalSize)
	// MZ header
	binary.LittleEndian.PutUint16(buf[0:2], 0x5A4D)
	binary.LittleEndian.PutUint16(buf[2:4], uint16(totalSize%512))
	binary.LittleEndian.PutUint16(buf[4:6], uint16((totalSize+511)/512))
	binary.LittleEndian.PutUint16(buf[6:8], 0)              // numRelocs
	binary.LittleEndian.PutUint16(buf[8:10], startCode/16)  // hdrPar
	binary.LittleEndian.PutUint16(buf[12:14], 0xFFFF)       // maxMem
	binary.LittleEndian.PutUint16(buf[16:18], 128)          // regSP = 128
	binary.LittleEndian.PutUint16(buf[20:22], 16)           // regIP = 16
	binary.LittleEndian.PutUint16(buf[22:24], 1)            // regCS = 1
	binary.LittleEndian.PutUint16(buf[24:26], 28)

	// Compressed code at 32..48: ends with [fill='E', lo=16, hi=0, op=0xB1]
	buf[44] = 'E'
	buf[45] = 16
	buf[46] = 0
	buf[47] = 0xB1

	// EXEPACK header at 48..64 (16 bytes, ends with "RB")
	binary.LittleEndian.PutUint16(buf[hdrPos+6:hdrPos+8], uint16(exepackSize))
	binary.LittleEndian.PutUint16(buf[hdrPos+12:hdrPos+14], 1) // destLen = 1 paragraph (16B)
	buf[ep-2] = 'R'
	buf[ep-1] = 'B'

	// Decoder hints
	binary.LittleEndian.PutUint16(buf[ep+108:ep+110], uint16(decoderLen+16))
	copy(buf[ep+110:ep+118], sigRelocPtr)
	copy(buf[ep+210:ep+217], sigEpilog)
	return buf
}

func TestSyntheticEXEPACK(t *testing.T) {
	arch := buildSyntheticEXEPACK()
	f := New()
	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v", pr.Confidence)
	}
	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{OriginalName: "demo.exe"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	got := sink.files["demo.unpacked.exe"]
	if len(got) < 32+16 || string(got[0:2]) != "MZ" {
		t.Fatalf("unexpected unpacked EXE len=%d", len(got))
	}
	if !bytes.Equal(got[32:48], bytes.Repeat([]byte{'E'}, 16)) {
		t.Fatalf("code payload mismatch: %q", got[32:48])
	}
}

func TestSembianceEXEPACK(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "exePackPacked")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance exePackPacked corpus not present: %v", err)
	}
	f := New()
	tested := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		pr := f.Probe(bytes.NewReader(data), int64(len(data)))
		if pr.Confidence != format.ConfidenceExact {
			t.Errorf("%s: Probe confidence = %v", de.Name(), pr.Confidence)
			continue
		}
		sink := &memSink{}
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{OriginalName: de.Name()}); err != nil {
			t.Errorf("%s: Extract failed: %v", de.Name(), err)
			continue
		}
		for _, out := range sink.files {
			if len(out) < 28 || string(out[:2]) != "MZ" {
				t.Errorf("%s: unpacked output is not valid MZ EXE", de.Name())
			}
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("no exePackPacked samples tested")
	}
	t.Logf("unpacked %d/%d exePackPacked samples", tested, len(entries))
}
