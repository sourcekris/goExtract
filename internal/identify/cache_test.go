package identify_test

import (
	"bytes"
	"io"
	"sync/atomic"
	"testing"

	_ "github.com/sourcekris/goExtract/formats/all"
	"github.com/sourcekris/goExtract/internal/identify"
	"github.com/sourcekris/idarc/lib/idarc"
)

type countingReaderAt struct {
	data  []byte
	reads atomic.Int64
	log   func(off int64, n int)
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	c.reads.Add(1)
	if c.log != nil {
		c.log(off, len(p))
	}
	if off < 0 {
		return 0, io.ErrUnexpectedEOF
	}
	if off >= int64(len(c.data)) {
		return 0, io.EOF
	}
	n := copy(p, c.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func TestIdentifyCachedReaderAtMinimizesSyscalls(t *testing.T) {
	// 256 KiB pseudo-random non-archive blob (larger than head+tail cache) exercises
	// all 220+ native format Probes + Stage 2 system checks + Stage 3 idarc.
	blob := make([]byte, 256*1024)
	var x uint32 = 0x12345678
	for i := range blob {
		x = x*1664525 + 1013904223
		blob[i] = byte(x >> 24)
	}
	cr := &countingReaderAt{data: blob}
	m, err := identify.Identify(cr, int64(len(blob)), "random.bin", "")
	if err != nil {
		t.Fatalf("Identify: %v", err)
	}
	if m.Kind != identify.KindUnknown {
		t.Fatalf("expected KindUnknown, got %+v", m)
	}
	reads := cr.reads.Load()
	// Without caching this performs 250+ ReadAt calls; with 64 KiB head + 66 KiB tail cache
	// it should require only a tiny handful of underlying ReadAt calls.
	if reads > 6 {
		t.Fatalf("Identify performed %d underlying ReadAt calls (expected <= 6 with cache)", reads)
	}
	t.Logf("Identify on 256 KiB unknown blob performed %d underlying ReadAt calls", reads)
}

func TestBZipCorruptNotMisclassifiedAsSystemPackage(t *testing.T) {
	// Corrupt BZ01 stream should NOT fall through to idarc as KindSystemPackage
	// now that bzip is a registered native format.
	corrupt := []byte("BZ01\x00\x00\x00\x00invalidpayload")
	m, err := identify.Identify(bytes.NewReader(corrupt), int64(len(corrupt)), "bad.bz", "")
	if err != nil {
		t.Fatalf("Identify: %v", err)
	}
	if m.Kind == identify.KindSystemPackage && m.ID == "bzip" {
		t.Fatalf("corrupt bzip misclassified as KindSystemPackage: %+v", m)
	}
	_ = idarc.BZip
}
