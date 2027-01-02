package all_test

import (
	"bytes"
	"io"
	"testing"

	_ "github.com/sourcekris/goExtract/formats/all"
	"github.com/sourcekris/goExtract/internal/extract"
	"github.com/sourcekris/goExtract/internal/identify"
	"github.com/sourcekris/goExtract/pkg/format"
)

// FuzzIdentifyAndExtract fuzzes the full content-first Identify -> List -> Extract
// pipeline across all 222 registered formats, asserting that arbitrary mutated
// inputs never panic and always respect SafeSink extraction budgets.
func FuzzIdentifyAndExtract(f *testing.F) {
	// Seed with compact synthetic golden fixtures (<= 32 KiB) so the coverage-guided
	// mutator immediately reaches nearly every registered format parser.
	for _, fx := range buildGoldenFixtures(&testing.T{}) {
		if len(fx.data) > 0 && len(fx.data) <= 32*1024 {
			f.Add(fx.data)
		}
	}
	f.Add([]byte{})
	f.Add([]byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		r := bytes.NewReader(data)
		size := int64(len(data))
		m, err := identify.Identify(r, size, "fuzz.bin", "")
		if err != nil || m.Kind != identify.KindNative || m.Format == nil {
			return
		}
		subSize := size - m.DataOffset
		if subSize <= 0 {
			return
		}
		sr := io.NewSectionReader(r, m.DataOffset, subSize)
		opts := format.ExtractOptions{
			TestOnly:     true,
			Quiet:        true,
			OriginalName: "fuzz.bin",
		}
		_, _ = m.Format.List(sr, subSize, opts)

		sink := &extract.SafeSink{
			DestDir:       ".",
			TestOnly:      true,
			Quiet:         true,
			LogOut:        io.Discard,
			MaxEntryBytes: 1 << 20, // 1 MiB per entry during fuzzing
			MaxTotalBytes: 4 << 20, // 4 MiB total during fuzzing
			MaxEntries:    1000,
		}
		_ = m.Format.Extract(sr, subSize, sink, opts)
	})
}
