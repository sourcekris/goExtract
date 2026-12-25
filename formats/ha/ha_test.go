package ha

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

// HA archive containing cpy.txt (CPY), asc.txt (ASC), and hsc.txt (HSC).
const haMultiMethodFixtureB64 = "H4sIAAAAAAAA//JwZGZQ4GBgYADhKSU19xk+BqcyJBdU6pVUlDAwBIf4B7nq+nsrajIwMJQzMDAcPvxlLlhJYnEyRInyzgjenVXXDH8/nev+6NH/oNbg+ZMv3nrPW/B+fZXm+QP1PKeUJ05+d8P2npIhAwMDHyMDw9apO36AzciAmRHieiy+T++kcNma5RphIr1bMqS+311zzaXl6WdO3wfhvt+jVz6eeTN3vuAJ5RkMDAwMnhGAAAAA///ydcaFtwAAAA=="

func TestHA_CPY_ASC_and_HSC(t *testing.T) {
	ascPlain := []byte(strings.Repeat("HELLO-HA-ASC", 8) + " tail bytes 0123456789!")
	hscPlain := []byte(strings.Repeat("The quick brown fox jumps over the lazy dog. ", 6))

	archive := testutil.DecodeGzipBase64(t, haMultiMethodFixtureB64)
	f := &Format{}
	r := bytes.NewReader(archive)
	if pr := f.Probe(r, int64(len(archive))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(archive)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["cpy.txt"]) != "STORE-OK" {
		t.Fatalf("CPY output mismatch: got %q", string(sink.Files["cpy.txt"]))
	}
	if !bytes.Equal(sink.Files["asc.txt"], ascPlain) {
		t.Fatalf("ASC output mismatch: got %q", string(sink.Files["asc.txt"]))
	}
	if !bytes.Equal(sink.Files["hsc.txt"], hscPlain) {
		t.Fatalf("HSC output mismatch: got %q", string(sink.Files["hsc.txt"]))
	}
}
