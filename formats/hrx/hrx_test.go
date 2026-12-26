package hrx

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestHRXExtractWithCommentAndDir(t *testing.T) {
	src := `<===>
Archive-level comment ignored during extraction.
<===> empty_dir/

<===> dir/hello.txt
Hello HRX!
Line 2
<===> single.txt
One line`

	raw := []byte(src)
	f := &Format{}
	if pr := f.Probe(bytes.NewReader(raw), int64(len(raw))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("List = (%d, %v), want 3", len(entries), err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract error: %v", err)
	}
	if string(sink.Files["dir/hello.txt"]) != "Hello HRX!\nLine 2" {
		t.Fatalf("dir/hello.txt = %q", sink.Files["dir/hello.txt"])
	}
	if string(sink.Files["single.txt"]) != "One line" {
		t.Fatalf("single.txt = %q", sink.Files["single.txt"])
	}
}
