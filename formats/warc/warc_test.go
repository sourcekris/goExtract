package warc

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.files[e.Name] = b
	return nil
}

func buildTestWARC() []byte {
	infoBody := "software: goExtract-test\r\nformat: WARC File Format 1.0\r\n"
	respBody := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Hello WARC!</body></html>\n"

	var b bytes.Buffer
	fmt.Fprintf(&b, "WARC/1.0\r\nWARC-Type: warcinfo\r\nWARC-Date: 2025-01-02T03:04:05Z\r\nWARC-Record-ID: <urn:uuid:11111111-1111-1111-1111-111111111111>\r\nContent-Type: application/warc-fields\r\nContent-Length: %d\r\n\r\n%s\r\n\r\n", len(infoBody), infoBody)
	fmt.Fprintf(&b, "WARC/1.0\r\nWARC-Type: response\r\nWARC-Target-URI: https://example.org/index.html\r\nWARC-Date: 2025-01-02T03:04:06Z\r\nWARC-Record-ID: <urn:uuid:22222222-2222-2222-2222-222222222222>\r\nContent-Type: application/http; msgtype=response\r\nContent-Length: %d\r\n\r\n%s\r\n\r\n", len(respBody), respBody)
	return b.Bytes()
}

func TestWARCRoundTrip(t *testing.T) {
	raw := buildTestWARC()
	f := &Format{}
	pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "WARC/1.0" {
		t.Fatalf("Probe = %+v", pr)
	}
	entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("List len = %d, want 2", len(entries))
	}
	sink := &memSink{files: map[string][]byte{}}
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if len(sink.files) != 2 {
		t.Fatalf("extracted %d files, want 2", len(sink.files))
	}
	foundResp := false
	for _, data := range sink.files {
		if bytes.Contains(data, []byte("Hello WARC!")) {
			foundResp = true
		}
	}
	if !foundResp {
		t.Fatalf("expected HTTP response payload in extracted files")
	}
}
