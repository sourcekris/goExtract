package jar

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	goldenB64  = "H4sIAC6G1WEC//NyDHIOZmBgYGaAgP9AwIAGDBjoA9iBeAKnBRsjkOaZOYMJRMe/U26JYA8AAPisnD+nAAAA"
	miniC0B64  = "H4sIAAAAAAAEAPNyDHIOZmBgYGaAgP9AwIAGHPVCIkLQBWkApIBYtOtKBSOQdjn39QiIjps2RVnAavpdm7u+THYLrX9evzHHxSP8IUPoFSc6uYoNiN/oaDCAXPPEu5YZRKfMZ/gtHgAAKqj2HzwBAAA="
	miniC1B64  = "H4sIAAAAAAAEAPNyDHIOZmBgYGaAgP9AwIAGHPVCIkLQBakIGKG0IhC7abl9APFdzn09AqK9QluA5Kuaeon6vemn/7b+PPjz7osmhvjftd+l7i0IXyTqRCfHcQPxi2PeyiD+E+9aZojjWIDkh9p6hwUAizmy+EgBAAA="
	miniC2B64  = "H4sIAAAAAAAEAPNyDHIOZmBgYGaAgP9AwIAGHPVCIkLQBakImKB0CxC7nPt6hBGJ9kjNyclXSCvKz1VIz3etKClKTC5RVKCvqBOd/M8CxE+8a5kZkeiQzLxKANaVavikAQAA"
	miniC3B64  = "H4sIAAAAAAAEAPNyDHIOZmBgYGaAgP9AwIAGHPVCIkLQBakIYHa3ArH+l+I7jEDa5dzXIyCawSM1JydfIa0oP1chPd+1oqQoMblEUYG+ok50CgBWIN7xK4gZ5PEn3rVgmiEkM68SAEdeP26mAQAA"
	miniC4B64  = "H4sIAAAAAAAEAPNyDHIOZmBgYGaAgP9AwIAGHPVCIkLQBakIWKC0GhCnqqYVMgJpl3NfjzBChFs4WJdE5k47XdN0tmj77RSx6lqxjyU7I3LKPXkaGBPYD9pzZjjRyYXcQPxgCa8syGVPvGuZoS5k4WBdFZV7fQIAG37/x00BAAA="
	miniC5B64  = "H4sIAAAAAAAEAPNyDHIOZmBgYGaAgP9AwIAGHPVCIkLQBakIWKF0LQjrX13GCKRdzn09wggRbmFZEpnbtP2EznWlaO90VbGPJbZtx35yZopFJ0lEG4jm6s4NiT56cZu0ZIoCUGGf0JtjrFvMCgLzxR1v5GRPaJuYuk2QcbPBtQs3z7ruiRVO3NjmVOU67cZyuTNq0f7prEDjatuOVXKsFItO4LhtxJorOwdo3IVt0tIpyk508jgXEFeYirCBPPzEu5YZ6nEWllVRudcnAABLjshMowEAAA=="
	miniSolB64 = "H4sIAAAAAAAEAPNyDHIOZmBgYAZiRgYIcLZiYNj4X1cFxo9mXOTxojS3b1IoEIQwMGg68Jf8/rmPM9omUOQj/7KNz1g2s6xyOrUn94rHalte08xvqkZZuyMu7j4X/lTzhArzBwmB7OvtgVFuPmeFlz/86OjAw7LkqrSVAgMA8HLLDXwAAAA="
)

func TestGolden(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, goldenB64)
	f := &Format{}
	pr := f.Probe(bytes.NewReader(data), int64(len(data)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.Files["0"]) != "JARCS" {
		t.Fatalf("content = %q, want %q", sink.Files["0"], "JARCS")
	}
}

func TestAllCodecsAndSolid(t *testing.T) {
	want := map[string]string{
		"A.TXT": strings.Repeat("Hello from goExtract! ", 6),
		"B.TXT": "Tiny",
	}

	cases := []struct {
		name string
		b64  string
	}{
		{"C0_SIXPACK", miniC0B64},
		{"C1_LZHUF", miniC1B64},
		{"C2_JUNRLE", miniC2B64},
		{"C3_JUNRLE2", miniC3B64},
		{"C4_JSW003", miniC4B64},
		{"C5_JSW004A", miniC5B64},
		{"Solid_SIXPACK", miniSolB64},
	}

	f := &Format{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := testutil.DecodeGzipBase64(t, tc.b64)
			pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
			if pr.Confidence != format.ConfidenceExact {
				t.Fatalf("Probe = %+v, want Exact", pr)
			}
			entries, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{})
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if len(entries) != len(want) {
				t.Fatalf("List count = %d, want %d", len(entries), len(want))
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract: %v", err)
			}
			for name, exp := range want {
				if string(sink.Files[name]) != exp {
					t.Errorf("file %q = %q, want %q", name, sink.Files[name], exp)
				}
			}

			// Corrupt last byte and verify JunCRC failure.
			corrupt := append([]byte(nil), raw...)
			corrupt[len(corrupt)-1] ^= 0xFF
			if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
				t.Errorf("expected CRC/decode error on corrupted %s", tc.name)
			}

			// Prefix truncation safety.
			for trunc := 0; trunc < len(raw); trunc++ {
				tr := bytes.NewReader(raw[:trunc])
				_ = f.Probe(tr, int64(trunc))
				_ = f.Extract(tr, int64(trunc), testutil.NewMemorySink(), format.ExtractOptions{})
			}
		})
	}
}
