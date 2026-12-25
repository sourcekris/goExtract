package esp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	goldenB64  = "H4sIAHs11GEC/wE7AMT/RVNQPhYAGwAAAJtfbQt2lZVxonhgS5agkbREn18FSZdmeHsn8Wb7TmOpR45vbgruvvr5QMDFpkCblkTf5omoOwAAAA=="
	miniEspB64 = "H4sIAAAAAAAEAAGUAGv/RVNQPhYATwAAAJMvyRdHBW8EXu0EYW3jTYz1vLQ9Pk+X1pObaWLXhapPnfMc8GABDFHRI+0GSheJvHmOnHg1/o7n2zwuBT2P+f5m75m0QJE9yUZH+CTuFDGc1QPYqS1xXimnRUFBT7nS2UbXjedNo5Yp7pFcmBzbBOSMyR7nEr1vvwzN9+TojLmvKU7qMo4RO5i0QPSb4A2UAAAA"
	miniM4B64  = "H4sIAAAAAAAEAHMNDrATY5nEwMAQkplX6ZGak5OvkFaUn6uQnu9aUVKUmFyiqEBf0Ym2LyPdq+PnirzcrMFiwd09nzHB3D3tsa+k/C/vdSnhAeGRh3lt+9wmLFAWEQ70z2HoeZglcLB3mg8A/ctdssoAAAA="
	miniEncB64 = "H4sIAAAAAAAEAAFCAL3/RVNQPhdAHgAAAFduontPCOpDsWZ6dAVKYrXathV6lQ5qem36s9TdEMVsZXbgdIhf2DXN2MV0xi5vvO7Uv0ATvhV8x/iNLEIAAAA="
	espRepB64  = "H4sIAAAAAAAEAAGnAFj/RVNQPhYAagAAANUx6ddBmcaRHMnzb065umtMPEIY4NoZ3PeLKshD8ONUHllB5YGb49YOyERocCpLbW1rbBq/hhR0qK4aFCAUKBIL/EgXzXvcvgL787PVEFqjfmx2lSNFSYUrimPm6oKWSFE86UfH4K28TdAW10VG6InmCW0/VfxCq0n1CX2UWUnJ4BWV0oBFu87tpJ4gTP1LncpcwhIWlX/dw7KUtEb9cjOVpwAAAA=="
	espMMB64   = "H4sIAAAAAAAEAAFYAKf/RVNQPhYIIAAAAF1dIUuv/Vhqb+dTC015Ijv3J3qOuGZRLMlAxzA15FejByNyc86/FoE5rdvuAFlnsHrUgwHLed/c3qGqwEauurSrKBohfdwlTthDaY6WTPZirQRYAAAA"
	espMM2B64  = "H4sIAAAAAAAEAAFgAJ//RVNQPhkILQAAAF1dIUtPeSDrECdHfwbpadtV5llbT1uI7Prv/ItFVcwuvoZqkS19R8cwxRxPwHQRyrv9dU1mo0L7NbJLAiclM6Zb0OAd0qwwoMfxvSBCMF3cuAvnqYZmBFmlk2AAAAA="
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
	if string(sink.Files["0"]) != "ESP" {
		t.Fatalf("content = %q, want %q", sink.Files["0"], "ESP")
	}
}

func makeMMBytes(n int) string {
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		b[i] = byte((i*7 + (i%3)*53) & 0xFF)
	}
	return string(b)
}

func TestModesFiltersAndEdgeCases(t *testing.T) {
	wantA := strings.Repeat("Hello from goExtract! ", 6)
	wantB := "Tiny"
	wantC := strings.Repeat("Nested subdir content 12345! ", 4)
	repPfx := strings.Repeat("SHARED-PREFIX-FOR-ESP-REP-TEST-0123456789\r\n", 10)
	mmFiles := map[string]string{
		"P300.BIN": makeMMBytes(300),
		"P301.BIN": makeMMBytes(301),
		"P302.BIN": makeMMBytes(302),
	}

	cases := []struct {
		name      string
		b64       string
		wantFiles map[string]string
	}{
		{
			name: "M0_subdirs",
			b64:  miniEspB64,
			wantFiles: map[string]string{
				"A.TXT":     wantA,
				"B.TXT":     wantB,
				"Z.BIN":     "",
				"SUB/C.TXT": wantC,
			},
		},
		{
			name: "M4_store",
			b64:  miniM4B64,
			wantFiles: map[string]string{
				"A.TXT": wantA,
				"B.TXT": wantB,
				"Z.BIN": "",
			},
		},
		{
			name: "REP_prefix_dedup",
			b64:  espRepB64,
			wantFiles: map[string]string{
				"R1.TXT": repPfx + "TAIL-ONE-ALPHA\r\n",
				"R2.TXT": repPfx + "TAIL-TWO-BETA-LONGER\r\n",
				"R3.TXT": repPfx[:200] + "SHORT-SHARED-PREFIX-THREE\r\n",
			},
		},
		{
			name:      "MM_delta1",
			b64:       espMMB64,
			wantFiles: mmFiles,
		},
		{
			name:      "MM2_rgb_delta3",
			b64:       espMM2B64,
			wantFiles: mmFiles,
		},
	}

	f := &Format{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := testutil.DecodeGzipBase64(t, tc.b64)
			pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
			if pr.Confidence != format.ConfidenceExact {
				t.Fatalf("Probe = %+v, want Exact", pr)
			}
			if _, err := f.List(bytes.NewReader(raw), int64(len(raw)), format.ExtractOptions{}); err != nil {
				t.Fatalf("List: %v", err)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract: %v", err)
			}
			gotFiles := map[string][]byte{}
			for _, e := range sink.Order {
				if !e.IsDir {
					gotFiles[e.Name] = sink.Files[e.Name]
				}
			}
			if len(gotFiles) != len(tc.wantFiles) {
				t.Fatalf("extracted %d files, want %d", len(gotFiles), len(tc.wantFiles))
			}
			for name, exp := range tc.wantFiles {
				if string(gotFiles[name]) != exp {
					t.Errorf("file %q mismatch (got %d B, want %d B)", name, len(gotFiles[name]), len(exp))
				}
			}

			// Prefix truncation safety.
			for trunc := 0; trunc < len(raw); trunc++ {
				tr := bytes.NewReader(raw[:trunc])
				_ = f.Probe(tr, int64(trunc))
				_ = f.Extract(tr, int64(trunc), testutil.NewMemorySink(), format.ExtractOptions{})
			}
		})
	}

	t.Run("encrypted_rejected", func(t *testing.T) {
		raw := testutil.DecodeGzipBase64(t, miniEncB64)
		pr := f.Probe(bytes.NewReader(raw), int64(len(raw)))
		if pr.Confidence != format.ConfidenceExact || !strings.Contains(pr.Variant, "encrypted") {
			t.Fatalf("Probe encrypted = %+v, want Exact with encrypted variant", pr)
		}
		err := f.Extract(bytes.NewReader(raw), int64(len(raw)), testutil.NewMemorySink(), format.ExtractOptions{})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "encrypt") {
			t.Fatalf("expected encrypted error, got %v", err)
		}
	})
}
