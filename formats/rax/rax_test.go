package rax

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	raxGoldenB64 = "H4sIAAAAAAAEAAv1cXXiYgCClEcMzAyM0l0tGiHMQK4SEPu1rJYxAHEYC5sYOhgZGP8DAL+kWEkuAAAA"
	raxM0B64     = "H4sIAAAAAAAEAAv1cXXiYgCClEcMzAzsen4ss2JPALlaQDzDdrdGYmKiXklFCTMDIwNjYWHCAQYQ4z8Ad7s8zjYAAAA="
	raxM1B64     = "H4sIAAAAAAAEAAv1cXXiYgCClEcMzAzsm/xYZsUqmDIw5DAxMMzbqvo5KTNdr6Si5AbjaQYmU4b5E7i+M9zLYnBISgOCCQz7GzYyTABq5pw5AwhndhyY2QmkJvxl+A8BbA1sAgycDHcMBBjiFRyYHN69efte/nCDoYXtvqodtn9q9+622T/PVt7uz75/tmfk4+zi4x9v5+fPvy7fZzh/X/v+ed+/l/Mfbs/hubx5e+z8x//+l305U8nWfsJZzmhCIs+XFe22KYrNku8a+GtOfPrKJSNSofkh+MHyA/6N85hsWCu4forMZwpW4HrSWDPB/5OmHetyB5ETTD8V5j8LruHyP6g5g/Vzgt2Z5UBVTcEGXM8O1izw/wJS1SBygemXw/wXwbVc/oyaC1i/LLC7svwXSFUA1yvH2hX+X0GqFohcYfqdMP8NSFWj5gbWbwfsbiz/DbIxgevdwdod/t9Bqh6I3Gn6XTD/HUjVQc0DrD8Y7B8s/wNS1cD1gbHugP8PTXvW5QoiT5r+TJj/KbiOy99R8wTrTwX758uXr+tver3xzcpXVXLV83atO75x+crXVW+qX+2SOz5v+TrWjYEWgR+ww+R/Vff678izDka4ooThAyMD438AFYWFQ3gCAAA="
	raxM7B64     = "H4sIAAAAAAAEAAv1cXXiYgCClEcMzAzsuX4ss2IVTBkYQpkYGOZtVf2clJmuV1JRcoHxFAOTMcP8CVzfGe5lMTg0haWlpU1g2N+wkWECUDPnzOkzZ8yc2X5hZueMmRP+MvyHALUGDgE2hjcKCgzxAu/evnyfPr1hgqXtvioj2x+/q79X1tlU/7P69Pvr99R/Hz/9/SW5/2/ph5LPpxWfLH//d/3pv9fvTn/Yk3r9y4/c/8/3/t8n6xzk3ORxoKVyQXuVR3uLx4aW6gPtNR4/f/Lx8c1Dh4zzH1yusfJnf9kg+4HZ7sDyHyXz+S4zWj04XHNmeY3V8sNWZ1BZtVbLma0uMNdewGA5114BsZytrmCwmq1uNNfewGAdrr0DYh22uoPKqgOZ94C57gEGy7nuCYjlbPUEmfV8+Zfzyh/cH/QfkG+0Y6ph+cHxQfCB8gH3xn4meRY7jhrBH4NZ9tIeBhtGBsb/AGQ3nYxhAgAA"
)

func TestRAXGoldenAndModes(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, raxGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(golden) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "RAX" {
		t.Fatalf("golden '0' = %q, want RAX", string(sink.Files["0"]))
	}

	cases := []struct {
		name string
		b64  string
		file string
		sha  string
	}{
		{"store_m0", raxM0B64, "aaa.txt", "70d3bf8b"},
		{"fixed_m1", raxM1B64, "big.txt", "def68033"},
		{"dynamic_m7", raxM7B64, "big.txt", "def68033"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(raw)
			if pr := f.Probe(r, int64(len(raw))); pr.Confidence != format.ConfidenceExact {
				t.Fatalf("Probe = %+v, want Exact", pr)
			}
			entries, err := f.List(r, int64(len(raw)), format.ExtractOptions{})
			if err != nil || len(entries) != 1 {
				t.Fatalf("List = (%d, %v), want 1", len(entries), err)
			}
			ms := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(raw)), ms, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract error: %v", err)
			}
			h := sha256.Sum256(ms.Files[tc.file])
			if hex.EncodeToString(h[:4]) != tc.sha {
				t.Errorf("file %q sha256 = %s, want %s", tc.file, hex.EncodeToString(h[:4]), tc.sha)
			}
		})
	}
}

func TestRAXCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, raxM7B64)

	corrupt := append([]byte(nil), data...)
	corrupt[45] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on corrupted payload")
	}

	gData := testutil.DecodeGzipBase64(t, raxGoldenB64)
	for n := 0; n < len(gData); n++ {
		r := bytes.NewReader(gData[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
