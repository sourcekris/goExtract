package ain

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	ainGoldenFixtureB64 = "H4sIAFGh0WEAA1MUYgADRgar/UohmkBWvAgDQ1a4jAqLg64P38ZPDSwNL+b8+c94zUVAqOE2x4mMDomVmz/y/girETt38yWLxs9bZUdP8ce8fqD5zlzhfz0APVvWJFAAAAA="
	ainStoreFixtureB64  = "H4sIAAAAAAAEAFMUYQADRoaWXTNjo4CsGcIMDFZhHqk5OfkKaUX5uQqOnn4KJanFJQqJRckZmWWpirxcPpl5qQpGCkWpBamJJakpmAw9Xq5pbiK8DfWMKSlZqctFVMXyEw4wFgjJMIs7b3rMpPDzAu+546wzbHWk3t3Pltq8tUiFe8V/ewAbnJctjQAAAA=="
	ainM1SolidB64       = "H4sIAAAAAAAEAAHvABD/ITEAAAAAAAADAKi6mV2TAAAAOywAAPJWklag3ARgF83+ZcmALUgUFCMa2bCo6as9LW1sK/DvcOkobBqmAagQLz8WC8Ou9IWUAosPF36fMy2cZfNj1jPWbX9oBH/0GNAs6gH333YTdMIYYmXRBJ7UZrrcvAEcPIoeDbTZBKKXr9FpBafb5/pelvsqjTTSSCOd7v8PlFSgnACcgICEhISKAA7S2hXUGtCOQjg+ACx+Ar4ANH6M1dWzxkSAmTrrrHhzd1XTF/M8dO0lWSNvmtJyySBQncwL6k6s1L9ZC+KP+GPHWhgLZ9WZowbRDIr7/wOn+1t47wAAAA=="
	ainM3SolidB64       = "H4sIAAAAAAAEAAGyAE3/IRMAAAAAAAACAEm7mV1uAAAAFR8AAIdXlFaglADsKPaPJQO2bKCIBVPDZ16J2mnAv0M5wklAxGm9yomUAouEmdex0cJZNlmyTni/f9cI3hR4NIvao+f7TcCKJcTKogkc1Wa63ASVXlB0MJDd/x+URgBNAfzRm7yMjAxlYKwUJVKSAQfASXAMXAz181eaACj1uLyjpTKDhBeHHmrNtvVS0gougCJyuyeRH9m3QXXCkv3/Acwv88KyAAAA"
	ainEmptyM2B64       = "H4sIAAAAAAAEAFMUYgADRoYPu2bGqgBZZyUYGDrC5CYwrOhnV2FwOf5f/lrIAp4G8Y4WpZV+qcIxD9QCbvxgqOG0Y7Y/dnadtbrDyetli/g5H+3UUzn2evazi9G61bOYvvxnBwBI75amWgAAAA=="
	ainEmptyM4B64       = "H4sIAAAAAAAEAFMUYQADRoYPu2bGSgBZQuIMDE5h11wahBp+M7osWZOubHBAMGDDQ+YPqj94/kiwlVlxeNk0r3yexfjSOGTb3mcvvocwffnPDgCgjnTCSQAAAA=="
	ainOneByteM2B64     = "H4sIAAAAAAAEAFMUYgADRoYPu2bGqgJZidIMDAphchMYXjjFAEmBuf/+i7k28DSIdpQorXR4E29w1MtkDtvS5AcOK/Ze7xVe8CT7tt2RP55xtxeefvDlVciUtn1tTVP+2wMAT22xnlkAAAA="
)

func TestAINGoldenFixture(t *testing.T) {
	data := testutil.DecodeGzipBase64(t, ainGoldenFixtureB64)
	f := &Format{}

	r := bytes.NewReader(data)
	size := int64(len(data))

	pr := f.Probe(r, size)
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe() = %+v, want ConfidenceExact", pr)
	}

	entries, err := f.List(r, size, format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "0" || entries[0].Size != 3 || entries[0].Method != "AIN /m2" {
		t.Fatalf("List() = %+v, want 1 entry '0' size 3 method 'AIN /m2'", entries)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract() error: %v", err)
	}
	if got := string(sink.Files["0"]); got != "AIN" {
		t.Fatalf("extracted '0' = %q, want %q", got, "AIN")
	}
}

func TestAINMethodsAndEdgeCases(t *testing.T) {
	const (
		wantHello  = "Hello from AIN test archive!\r\nLine 2 repeated repeated repeated.\r\n"
		wantHello2 = "Hello from AIN test archive!\r\nSecond file with shared prefix repeated repeated.\r\n"
	)
	wantNested := strings.Repeat("Nested file inside SUB\\DEEP!\r\n", 40)

	cases := []struct {
		name       string
		b64        string
		wantMethod string
		wantFiles  map[string]string
	}{
		{
			name:       "m4_store",
			b64:        ainStoreFixtureB64,
			wantMethod: "Store",
			wantFiles:  map[string]string{"IN/HELLO.TXT": wantHello},
		},
		{
			name:       "m1_solid_subdirs",
			b64:        ainM1SolidB64,
			wantMethod: "AIN /m1",
			wantFiles: map[string]string{
				"IN/HELLO.TXT":           wantHello,
				"IN/HELLO2.TXT":          wantHello2,
				"IN/SUB/DEEP/NESTED.TXT": wantNested,
			},
		},
		{
			name:       "m3_solid_fast",
			b64:        ainM3SolidB64,
			wantMethod: "AIN /m3",
			wantFiles: map[string]string{
				"IN/HELLO.TXT":  wantHello,
				"IN/HELLO2.TXT": wantHello2,
			},
		},
		{
			name:       "empty_file_m2",
			b64:        ainEmptyM2B64,
			wantMethod: "AIN /m2",
			wantFiles:  map[string]string{"IN/EMPTY.BIN": ""},
		},
		{
			name:       "empty_file_m4",
			b64:        ainEmptyM4B64,
			wantMethod: "Store",
			wantFiles:  map[string]string{"IN/EMPTY.BIN": ""},
		},
		{
			name:       "one_byte_m2",
			b64:        ainOneByteM2B64,
			wantMethod: "AIN /m2",
			wantFiles:  map[string]string{"U2IN/ONE.BIN": "B"},
		},
	}

	f := &Format{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(data)
			size := int64(len(data))

			pr := f.Probe(r, size)
			if pr.Confidence != format.ConfidenceExact || pr.Variant != tc.wantMethod {
				t.Fatalf("Probe() = %+v, want Exact variant %q", pr, tc.wantMethod)
			}

			entries, err := f.List(r, size, format.ExtractOptions{})
			if err != nil {
				t.Fatalf("List() error: %v", err)
			}
			if len(entries) != len(tc.wantFiles) {
				t.Fatalf("List() returned %d entries, want %d", len(entries), len(tc.wantFiles))
			}

			sink := testutil.NewMemorySink()
			if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract() error: %v", err)
			}
			if len(sink.Files) != len(tc.wantFiles) {
				t.Fatalf("Extract() wrote %d files, want %d", len(sink.Files), len(tc.wantFiles))
			}
			for name, want := range tc.wantFiles {
				got, ok := sink.Files[name]
				if !ok {
					t.Errorf("missing file %q", name)
					continue
				}
				if string(got) != want {
					t.Errorf("file %q mismatch: got %d bytes, want %d bytes", name, len(got), len(want))
				}
			}
		})
	}
}

func TestAINZeroFileArchive(t *testing.T) {
	f := &Format{}
	zeroArc := []byte{
		0x21, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0xF0, 0xBA, 0x99, 0x5D, 0x18, 0x00,
		0x00, 0x00, 0x39, 0x04, 0x00, 0x00, 0x7D, 0x56,
		0x1E, 0x90, 0x00, 0xA8, 0x8F, 0x07, 0x24, 0x00,
		0x44, 0xC7, 0xFF, 0x1F,
	}
	if pr := f.Probe(bytes.NewReader(zeroArc), int64(len(zeroArc))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(zeroArc) = %+v, want Exact", pr)
	}
	entries, err := f.List(bytes.NewReader(zeroArc), int64(len(zeroArc)), format.ExtractOptions{})
	if err != nil || len(entries) != 0 {
		t.Fatalf("List(zeroArc) = (%v, %v), want empty slice nil err", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(zeroArc), int64(len(zeroArc)), sink, format.ExtractOptions{}); err != nil || len(sink.Files) != 0 {
		t.Fatalf("Extract(zeroArc) = %v (files=%d), want nil and 0 files", err, len(sink.Files))
	}
}

func TestAINChecksumAndErrorHandling(t *testing.T) {
	base := testutil.DecodeGzipBase64(t, ainGoldenFixtureB64)
	f := &Format{}

	t.Run("bad_header_checksum", func(t *testing.T) {
		corrupt := append([]byte(nil), base...)
		corrupt[22] ^= 0x01
		if pr := f.Probe(bytes.NewReader(corrupt), int64(len(corrupt))); pr.Confidence != format.ConfidenceNone {
			t.Fatalf("Probe matched bad header checksum: %+v", pr)
		}
		if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
			t.Fatalf("expected error for bad header checksum")
		}
	})

	t.Run("bad_member_index_checksum", func(t *testing.T) {
		corrupt := append([]byte(nil), base...)
		corrupt[len(corrupt)-1] ^= 0xFF
		if pr := f.Probe(bytes.NewReader(corrupt), int64(len(corrupt))); pr.Confidence != format.ConfidenceNone {
			t.Fatalf("Probe matched bad member index checksum: %+v", pr)
		}
		if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
			t.Fatalf("expected error for bad member index checksum")
		}
	})

	t.Run("bad_data_block_checksum", func(t *testing.T) {
		corrupt := append([]byte(nil), base...)
		corrupt[24] ^= 0x01
		if pr := f.Probe(bytes.NewReader(corrupt), int64(len(corrupt))); pr.Confidence != format.ConfidenceExact {
			t.Fatalf("Probe = %+v, want Exact before data block verification", pr)
		}
		err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{})
		if err == nil || !strings.Contains(err.Error(), "checksum") {
			t.Fatalf("Extract error = %v, want block checksum error", err)
		}
	})

	t.Run("encrypted_archive_rejected", func(t *testing.T) {
		enc := append([]byte(nil), base...)
		enc[3] = ainFlagEncrypted
		binary.LittleEndian.PutUint16(enc[22:24], sum16Bytes(enc[:22])^ainHeaderXOR)
		if pr := f.Probe(bytes.NewReader(enc), int64(len(enc))); pr.Confidence != format.ConfidenceExact {
			t.Fatalf("Probe(encrypted) = %+v, want Exact", pr)
		}
		err := f.Extract(bytes.NewReader(enc), int64(len(enc)), testutil.NewMemorySink(), format.ExtractOptions{})
		if err == nil || !strings.Contains(err.Error(), "encrypted") {
			t.Fatalf("Extract(encrypted) = %v, want encrypted error", err)
		}
	})

	t.Run("multivolume_archive_rejected", func(t *testing.T) {
		mv := append([]byte(nil), base...)
		mv[3] = ainFlagNextVol
		binary.LittleEndian.PutUint16(mv[22:24], sum16Bytes(mv[:22])^ainHeaderXOR)
		err := f.Extract(bytes.NewReader(mv), int64(len(mv)), testutil.NewMemorySink(), format.ExtractOptions{})
		if err == nil || !strings.Contains(err.Error(), "multi-volume") {
			t.Fatalf("Extract(multivolume) = %v, want multi-volume error", err)
		}
	})

	t.Run("truncation_safety", func(t *testing.T) {
		for _, b64 := range []string{ainGoldenFixtureB64, ainM1SolidB64, ainStoreFixtureB64} {
			raw := testutil.DecodeGzipBase64(t, b64)
			for n := 0; n < len(raw); n++ {
				tr := bytes.NewReader(raw[:n])
				_ = f.Probe(tr, int64(n))
				_, _ = f.List(tr, int64(n), format.ExtractOptions{})
				_ = f.Extract(tr, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
			}
		}
	})
}
