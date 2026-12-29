package uha

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	uhaGoldenB64 = "H4sIAHv/HGUC/wFKALX/VUhBBuJIsK//CSshL0NTaH+Qs9DvETNYfKjTCC9gnMj/wzQ8Au/6ABPmCcoUWQAzVwwVcdZCldmUg1lxlRnjr8cpbqY8CUYVA+oqivCVSgAAAA=="
	uhaM0B64     = "H4sIAAAAAAAA/wr1cGTTui95tX/G4s37rz74wa/rkFC/+PALQYvk3v0f7CP6S9h119R3hGSkKhSWZiZnKyQV5ZfnKaTlVyhkleYWFCvkl6UWKZRkpCrkJFZVKqTkpysYGBoZm5iamVtYKvJyjWoc4RodhwmIiIxiiDolN+O8RaFLz4eWwmuO+57klDc3zrYy4Xrv2XuZIeWj8ITO+a5ZLJfEC31kkzgDp01cvZtx9V3mU6JslUevTgxRXpaqv+MSIAAA//+rql40cQMAAA=="
	uhaRLEB64    = "H4sIAAAAAAAA/wr1cGR78FL58dFzN55+ZZbSc5Wrnrb16k+56LyZt7+qufYddbLVXbP1UEhGqkJhaWZytkJSUX55nkJafoVCVmluQbFCfllqkUJJRqpCTmJVpUJKfrqCgaGRsYmpmbmFpSIv16jGEa7x3QnHiMgohqhTcjPOWxS69HxoKbzmuO9JTnlz42wrE673nr2XGVI+Ck/onO+axXJJvNBHNokzcNrE1bsZV99lPiXKVnn06sQQ5WWp+jsuAQIAAP//usfPX6wCAAA="
	uhaLZ78B64   = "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"
	uhaLZPB64    = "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"
	uhaM1B64     = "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"
	uhaM3B64     = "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"
	uhaEncB64    = "H4sIAAAAAAAA/wDoABf/VUhBBqdEuXUpOXtRX0qBmK+K4wAfQWOI2tgDXF+QzPgv4tm+7R9kPJk7mOSR9PAsG58h2Q6E5MBuj3aeguQiAMd8Q6KS4fIryCl+RYyuy6J6FQ6GKgJQMArqZ+ICCLHYE8QtKeMzbA+ATQZfdjzggBmkm2Q0N4bX+iF7gFvQ06/42hBug3T2Ah6Ie1bJew+cgGXXasEG2+wJmERdNGOcDymqI11so1E3EnnQo62LQMAEsURxu+52+2obp5LZkFjK3UxhddVwK1V3Iy+ZelhPhNSHtCeZEvNL2DwQiF7Q3kMf4xFeUIAxLQEAAP//Ro3luOgAAAA="
	uhaPPMB64    = "H4sIAAAAAAAA/wA1Ccr2VUhBBhEx6yt9h4yarZyR5v2uOU5tirHW2iZRWq3eM0Z96vkwgG1RAIPSH+6lPL6AELVuhYKh1m2yOaXVrcBEZal3fqQyWWNDRQV7jBmg0A+BzK3FPv+SETF5oU7eogt92pcUYWZkH3KMZiPEk0yqhPIxZwgakFgpeMB/7L9Xx7wW0tooFXqPzObyZXPOmchsLXBb0Ri5Vfz2SmabPGZVzioYy7JJufPVG5+rCz0VydrMqmWhnrHBbKWGzxd4Vn0puqO0+6TTY2QXe/e59MJzdKQDeqdIkZNLC2PLuqRA9Xq8ajWGsnw6NklfgTHb6AiGCQGtSPLjKrSE/WxoW9zN7bODBrubpAp1tmhX5uUrSeLarf2mSpfJL/QeRm6JqUZqgqgWT14vuWUuzhaUTd7hLmF/IH4bwOkOvTFV4ktWrHfrgYKDZipO7txgZSeW1oH9pyuXjwbdrkKvuegITSvoGGtv9y+9UYkqgCrTwNcquJlqBLDwI/ScOYB49256epi3sCxNAcws9Pq3t+bewrX6L+0nRdZO9horJzTHKExpJdekjEng2MfuWgtrzRB53tOoZustjMSbfq6j8fg0SbKcV2HC369DVanfjayG0QGdstWcreme2ieYijFrdigkvCdtFlCJSR4NUlY+NdP4fmmJR2vl+I6HbShR7RJ2vK3TR73lONkYLMBz5UxOjMjIu0PcuwpMix/9uhrsRnEThRqL9MM5y4gxtM97JaPYedC8JUf9q/CXZ+wu52mMbb4AgdhbColfQjGm/+4zWyqd6KRelIm8/8eQ+tydoBT7BA0/2s25RSSv7X4z1v9p0gJqg6i5GQKuzRcxXTnUlZ4OpLjyr4rame8JRWLTrYyJrnXzuTbgCwCukuX6hKuoFfqU7lWNLDadzqDaIsaeA+OSDHr8t3llaWghYDneAlkZbIig+wX1xC+8JoLAuIpdwaH0ERPqX+t4LNmF4vv8t3ZECwmxDmIysddMGG7Nk/OFCvVRobV0nhLn+5If4PH3wqhiqY++Ba+k3zmkBTK0Nh/IxwWOTIw8NblX5eULs3IyvCxQ+SiE7tdAVjacEwYrOT2ADgAQAx0FLJvN6Fuuq3I1TlC8jWIfwHC+DQtv4Xs5cRLmo5Lb6ccY2jIOcTL78V7n08PTJ4Md5njs8axZukNrdoh9bMInehPIazsWEhPo4JUV1wWJQNRKnWvaPOqRhp3qLNe5T5M8aiVYm4ctTnNHizWQNXo0Z6hzVCQPix78iZEXgUbGWOCZqOruFvvkOvGbRycLMeJB7tKmniRQyG6IOnLK57Y3iTTmL7AS7zXfIjLrUTGXo5gg2J51Y6XT1A4woZ/DHEwdpooUFfgK1SqCd2eiZDSx2Q8OvzWyP5GObIfuvioTJX8K07U6LE73iJ38vD0x/DdffIfEgGmbaVMEIPGQDGmXqM3nR5GZ4LzeKZfyhAhmLyofZBrdl8oyHLbrtqtFWzUzzZ2Gb8b1LD/CwQsBJh+eY3uLms8fFVjK2k+mDDCZdvYO+B1GSygKcAmaqLCxTK0IaXBDgGiN93pYI4mbw5AOmEJm1W6BJUesCjXq25DQbtYdg8YhMbiMeefbRU3XaOmmIHcH6qmtf+eag7XJSCYU0aiUXQEUg7OStMzCGM4dL+BuDTU87jD9p44Ih9doEZU2u/o6p3vk+LSePT+tWro35sLOHuCDbsjie1J6O4VI2Is1DqkcqVedW1j4lflJk7DVMpUNInC5fvd6wfdmFyIgW5rQpMrSM0OnTNxRAyPZ1WdROxxSmgO+mzJ0jX1eJuD/gfVvo1Psa1aPHpssfEBdF8cFoENdk3P9fjt5ypSZCR4jyb3zMBxkhzfvcpqkb7bzRCie9UzXpSHQgsjS5YmcuhTLt/3hmr+2vQPgnYI9486Smlv+zx4uaFyUHOq0Ftv/o+AlCDZbNeKUHD/4N72PgnMerzk9+h/WXCIfKa3Seln2Shyj3VcpjaicjRc/AoEOkGxQwROxSSfz/iCufpHVcbXRL+D9UP5MjvaKee+Vy34NyTpiPK1JZme8Nl4EDT+YhJwU1wIP8w1zReW/6An/5EXD5/tbtc/5AUuW6VQytUv7Il+jVyZf1xpF4Kvh3WHp1q2Rltl97Z9JLnEYlMGFFVlo9SuN8wOWkH+65g5p093XCaxNOt7I8rv4fwwx4VgqKoyU4/yp/hfCtF5f37QnAJRLKc+gcZDzcDAniw649c4HPUHsAyaYqRcEITIHrpdiqk8FsXv8ga11Fl8Tl/wsApMYFxR55YT0ZOMD/cghu6QMd11vIvqNvQU+4IGwID2t4eL5vnOosDMRv8NahG4ELtmRyvF5SGBaeBgGWt8AWQ/s00zITGD+qx4EdBC3YnbNjzWgYwcpIw7rCNNRPmtfy9JbFZtubfmwk6kMI8RtRj8/kMtcYqGGDm9wtK4LBGl7d3g0/tIyvpTqQh0/aI8JfxKr/uEHw/3rq7qv29oJxsU9NE/XFMpm2VeKiW3wXJhaWI5VbtA6qS8KmVWy3X/UOT0m/EiqTfvWJElQwNUlASTFCN+8wzxT3XVnLWn7XA8h4Cc7EtCxV28+OLF6ezquYvPzobQbs7iQoFSnx/SYag0nIVESmdzwzo7mPXHw6Jhd+khTbYsH+jlS8V/1b5qN6FHFLPwc3DE7QaLehHDEdjZXLSSYoDpp8bYYB+fctCRT5IE319hclCm7YtF7VntsSVi8x4rlYPMeMKsCeJySLjXG6ZWT5ntv6LXwMHli53FHJ8dOgiU51y6yBlVRLCyQEqcKq5zSKskXaqSTrZXtvVyb2te0ZID9eKRFLYkUx3qYD1nJIZcQphJHhH3omYugEKhsir6mNf5bLfSzRsMo2zRyvchWB8LmACEuQY5wVNYdds7VQ/8bLzWP9Udiqe65ihFbshpzs4VgBElnNZKX/NWsGRFIey5i14NnDmPjpgJfW5VECKXGod2U148Hj4ZGkqWIn6WB5RqbVC7k51puaX6dKam03HdEQcUXdcybXx+4iKffOwWTF6cdCFYA72NkSnF+CP4xSWLR1g2Xe3HWQbgO6YWoqSMbD1MxECEonvUFuDXO9k29UDr+xeqcgBEORHFMHWIS7MPO5kjFEH2tT+WHiaob+fnKWHt10I62crVkDTgBAAD///xwBns1CQAA"
)

func TestUHAAllSupportedMethods(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, uhaGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "UHARC 0.6b (ALZ)" {
		t.Fatalf("Probe(golden) = %+v, want Exact UHARC 0.6b (ALZ)", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "UHA" {
		t.Fatalf("golden '0' = %q, want UHA", string(sink.Files["0"]))
	}

	want3 := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"HELLO.TXT": "abfb20ce",
		"TINY.TXT":  "ade09975",
	}
	want4 := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"BIG.TXT":   "def68033",
		"HELLO.TXT": "abfb20ce",
		"RAND.BIN":  "3b6b6de4",
	}

	for _, tc := range []struct {
		name        string
		b64         string
		wantVariant string
		want        map[string]string
	}{
		{"Store_M0", uhaM0B64, "UHARC 0.6b (Store)", want3},
		{"RLE", uhaRLEB64, "UHARC 0.6b (RLE)", want3},
		{"LZ78_MW", uhaLZ78B64, "UHARC 0.6b (LZ78)", want4},
		{"LZP_MZ", uhaLZPB64, "UHARC 0.6b (LZP)", want4},
		{"ALZ_M1", uhaM1B64, "UHARC 0.6b (ALZ)", want4},
		{"ALZ_M3", uhaM3B64, "UHARC 0.6b (ALZ)", want4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(data)
			if pr := f.Probe(r, int64(len(data))); pr.Confidence != format.ConfidenceExact || pr.Variant != tc.wantVariant {
				t.Fatalf("Probe = %+v, want Exact %s", pr, tc.wantVariant)
			}
			entries, err := f.List(r, int64(len(data)), format.ExtractOptions{})
			if err != nil || len(entries) != len(tc.want) {
				t.Fatalf("List = (%d entries, %v), want %d", len(entries), err, len(tc.want))
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract error: %v", err)
			}
			for name, want := range tc.want {
				got, ok := sink.Files[name]
				if !ok {
					t.Fatalf("missing extracted file %q", name)
				}
				h := sha256.Sum256(got)
				if hex.EncodeToString(h[:4]) != want {
					t.Errorf("file %q sha256 = %s, want %s", name, hex.EncodeToString(h[:4]), want)
				}
			}
		})
	}
}

func TestUHAEncryptedPPMAndCorruption(t *testing.T) {
	f := &Format{}

	// Encrypted UHARC archive: heuristic probe + explicit encrypted error.
	encData := testutil.DecodeGzipBase64(t, uhaEncB64)
	er := bytes.NewReader(encData)
	if pr := f.Probe(er, int64(len(encData))); pr.Confidence != format.ConfidenceHeuristic {
		t.Fatalf("Probe(encrypted) = %+v, want ConfidenceHeuristic", pr)
	}
	if err := f.Extract(er, int64(len(encData)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("Extract(encrypted) err = %v, want encrypted error", err)
	}

	// Non-default PPM (-mx) archive: exact probe + explicit unsupported error.
	ppmData := testutil.DecodeGzipBase64(t, uhaPPMB64)
	pr := bytes.NewReader(ppmData)
	if res := f.Probe(pr, int64(len(ppmData))); res.Confidence != format.ConfidenceExact || res.Variant != "UHARC 0.6b (PPM)" {
		t.Fatalf("Probe(PPM) = %+v, want Exact UHARC 0.6b (PPM)", res)
	}
	if err := f.Extract(pr, int64(len(ppmData)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil || !strings.Contains(err.Error(), "PPM") {
		t.Fatalf("Extract(PPM) err = %v, want PPM unsupported error", err)
	}

	// Corrupt stored payload -> CRC-32 mismatch.
	m0 := testutil.DecodeGzipBase64(t, uhaM0B64)
	corrupt := append([]byte(nil), m0...)
	corrupt[40] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC-32 error on corrupted payload")
	}

	gData := testutil.DecodeGzipBase64(t, uhaGoldenB64)
	for n := 0; n < len(gData); n++ {
		r := bytes.NewReader(gData[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

// encodeUHA02LZWLiterals encodes data as valid UHARC 0.2 LSB-first LZW literal codes.
func encodeUHA02LZWLiterals(data []byte, method byte) []byte {
	if len(data) == 0 {
		return nil
	}
	maxBits := uint(method) + 8
	maxCode := (uint32(1) << maxBits) - 1
	var out []byte
	var bitbuf uint64
	var bitcnt uint
	writeBits := func(v uint32, n uint) {
		bitbuf |= uint64(v) << bitcnt
		bitcnt += n
		for bitcnt >= 8 {
			out = append(out, byte(bitbuf))
			bitbuf >>= 8
			bitcnt -= 8
		}
	}
	putCode := func(code uint32, w1 uint, ncode, var2 uint32) {
		var thresh uint32
		if var2 < ncode {
			thresh = ncode - var2
		}
		if code+1 < thresh {
			writeBits(code, w1)
			return
		}
		half := uint32(1) << w1
		if code < half {
			writeBits(code, w1)
			writeBits(0, 1)
		} else {
			writeBits((ncode-1)-code, w1)
			writeBits(1, 1)
		}
	}

	bits := uint(9)
	ncode := uint32(1) << bits
	w1 := bits - 1
	nextFree := uint32(0x102)
	var2 := uint32(0x102)

	putCode(uint32(data[0]), w1, ncode, var2)
	var2++
	for i := 1; i < len(data); i++ {
		putCode(uint32(data[i]), w1, ncode, var2)
		nextFree++
		if nextFree == ncode && bits < maxBits {
			ncode <<= 1
			bits++
			w1 = bits - 1
		}
		if var2 <= maxCode {
			var2++
		}
	}
	if bitcnt > 0 {
		out = append(out, byte(bitbuf))
	}
	return out
}

func buildUHA02Archive(t *testing.T, method byte, dirs []string, files []struct {
	dirIdx uint16
	name   string
	data   []byte
}, solidStream []byte) []byte {
	t.Helper()
	fc := len(files)
	tab0 := make([]byte, 4*fc)
	var tab1 bytes.Buffer
	for _, d := range dirs {
		tab1.WriteByte(byte(len(d)))
		tab1.WriteString(d)
	}
	for _, f := range files {
		tab1.WriteByte(byte(len(f.name)))
		tab1.WriteString(f.name)
	}
	tab1Raw := tab1.Bytes()
	tab2 := make([]byte, 4*fc)
	tab3 := make([]byte, 7*fc)
	var prev uint32
	var total uint32
	for i, f := range files {
		sz := uint32(len(f.data))
		total += sz
		binary.LittleEndian.PutUint32(tab0[4*i:4*i+4], crc32.ChecksumIEEE(f.data))
		delta := prev - sz
		prev = sz
		binary.LittleEndian.PutUint32(tab3[4*i:4*i+4], delta)
		tab3[4*fc+i] = byte(f.dirIdx & 0xFF)
		tab3[5*fc+i] = byte(f.dirIdx >> 8)
		tab3[6*fc+i] = 0x20
	}

	c := crc32.Update(0, crc32.IEEETable, tab0)
	c = crc32.Update(c, crc32.IEEETable, tab1Raw)
	c = crc32.Update(c, crc32.IEEETable, tab2)
	c = crc32.Update(c, crc32.IEEETable, tab3)

	enc0 := append([]byte(nil), tab0...)
	uha02Descramble(enc0) // XOR cipher is symmetric
	enc1 := encodeUHA02LZWLiterals(tab1Raw, 7)
	uha02Descramble(enc1)
	enc2 := encodeUHA02LZWLiterals(tab2, 2)
	uha02Descramble(enc2)
	enc3 := encodeUHA02LZWLiterals(tab3, 7)
	uha02Descramble(enc3)

	var dec [uhaHdrLenV2]byte
	copy(dec[0:4], []byte{'U', 'H', 'A', 2})
	dec[9] = method
	binary.LittleEndian.PutUint16(dec[10:12], uint16(len(dirs)))
	binary.LittleEndian.PutUint32(dec[12:16], uint32(fc))
	binary.LittleEndian.PutUint32(dec[16:20], total)
	binary.LittleEndian.PutUint32(dec[20:24], uint32(len(solidStream)))
	binary.LittleEndian.PutUint32(dec[24:28], uint32(len(tab1Raw)))
	binary.LittleEndian.PutUint32(dec[28:32], uint32(len(enc1)))
	binary.LittleEndian.PutUint32(dec[32:36], uint32(len(enc2)))
	binary.LittleEndian.PutUint32(dec[36:40], uint32(len(enc3)))
	binary.LittleEndian.PutUint32(dec[40:44], c)
	hdrCRC := crc32.ChecksumIEEE(dec[4:44])
	binary.LittleEndian.PutUint32(dec[44:48], hdrCRC)

	var rawHdr [uhaHdrLenV2]byte
	copy(rawHdr[:], dec[:])
	key := rawHdr[44]
	for i := 0; i < 40; i++ {
		rawHdr[4+i] = dec[4+i] ^ byte(uint32(key)+uint32(i*i))
	}

	var arc bytes.Buffer
	arc.Write(rawHdr[:])
	arc.Write(solidStream)
	arc.Write(enc0)
	arc.Write(enc1)
	arc.Write(enc2)
	arc.Write(enc3)
	return arc.Bytes()
}

func TestUHA02SyntheticAndFilters(t *testing.T) {
	f := &Format{}
	files := []struct {
		dirIdx uint16
		name   string
		data   []byte
	}{
		{0, "HELLO.TXT", []byte("Hello from UHARC 0.2!")},
		{1, "NESTED.BIN", []byte("0123456789ABCDEF")},
	}
	solidRaw := append(append([]byte(nil), files[0].data...), files[1].data...)

	for _, tc := range []struct {
		name        string
		method      byte
		stream      []byte
		wantVariant string
	}{
		{"Store", 0, solidRaw, "UHARC 0.2 (Store)"},
		{"LZW_M2", 2, encodeUHA02LZWLiterals(solidRaw, 2), "UHARC 0.2 (LZW)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arc := buildUHA02Archive(t, tc.method, []string{"", `SUB\DIR`}, files, tc.stream)
			r := bytes.NewReader(arc)
			if pr := f.Probe(r, int64(len(arc))); pr.Confidence != format.ConfidenceExact || pr.Variant != tc.wantVariant {
				t.Fatalf("Probe = %+v, want Exact %s", pr, tc.wantVariant)
			}
			entries, err := f.List(r, int64(len(arc)), format.ExtractOptions{})
			if err != nil || len(entries) != 2 {
				t.Fatalf("List = (%d, %v), want 2 entries", len(entries), err)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract failed: %v", err)
			}
			if !bytes.Equal(sink.Files["HELLO.TXT"], files[0].data) {
				t.Fatalf("HELLO.TXT = %q, want %q", sink.Files["HELLO.TXT"], files[0].data)
			}
			if !bytes.Equal(sink.Files["SUB/DIR/NESTED.BIN"], files[1].data) {
				t.Fatalf("SUB/DIR/NESTED.BIN = %q, want %q", sink.Files["SUB/DIR/NESTED.BIN"], files[1].data)
			}
			// Truncation safety check.
			for n := 0; n < len(arc); n += 7 {
				tr := bytes.NewReader(arc[:n])
				_ = f.Probe(tr, int64(n))
				_, _ = f.List(tr, int64(n), format.ExtractOptions{})
				_ = f.Extract(tr, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
			}
		})
	}

	// Verify uha02Unfilter transforms E8/E9 targets on MZ executables >= 0x400 bytes
	// and leaves non-MZ buffers untouched.
	mz := make([]byte, 0x500)
	mz[0], mz[1] = 'M', 'Z'
	mz[0x100] = 0xE8
	binary.LittleEndian.PutUint32(mz[0x101:0x105], 0x200) // abs target 0x200 -> rel 0x200 - 0x100 = 0x100
	uha02Unfilter(mz)
	if got := binary.LittleEndian.Uint32(mz[0x101:0x105]); got != 0x100 {
		t.Fatalf("uha02Unfilter E8 target = 0x%X, want 0x100", got)
	}
	nonMZ := make([]byte, 0x500)
	nonMZ[0x100] = 0xE8
	binary.LittleEndian.PutUint32(nonMZ[0x101:0x105], 0x200)
	uha02Unfilter(nonMZ)
	if got := binary.LittleEndian.Uint32(nonMZ[0x101:0x105]); got != 0x200 {
		t.Fatalf("uha02Unfilter modified non-MZ buffer: got 0x%X", got)
	}
}
