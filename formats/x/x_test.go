package x

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	xGoldenB64 = "H4sIAAAAAAAEAIswtHn6gnvm0dQkEGZiYGJgZNAMYVBgMIgwBAAxSLIrHAAAAA=="
	xAllB64    = "H4sIAAAAAAAEAAEpC9b0WDE85E4EmD27KIaWMZ7IAAQABwGaXQAgAEFBQS5UWFQgfr4gWDE8H04EnrUl8xVRBt4gNSgCBwGaXQAgAEJJRy5UWFQlvG1Xz/dYQ0aOBJXPADLT+lrWb5cg4Jz0mQ0AOORS5QaQ6z3W266OTOLEWyCkbG3FxRKXvSElPVMEfyASb+oMYqtO+AvMMiUaBzmdXiLz/zXT0Yx1Pw9fPgZkewgooSz8r/fSSzKr4WMJvw4o7n/E4Ewnt9cOBvlFXFrT1xghRc8R+jtcnUUQz0xrbQkSRT4eQjJxlJTy9mrzWvMej80l0oFztHpJJAGl7wWFuJvCFk+3VU1Lw2O4fbya/KNFv0fR9H31wu7GBxdlKcLF7Bz2Rt4lQwp5NhpNy8uILeUG59c9DXBXOiRW+1UpS5KXVaCXb5A9IB4AGF/HY2zgc453NhGAounEpMG+F253AH6qX15xTxndt6DBa8GcCYbr3cu0wUs/SJDE8llUXqeOuMXwAMtji7IdEvs5LunZuhoyqve18OKbEKTwzFn/zuvz/E9x/gydp/V9XEDJ5gERdVtRB6XglvRuQk3SEp14qp/EbPO+FakWocYpjUGN2sAGVsSIlemz+ZGSLY14Ifp/arrQDHc7wi1RHyrb5FB5dgoKbSWRHiVW9DjrL+h3o1CJRib5MflKg1eY9uzk+/5GKFY9cnqXobl9zxcfK6x0PfHlA5fwH8M3cwGMiGVMaAPb5/2BvfPiC5K8YkNRu+l4xrr88g8cBKUWmUMV2LVw03gquS/UqcOIapdLBq3TXTYkreeZZThRIxO1lHnxPkmgOFEyohIrvCXMHKBYMTxSTgQAAAAAAAAAAAAAAAAJAJpdACAARU1QVFkuQklOWDE8rU4EcYyLp+N68Lg6AjQACQGaXQAgAEhFTExPLlRYVCmvkuTpiwmhiR9FjSbIAFqbp4InWhVUSW7KKAfeWHLGwfCP/nSzCr1RleB785IwGciJXCxYMTyVTgRgJn1UYCZ9VAAIAAgIAJpdACAAUkFORC5CSU4+F7qWrgTNO5mGnlbwrb86b7dNJVUXXcxuiwkUV5qwNs/WKAuzxwfbrvJw3JUFCW5na+fxDUbYJ7rtJyL7ueT+1meHGoWzhqivcnZjp4E3aYGareuzvymJ/QBRxp/k4PUOcQUtfu/ps+U+QpvPdYA4tb6gYAv4Shc+/R2EYsAJypGBVDV7CuqSsfoGdHyOuYeAGBDgRIDqFSfu7oDSZFElNXcJTiBLvavUDa4R8tWasESVA0mvKIYRlj8NjBtpwEyo4D8FhGtnNFplDDbR2CJRVD48PGAHdQzx+LfgPTGQak1haBKWlCvYLc/vShxQP74dvDfcLIProWoyFIu0hvco1aHocG8PusATZA+RGCvwoLn4woH6sz7JdcenZICfI6fXxnV6Z85ODgF3ych0Wog/QXPSu8N2LiFjH/qoaFY/c0BnulK2dTnqqrR/gup1VRs+aCINzWfjYZdTF0jUpaWqN1WHDJ82iMs56BEP9qs27crfagA0MqbZhFi6Yl7xFgQP1EuV7kh7B99W0+RW1GrrHCl99DuldgWurohGeyVtR9IM/yJgof6CY2Ig3V7Bgq/uzkY0cyHJal1F5kC/NIu56YsSStRIi3oq+5DZhJmn7CzYWKzfONSwQ5XEG7u+wi/WZ/TSrzfbpkPLCXeQ7+XEnfkU5tzf2bC3YQc+g2+/bDlhAh2l1T30/bFpFC9cIFOvAH7CqtxT941DGk0wnCPTDJ0+LuzIH8e7H+kqdcWBW0G0j4Px/MJdDguPYbvvxGGOlQiSHfFm5uG2BorzKYHHwr8Mew2f4g/a4SDhOL0MzFuIm+C87z1PTaihO/Y4auWKx5784khT77P5tzzRha0jqjoua42gC9OBvS5k/acZonc6VnEeD+kSNKwtwzcAfcj6fpC7Cf9X6bzLeiUa7/EL3xTEli48BZpQHDbhckebgEBlan8WXZl442y0U5XE+EW7IeMiO+aZvXj2a+3IdXd1L/nltIRx9YJ7TLPBiLIFiyPxJlFjeURZzKwGIPKrsG31PyOb30PASSxhpu8y1zXG8d/J1k8lEba0i+jYatSQ0JxGzEmOaazgMd0kAtJVJvR3QC8S4tkezy1t5lRb599X0dZT7AvrOIcz6aRyAA7jX2T0YSqlfe7CKPwbIIJYhEr9zTH7Ajroiwen3vg0rM4fiYfvZ4W0sVPokMMP0BcF22RadDPd6F0pC9Yi/p/1jXwt/Jf7aB3ESBveE3F32brwogOT2jebQqEpxVuvkrO08gJH4dSACXJGlisX/9TrsjEbMlubYbNEkrr10qPBFLZoKiBuL/jmb5iQTUMMg0LMPRIqk19XGJFOAk8aizfPhIF0rtW0fYM4NcPCCxRwNw53KJSQl4BXERGOHyypzORhwMjBmNRtGMCP8V6clA183stAo2KiP+0AHJ3DJV1Wj2jeYUpMrp85CRDTAKUhu3wEEkFhaCiCvoHawXs3qvJjOWH2vTPCMDArB5lRzj5H3mEgvxMc9Cc/XKLIce0kAl8ecMdDK/5JQeIQNmGPMPBDkuIZFuveR0Q6tmCQ+r5DBwQ6M153A7Nj130xC77GsCyyhd8KCuxzPymCCXWduEckzS5cVPyRy48vtj5trTuGdAU03nTfOPwYxvM09fo9xh42DT2PaVwvILlP21OtBpLt/JRwaNrSRZUxQ40IXdaU8fAgN6D99gqpBb27j1ypa8BhR/lmzV1EZMioXSbOJsPju+ljjc/x7wWJx2IcF7U4iNfNpxbdLiSS3NPYVZjk2t/619NyRt7wb1fz3Ab7J0wSb9ROAX6tBY3F0LH8GZpspeyCIT/hxkL53De+6VEelrSGxeXDldlgTdJGrXUt9FW9hjcZeQYNMKmSVCRH7hs7pjn8dlS1qA8TIdNsmxjNzOjhAWMaBR2ueJU7MUC0GV+2Cwc7MH4BCN0nBlgyoJWRxYg8Zu24IaAcTv2/eXfPXgh0tpAQkZxp3/mF8/7Fe9j/qWy4eLNx/ulmH+GAQo5mWKhQveoFgDTs0ob0My6hV9Ilv9ALFuVUA7imqnG66J1qHppWdb7t+ik4zKUsfcq7xMgOW4O+W0HC+7oyX9bCMerpiRSTS+EUN8Sn0kpAKIXt6+aorIwZrMJZlHoEu5tSdZu7Q/S1J3nm+iS+F4j2gdI0RXPwGYVdz9xSObZnD3spVF2vheWRN8NswbFoWpU6YhKnz3YnYlsWXXMXY+3Cf+qplcIrR/ztow2wg1fT9XRHGNejwEAEAfEBmSdxedPVqkLHv8XSDhoWuSxodt8DQmj+0EsWHr6qpJTRKa7UfCo629kVCzavdAm8jQYTm4oS/la/cqiHvouEHRowAeRsQj0BLpsG7jcyT1xCWpG3lggJvytYFAmBshxNkO4bfnMkUErJEW3vDA8ejSNMRWT5zIYSJ0G5Ey4zgHx+uF1JF9DoHQlH7oSbGrMbOYbmNWy4VMRnCFcyaz0clZHwcFOy1XZSYydbst0CdwyOndmnTUoPxmOY4Q54trLMK1jzqqlfaWQQk9FEXaLmZJFKo85jdUhG4KnwGfNn2a11joeFD8xiLjR1lrl5ymnBsX19LhLkaLUQrMn/b09wqLokz84bYVXE53WZ7t6PzRZAL2d26quakSXRdGICY7/kBO3/VfubpVAnuEadSnrXgN+zv0Do+r0OiT2oSuzywoS1tenwkHcapYkXTzJl/Ueq+fSDT6N//Aow8My+8ltjNPbB55SQ5vBnmVgxPDdOBO34KX3t+Cl9AwADAAgAml0AIABUSU5ZLlRYVFhZWreiv/cpCwAA"
	xSolB64    = "H4sIAAAAAAAEAAF0Aov9WDF8lE4EmD27KMgAB5pdACAAQUFBLlRYVHJ5TgSetSXzIDUDQklHMrhOBHGMi6dTh6OgOgI0AgAABQFIRUxMTyB+tqASgKQbRe3u0HdEMaAua2KONWvRen3j1yg0REhnyEd9f+MfwT1xzbTEywYLsTapleqMQVGWwd/edTJU3TZZEDaB4Cytt9AC8rzK8hX3DncjrxofZyKwYPnqlZqFHlejuyAKlYN+PpDXrlgoSi+iZqp65qtAHV+0KNfFBSd03INDpQqUYyB5o4gMInxxM1y21Mhq80X6nL8yUU/lqYtz1ZOd8QMJ1sasDba+2md5DzhSK9Vxfp0LEagLggGXxpy3D8YE2DGxojIkJwNMUw1j1BjcE1egBs1fkVgqCoIK5TyGEXlNZoMUZCEl1z3CqvunBiryGFdPJsffMvuOo6Wx0t0xzGZU9aHw2+5lwauHBTEl68Acodk3Qd0awRsK7SbbVZStb9cU9OEQXTxMP74WQNJBTFVqi/YamyXSDD+6wuZPBN5/nBk6DR2m2HVuqUn5ivdlujSqnayawm7C3RTLJ0CmUpFXWYVR3Zkt1lHnKXmK5W5YdWfS8RK3alJcN/6dvqdJmNfIK7STwnBIeZoLgTfphK7hw1ojL8CK4j+m1hSmSkf72wn3XiGZ6bx7jGoYUz2Kynw1ER/bA/6adj3wPAbbGoV744vKzvLnZuTxTYnPGVQ9+PrccpiKPC5VN3AQ7+rHzaIM03DObh7SSOOH4XCCigV4edHEpw6HHtZ9/X6uuy3gPEERkyYMJ1McmIMaXIjlwvCKXKEO2BBxJrgXwpC1GjQyUp0AH6XOolnNEFb7QLYsKPF0AgAA"
)

func TestXGoldenMultiFileAndSolid(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, xGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(golden) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "X1" {
		t.Fatalf("golden '0' = %q, want X1", string(sink.Files["0"]))
	}

	refSHA := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"BIG.TXT":   "def68033",
		"EMPTY.BIN": "e3b0c442",
		"HELLO.TXT": "abfb20ce",
		"RAND.BIN":  "3b6b6de4",
		"TINY.TXT":  "ade09975",
	}

	cases := []struct {
		name  string
		b64   string
		files []string
	}{
		{"all", xAllB64, []string{"AAA.TXT", "BIG.TXT", "EMPTY.BIN", "HELLO.TXT", "RAND.BIN", "TINY.TXT"}},
		{"solid", xSolB64, []string{"AAA.TXT", "BIG.TXT", "HELLO.TXT"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := testutil.DecodeGzipBase64(t, tc.b64)
			r := bytes.NewReader(data)
			if pr := f.Probe(r, int64(len(data))); pr.Confidence != format.ConfidenceExact {
				t.Fatalf("Probe(%s) = %+v, want Exact", tc.name, pr)
			}
			entries, err := f.List(r, int64(len(data)), format.ExtractOptions{})
			if err != nil || len(entries) != len(tc.files) {
				t.Fatalf("List(%s) = (%d entries, %v), want %d", tc.name, len(entries), err, len(tc.files))
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract(%s) error: %v", tc.name, err)
			}
			for _, fn := range tc.files {
				got, ok := sink.Files[fn]
				if !ok {
					t.Fatalf("%s: missing %q", tc.name, fn)
				}
				h := sha256.Sum256(got)
				if hex.EncodeToString(h[:4]) != refSHA[fn] {
					t.Errorf("%s: %q sha256 = %s, want %s", tc.name, fn, hex.EncodeToString(h[:4]), refSHA[fn])
				}
			}
		})
	}
}

func TestXCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, xGoldenB64)

	corrupt := append([]byte(nil), data...)
	corrupt[len(corrupt)-1] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected CRC error on corrupted payload")
	}

	hdrCorrupt := append([]byte(nil), data...)
	hdrCorrupt[4] ^= 0xFF
	if err := f.Extract(bytes.NewReader(hdrCorrupt), int64(len(hdrCorrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected header checksum error on corrupted header")
	}

	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}

// encodeTestXLZLiterals encodes literal-only bytes using X1DOS.EXE's exact XLZ
// arithmetic coder (including the HA asc.c ces == 0 -> ces = 1 resurrection quirk).
func encodeTestXLZLiterals(plain []byte) []byte {
	var out []byte
	var cur byte
	nbits := 0
	putBit := func(b uint32) {
		cur = (cur << 1) | byte(b&1)
		nbits++
		if nbits == 8 {
			out = append(out, cur)
			cur = 0
			nbits = 0
		}
	}

	var lo uint32
	hi := uint32(0xFFFFFFFF)
	follow := 0
	emitBit := func(b uint32) {
		putBit(b)
		for follow > 0 {
			putBit(b ^ 1)
			follow--
		}
	}
	acOut := func(low, high, tot uint32) {
		r := uint64(hi-lo) + 1
		hi = lo + uint32((r*uint64(high))/uint64(tot)-1)
		lo = lo + uint32((r*uint64(low))/uint64(tot))
		for {
			if ((lo ^ hi) & 0x80000000) == 0 {
				emitBit(lo >> 31)
				lo <<= 1
				hi = (hi << 1) | 1
			} else if (lo&0x40000000) != 0 && (hi&0x40000000) == 0 {
				follow++
				lo = (lo << 1) & 0x7FFFFFFF
				hi = (hi << 1) | 0x80000001
			} else {
				return
			}
		}
	}

	tta := [4]uint16{xlzTTStep, xlzTTStep, xlzTTStep, xlzTTStep}
	ttb := [4]uint16{xlzTTStep, xlzTTStep, xlzTTStep, xlzTTStep}
	var ctx uint8
	var ctab, ctab1 [2 * xlzChrCodes]uint16
	xlzTabInit(ctab[:], xlzChrCodes, 0)
	xlzTabInit(ctab1[:], xlzChrCodes, 1)
	var ces uint16 = 1

	prefixSum := func(tab []uint16, n, sym int) uint16 {
		var lt uint16
		for i := sym + n; i > 1; i >>= 1 {
			if (i & 1) == 1 {
				lt += tab[i-1]
			}
		}
		return lt
	}

	for _, b := range plain {
		sym := int(b)
		tot2 := tta[ctx] + ttb[ctx]
		tot := uint32(tot2) + 1
		acOut(0, uint32(tta[ctx]), tot)
		tta[ctx] += xlzTTStep
		if tot2 >= xlzTTMax {
			if tta[ctx] > 1 {
				tta[ctx] >>= 1
			}
			if ttb[ctx] > 1 {
				ttb[ctx] >>= 1
			}
		}
		ctx = xlzTTConLit[ctx]

		ctot := uint32(ctab[1]) + uint32(ces)
		if ctab[xlzChrCodes+sym] == 0 {
			acOut(uint32(ctab[1]), ctot, ctot)
			lt := prefixSum(ctab1[:], xlzChrCodes, sym)
			acOut(uint32(lt), uint32(lt+ctab1[xlzChrCodes+sym]), uint32(ctab1[1]))
			xlzTabZero(ctab1[:], xlzChrCodes, sym)
			if ctab1[1] != 0 {
				ces++
			} else {
				ces = 0
			}
			loIdx := sym - 8
			if loIdx < 0 {
				loIdx = 0
			}
			hiIdx := sym + 8
			if hiIdx > 0xFF {
				hiIdx = 0xFF
			}
			for k := loIdx; k < hiIdx; k++ {
				if ctab1[xlzChrCodes+k] != 0 {
					xlzTabUpdate(ctab1[:], xlzChrCodes, k, 1, xlzChrMax)
				}
			}
		} else {
			lt := prefixSum(ctab[:], xlzChrCodes, sym)
			acOut(uint32(lt), uint32(lt+ctab[xlzChrCodes+sym]), ctot)
		}
		xlzTabUpdate(ctab[:], xlzChrCodes, sym, 1, xlzChrMax)
		if ctab[xlzChrCodes+sym] == 3 {
			if ces > 1 {
				ces--
			} else {
				ces = 1
			}
		}
	}

	// Emit EOF symbol.
	tot2 := tta[ctx] + ttb[ctx]
	acOut(uint32(tot2), uint32(tot2)+1, uint32(tot2)+1)
	// Flush arithmetic coder.
	follow++
	if lo < 0x40000000 {
		emitBit(0)
	} else {
		emitBit(1)
	}
	if nbits > 0 {
		out = append(out, cur<<uint(8-nbits))
	}
	return out
}

func TestXLZAll256LiteralsCesZeroQuirk(t *testing.T) {
	// Include all 256 byte values so ctab1[1] reaches 0 (setting ces = 0), then
	// repeat 0xE8 three times so ctab[0xE8] hits 3 and resurrects ces = 1,
	// followed by more literals that depend on ces == 1.
	plain := make([]byte, 0, 270)
	for i := 0; i < 256; i++ {
		plain = append(plain, byte(i))
	}
	plain = append(plain, 0xE8, 0xE8, 0x06, 0x07, 0x08, 0x09, 0x0A)

	comp := encodeTestXLZLiterals(plain)
	got, err := decompressXLZ(comp, uint64(len(plain)))
	if err != nil {
		t.Fatalf("decompressXLZ error: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decompressXLZ mismatch: got len=%d, want len=%d", len(got), len(plain))
	}
}
