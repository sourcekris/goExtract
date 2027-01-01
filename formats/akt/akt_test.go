package akt

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

// compressSixpack encodes data into AKT's SIXPACK adaptive Huffman + LZSS format
// for unit testing all methods (raw, data, data+MM, text, extraByte).
func compressSixpack(data []byte) []byte {
	dad := make([]uint16, spTwiceMax+1)
	freq := make([]uint16, spTwiceMax+1)
	left := make([]uint16, spMaxChar)
	right := make([]uint16, spMaxChar)
	for i := 2; i <= spTwiceMax; i++ {
		dad[i] = uint16(i / 2)
		freq[i] = 1
	}
	for i := 1; i < spMaxChar; i++ {
		left[i] = uint16(2 * i)
		right[i] = uint16(2*i + 1)
	}

	updateFreq := func(a, b uint16) {
		for a != 1 {
			p := dad[a]
			freq[p] = freq[a] + freq[b]
			a = p
			if a != 1 {
				gp := dad[a]
				if left[gp] == a {
					b = right[gp]
				} else {
					b = left[gp]
				}
			}
		}
		if freq[1] == spMaxFreq {
			for i := 1; i <= spTwiceMax; i++ {
				freq[i] >>= 1
			}
		}
	}
	updateModel := func(sym uint16) {
		a := sym + spMaxChar
		freq[a]++
		if dad[a] == 1 {
			return
		}
		p := dad[a]
		sib := left[p]
		if sib == a {
			sib = right[p]
		}
		updateFreq(a, sib)
		for p != 1 {
			gp := dad[p]
			uncle := left[gp]
			if uncle == p {
				uncle = right[gp]
			}
			if freq[a] > freq[uncle] {
				if left[gp] == p {
					right[gp] = a
				} else {
					left[gp] = a
				}
				var other uint16
				if left[p] == a {
					left[p] = uncle
					other = right[p]
				} else {
					right[p] = uncle
					other = left[p]
				}
				dad[uncle] = p
				dad[a] = gp
				updateFreq(uncle, other)
				a = uncle
			}
			a = dad[a]
			p = dad[a]
		}
	}

	var out bytes.Buffer
	var word uint16
	bitCount := 0
	putBit := func(b uint16) {
		word = (word << 1) | (b & 1)
		bitCount++
		if bitCount == 16 {
			var buf [2]byte
			binary.LittleEndian.PutUint16(buf[:], word)
			out.Write(buf[:])
			word = 0
			bitCount = 0
		}
	}
	putBitsLSB := func(val, n int) {
		for i := 0; i < n; i++ {
			putBit(uint16((val >> uint(i)) & 1))
		}
	}
	emitSym := func(sym uint16) {
		var stack [64]uint16
		sp := 0
		cur := sym + spMaxChar
		for cur != 1 {
			p := dad[cur]
			if right[p] == cur {
				stack[sp] = 1
			} else {
				stack[sp] = 0
			}
			sp++
			cur = p
		}
		for sp > 0 {
			sp--
			putBit(stack[sp])
		}
		updateModel(sym)
	}

	// Simple greedy match finder so both literals and LZSS matches are exercised.
	for i := 0; i < len(data); {
		bestLen := 0
		bestDist := 0
		maxSearch := 2048
		if i < maxSearch {
			maxSearch = i
		}
		for d := 3; d <= maxSearch; d++ {
			l := 0
			for l < 64 && i+l < len(data) && data[i-d+l] == data[i+l] {
				l++
			}
			if l >= 3 && l > bestLen && d-l >= 0 {
				bestLen = l
				bestDist = d - l
			}
		}
		if bestLen >= 3 {
			slot := 0
			for slot < 5 && bestDist >= spBaseDist[slot+1] {
				slot++
			}
			sym := uint16(257 + slot*spSlotLen + (bestLen - 3))
			emitSym(sym)
			putBitsLSB(bestDist-spBaseDist[slot], spBitLen[slot])
			i += bestLen
		} else {
			emitSym(uint16(data[i]))
			i++
		}
	}
	emitSym(256)
	if bitCount > 0 {
		word <<= uint(16 - bitCount)
		var buf [2]byte
		binary.LittleEndian.PutUint16(buf[:], word)
		out.Write(buf[:])
	}
	return out.Bytes()
}

func buildTestAKT(entries []struct {
	dir    string
	name   string
	data   []byte
	method byte
	mmStep byte
}) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{'A', 'K', 'T', 9, 9, 0, 0, 0, 0})
	for _, e := range entries {
		buf.WriteByte(byte(len(e.dir)))
		buf.WriteString(e.dir)

		var payload []byte
		var mmTable []byte
		var extra byte
		switch e.method {
		case methodRaw:
			payload = e.data
		case methodData:
			src := append([]byte(nil), e.data...)
			if e.mmStep > 0 {
				step := int(e.mmStep)
				for i := len(src) - 1; i >= step; i-- {
					src[i] -= src[i-step]
				}
				mmTable = []byte{e.mmStep}
			}
			payload = compressSixpack(src)
		case methodText:
			// Encode "that " -> 0x0E, "and" -> 0xDC, "th" -> 0x80, plus drop final byte into extra.
			var enc []byte
			body := e.data
			if len(body) > 0 {
				extra = body[len(body)-1]
				body = body[:len(body)-1]
			}
			for i := 0; i < len(body); {
				if i+4 <= len(body) && string(body[i:i+4]) == "that" {
					enc = append(enc, 0x0E)
					i += 4
				} else if i+3 <= len(body) && string(body[i:i+3]) == "and" {
					enc = append(enc, 0xDC)
					i += 3
				} else if i+2 <= len(body) && string(body[i:i+2]) == "th" {
					enc = append(enc, 0x80)
					i += 2
				} else {
					enc = append(enc, body[i])
					i++
				}
			}
			payload = compressSixpack(enc)
		}

		var hdr [entryFixedSize]byte
		copy(hdr[0:12], e.name)
		binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(payload)))
		binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(e.data)))
		binary.LittleEndian.PutUint32(hdr[20:24], crc32.ChecksumIEEE(e.data))
		binary.LittleEndian.PutUint16(hdr[24:26], 0xB54A)
		binary.LittleEndian.PutUint16(hdr[26:28], 0x58FA)
		hdr[28] = 0x20
		hdr[29] = e.method
		hdr[30] = extra
		binary.LittleEndian.PutUint16(hdr[31:33], uint16(len(mmTable)))
		buf.Write(hdr[:])
		buf.Write(mmTable)
		buf.Write(payload)
	}
	return buf.Bytes()
}

func TestAKTAllMethodsRoundTrip(t *testing.T) {
	rawData := []byte("Raw stored AKT member")
	dataPayload := bytes.Repeat([]byte("AKT SIXPACK LZSS adaptive Huffman compression test! "), 30)
	mmPayload := make([]byte, 512)
	for i := range mmPayload {
		mmPayload[i] = byte((i * 3) & 0xFF)
	}
	textPayload := []byte("that and the other thing that repeats and repeats!\n")

	arc := buildTestAKT([]struct {
		dir    string
		name   string
		data   []byte
		method byte
		mmStep byte
	}{
		{dir: "", name: "RAW.TXT", data: rawData, method: methodRaw},
		{dir: `SUB\`, name: "DATA.BIN", data: dataPayload, method: methodData},
		{dir: `SUB\MM\`, name: "AUDIO.RAW", data: mmPayload, method: methodData, mmStep: 2},
		{dir: "", name: "TEXT.TXT", data: textPayload, method: methodText},
	})

	f := New()
	r := bytes.NewReader(arc)
	pr := f.Probe(r, int64(len(arc)))
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "v9" {
		t.Fatalf("Probe = %+v, want Exact v9", pr)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["RAW.TXT"], rawData) {
		t.Fatalf("RAW.TXT mismatch")
	}
	if !bytes.Equal(sink.Files["SUB/DATA.BIN"], dataPayload) {
		t.Fatalf("SUB/DATA.BIN mismatch")
	}
	if !bytes.Equal(sink.Files["SUB/MM/AUDIO.RAW"], mmPayload) {
		t.Fatalf("SUB/MM/AUDIO.RAW mismatch")
	}
	if !bytes.Equal(sink.Files["TEXT.TXT"], textPayload) {
		t.Fatalf("TEXT.TXT mismatch: got %q, want %q", string(sink.Files["TEXT.TXT"]), string(textPayload))
	}
}

func TestAKTTruncatedNoPanic(t *testing.T) {
	arc := buildTestAKT([]struct {
		dir    string
		name   string
		data   []byte
		method byte
		mmStep byte
	}{
		{name: "ONE.TXT", data: []byte("that and the AKT truncation test\n"), method: methodText},
	})
	f := New()
	for i := 0; i < len(arc); i++ {
		tr := bytes.NewReader(arc[:i])
		_ = f.Probe(tr, int64(i))
		_ = f.Extract(tr, int64(i), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
