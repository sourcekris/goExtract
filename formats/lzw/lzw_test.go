package lzw

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// encodeTestLZWCOM mirrors lzwcom.c + commlzw.c (v1) to test multi-code and KwKwK decoding.
func encodeTestLZWCOM(input []byte) []byte {
	var tab [tabSize]tableEntry
	insert := func(pred uint16, foll byte) uint16 {
		local := midSquareHash(pred, foll)
		if tab[local].used {
			for tab[local].next != 0 {
				local = tab[local].next
			}
			tmp := (local + 101) & 0x0FFF
			for tab[tmp].used {
				tmp = (tmp + 1) & 0x0FFF
			}
			tab[local].next = tmp
			local = tmp
		}
		tab[local] = tableEntry{used: true, predecessor: pred, follower: foll}
		return local
	}
	unhash := func(pred uint16, foll byte) (uint16, bool) {
		local := midSquareHash(pred, foll)
		for {
			if tab[local].used && tab[local].predecessor == pred && tab[local].follower == foll {
				return local, true
			}
			if tab[local].next == 0 {
				return 0, false
			}
			local = tab[local].next
		}
	}

	for i := 0; i <= 255; i++ {
		insert(noPred, byte(i))
	}

	var out bytes.Buffer
	hasNib := false
	var nib byte
	putCode := func(code uint16) {
		if !hasNib {
			out.WriteByte(byte((code >> 4) & 0xFF))
			nib = byte(code & 0x0F)
			hasNib = true
		} else {
			out.WriteByte((nib << 4) | byte((code>>8)&0x0F))
			out.WriteByte(byte(code & 0xFF))
			hasNib = false
		}
	}

	if len(input) == 0 {
		return nil
	}
	codeCount := tabSize - 256
	code, _ := unhash(noPred, input[0])
	for _, b := range input[1:] {
		if next, ok := unhash(code, b); ok {
			code = next
		} else {
			putCode(code)
			if codeCount > 0 {
				insert(code, b)
				codeCount--
			}
			code, _ = unhash(noPred, b)
		}
	}
	putCode(code)
	if hasNib {
		out.WriteByte(nib << 4)
	}
	return out.Bytes()
}

func TestLZWCOMRoundTripAndKwKwK(t *testing.T) {
	// Repeated single character ('A' x 500) forces KwKwK unknown-code path repeatedly.
	cases := []string{
		"LZWCOM",
		strings.Repeat("A", 500),
		strings.Repeat("ABABABABAB", 40) + "The quick brown fox jumps over the lazy dog!",
	}

	for _, want := range cases {
		comp := encodeTestLZWCOM([]byte(want))
		got, err := io.ReadAll(NewReader(bytes.NewReader(comp)))
		if err != nil {
			t.Fatalf("decode(%q) error: %v", want[:min(len(want), 16)], err)
		}
		if string(got) != want {
			t.Fatalf("decode mismatch: got len=%d, want len=%d", len(got), len(want))
		}
	}
}
