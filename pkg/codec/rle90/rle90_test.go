package rle90

import (
	"bytes"
	"io"
	"testing"
)

func TestRLE90Decode(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want []byte
	}{
		{
			name: "plain",
			in:   []byte("HELLO"),
			want: []byte("HELLO"),
		},
		{
			name: "run_repeat",
			in:   []byte{'A', 0x90, 5, 'B'},
			want: []byte("AAAAAB"),
		},
		{
			name: "literal_escape",
			in:   []byte{'X', 0x90, 0x00, 'Y'},
			want: []byte{'X', 0x90, 'Y'},
		},
		{
			name: "repeat_literal_escape",
			in:   []byte{0x90, 0x00, 0x90, 3},
			want: []byte{0x90, 0x90, 0x90},
		},
		{
			name: "count_one_noop",
			in:   []byte{'Z', 0x90, 1, 'Q'},
			want: []byte("ZQ"),
		},
		{
			name: "trailing_escape_eof",
			in:   []byte{'A', 0x90},
			want: []byte{'A'},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := io.ReadAll(NewReader(bytes.NewReader(tc.in)))
			if err != nil {
				t.Fatalf("ReadAll error: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("got %x, want %x", got, tc.want)
			}
		})
	}

	t.Run("type2_0x90_0x01", func(t *testing.T) {
		got, err := io.ReadAll(NewReaderType2(bytes.NewReader([]byte{'A', 0x90, 0x01, 'B'})))
		if err != nil {
			t.Fatalf("ReadAll error: %v", err)
		}
		want := []byte{'A', 0x90, 'B'}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %x, want %x", got, want)
		}
	})
}
