package xxe

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/format"
)

const xxAlphabet = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var xxDecodeTab [256]int8

func init() {
	for i := range xxDecodeTab {
		xxDecodeTab[i] = -1
	}
	for i := 0; i < len(xxAlphabet); i++ {
		xxDecodeTab[xxAlphabet[i]] = int8(i)
	}
	format.Register(&Format{})
}

// Format implements XXencode (.xxe / .xx) extraction.
type Format struct{}

func (f *Format) ID() string           { return "xxe" }
func (f *Format) Name() string         { return "XXencode (XXE)" }
func (f *Format) Extensions() []string { return []string{"xxe", "xxenc", "xx"} }
func (f *Format) Headerless() bool     { return false }

type xxeMember struct {
	name string
	data []byte
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 14 {
		return format.ProbeResult{}
	}
	items, err := parseAll(r, size)
	if err != nil || len(items) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseBeginHeader(line string) (string, bool) {
	if !strings.HasPrefix(line, "begin ") {
		return "", false
	}
	rest := strings.TrimPrefix(line, "begin ")
	sp := strings.IndexByte(rest, ' ')
	if sp < 3 || sp > 4 {
		return "", false
	}
	mode := rest[:sp]
	for i := 0; i < len(mode); i++ {
		if mode[i] < '0' || mode[i] > '7' {
			return "", false
		}
	}
	name := strings.TrimSpace(rest[sp+1:])
	if name == "" {
		return "", false
	}
	return name, true
}

func decodeXXLine(line string) ([]byte, bool, error) {
	if line == "" || line == "+" {
		return nil, true, nil
	}
	nVal := xxDecodeTab[line[0]]
	if nVal < 0 {
		return nil, false, fmt.Errorf("xxe: invalid length character 0x%02x", line[0])
	}
	n := int(nVal)
	if n == 0 {
		return nil, true, nil
	}
	if n > 45 {
		return nil, false, fmt.Errorf("xxe: line byte count %d exceeds 45", n)
	}
	groups := (n + 2) / 3
	needChars := groups * 4
	payload := line[1:]
	if len(payload) < needChars {
		return nil, false, fmt.Errorf("xxe: short encoded line (got %d chars, need %d)", len(payload), needChars)
	}
	if len(strings.TrimRight(payload[needChars:], " \t")) > 0 {
		return nil, false, fmt.Errorf("xxe: unexpected trailing characters on line")
	}

	out := make([]byte, 0, n)
	for g := 0; g < groups; g++ {
		c0 := xxDecodeTab[payload[g*4]]
		c1 := xxDecodeTab[payload[g*4+1]]
		c2 := xxDecodeTab[payload[g*4+2]]
		c3 := xxDecodeTab[payload[g*4+3]]
		if c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0 {
			return nil, false, fmt.Errorf("xxe: character outside XXencode alphabet")
		}
		b0 := byte((c0 << 2) | (c1 >> 4))
		b1 := byte((c1 << 4) | (c2 >> 2))
		b2 := byte((c2 << 6) | c3)
		if len(out) < n {
			out = append(out, b0)
		}
		if len(out) < n {
			out = append(out, b1)
		}
		if len(out) < n {
			out = append(out, b2)
		}
	}
	return out, false, nil
}

func parseAll(r io.ReaderAt, size int64) ([]xxeMember, error) {
	sr := io.NewSectionReader(r, 0, size)
	sc := bufio.NewScanner(sr)
	sc.Buffer(make([]byte, 0, 4096), 1024*1024)

	var members []xxeMember
	inBlock := false
	var curName string
	var curBuf bytes.Buffer
	dataLines := 0

	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if !inBlock {
			if name, ok := parseBeginHeader(line); ok {
				inBlock = true
				curName = name
				curBuf.Reset()
				dataLines = 0
			}
			continue
		}

		if line == "end" {
			if dataLines == 0 {
				return nil, fmt.Errorf("xxe: empty xxencode block")
			}
			members = append(members, xxeMember{
				name: curName,
				data: append([]byte(nil), curBuf.Bytes()...),
			})
			inBlock = false
			continue
		}

		chunk, isZero, err := decodeXXLine(line)
		if err != nil {
			return nil, err
		}
		dataLines++
		if !isZero {
			curBuf.Write(chunk)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if inBlock || len(members) == 0 {
		return nil, fmt.Errorf("xxe: no complete xxencode blocks found")
	}
	return members, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseAll(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:   it.name,
			Size:   int64(len(it.data)),
			Method: "XXencode",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, err := parseAll(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		entry := format.Entry{
			Name:   it.name,
			Size:   int64(len(it.data)),
			Method: "XXencode",
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(it.data)); err != nil {
			return err
		}
	}
	return nil
}
