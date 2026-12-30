// Package allegro implements extraction for Allegro 4 Packfile ("slh!" LZSS
// compressed and "slh." uncompressed) streams and embedded "ALL." datafiles.
package allegro

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magicPacked   = "slh!"
	magicUnpacked = "slh."
	lzssN         = 4096
	lzssF         = 18
	lzssThreshold = 2
	maxObjects    = 100000
	maxNestDepth  = 16
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Allegro Packfile (.dat) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "allegro" }
func (f *Format) Name() string         { return "Allegro Packfile" }
func (f *Format) Extensions() []string { return []string{"dat"} }
func (f *Format) Headerless() bool     { return false }

// decompressLZSS decodes an Allegro/Okumura 4096-byte ring-buffer LZSS stream.
// If maxOut > 0, decoding stops once maxOut bytes have been emitted.
func decompressLZSS(src []byte, maxOut int64) ([]byte, error) {
	var textBuf [lzssN]byte
	r := lzssN - lzssF
	var flags uint
	var out bytes.Buffer
	if maxOut > 0 && maxOut <= 16<<20 {
		out.Grow(int(maxOut))
	}

	limit := maxOut
	if limit <= 0 {
		limit = archiveutil.DefaultMaxMemberBytes + 1
	}

	pos := 0
	for pos < len(src) {
		if maxOut > 0 && int64(out.Len()) >= maxOut {
			break
		}
		flags >>= 1
		if (flags & 0x100) == 0 {
			if pos >= len(src) {
				break
			}
			flags = uint(src[pos]) | 0xff00
			pos++
		}
		if (flags & 1) != 0 {
			if pos >= len(src) {
				break
			}
			c := src[pos]
			pos++
			textBuf[r] = c
			r = (r + 1) & (lzssN - 1)
			out.WriteByte(c)
		} else {
			if pos+1 >= len(src) {
				break
			}
			i := int(src[pos])
			j := int(src[pos+1])
			pos += 2
			i |= (j & 0xf0) << 4
			j = (j & 0x0f) + lzssThreshold
			for k := 0; k <= j; k++ {
				c := textBuf[(i+k)&(lzssN-1)]
				textBuf[r] = c
				r = (r + 1) & (lzssN - 1)
				out.WriteByte(c)
				if maxOut > 0 && int64(out.Len()) >= maxOut {
					break
				}
			}
		}
		if int64(out.Len()) > limit {
			if maxOut > 0 {
				break
			}
			return nil, fmt.Errorf("allegro: decompressed size exceeds safety limit")
		}
	}
	return out.Bytes(), nil
}

type datEntry struct {
	name   string
	data   []byte
	method string
}

func isPrintable4CC(b []byte) bool {
	if len(b) != 4 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// parseALLDatafile unpacks an Allegro 4 "ALL." datafile container starting at
// offset 4 (immediately after "ALL."), recursively unpacking nested "FILE"
// sub-datafiles.
func parseALLDatafile(body []byte, prefix string, depth int, seen map[string]int, out *[]datEntry) error {
	if depth > maxNestDepth || len(body) < 8 || string(body[0:4]) != "ALL." {
		return fmt.Errorf("allegro: invalid ALL. datafile header")
	}
	objCount := int(binary.BigEndian.Uint32(body[4:8]))
	if objCount < 0 || objCount > maxObjects {
		return fmt.Errorf("allegro: invalid object count %d", objCount)
	}
	pos := 8
	for idx := 0; idx < objCount; idx++ {
		var propName, propOrig string
		for pos+12 <= len(body) && string(body[pos:pos+4]) == "prop" {
			propType := string(body[pos+4 : pos+8])
			propLen := int(binary.BigEndian.Uint32(body[pos+8 : pos+12]))
			pos += 12
			if propLen < 0 || pos+propLen > len(body) {
				return fmt.Errorf("allegro: truncated property %q at object %d", propType, idx)
			}
			val := string(body[pos : pos+propLen])
			switch propType {
			case "NAME":
				propName = strings.TrimSpace(val)
			case "ORIG":
				propOrig = strings.TrimSpace(val)
			}
			pos += propLen
		}
		if pos+12 > len(body) {
			return fmt.Errorf("allegro: truncated object header %d", idx)
		}
		objType := body[pos : pos+4]
		if !isPrintable4CC(objType) {
			return fmt.Errorf("allegro: invalid object type %x at object %d", objType, idx)
		}
		cSize := int64(int32(binary.BigEndian.Uint32(body[pos+4 : pos+8])))
		uSize := int64(int32(binary.BigEndian.Uint32(body[pos+8 : pos+12])))
		pos += 12

		indivPacked := false
		rawLen := cSize
		if rawLen < 0 {
			// Negative chunk size in Allegro means individually LZSS-compressed.
			indivPacked = true
			rawLen = -rawLen
		}
		if rawLen < 0 || int64(pos)+rawLen > int64(len(body)) {
			return fmt.Errorf("allegro: object %d payload out of bounds (%d at %d / %d)", idx, rawLen, pos, len(body))
		}
		chunk := body[pos : pos+int(rawLen)]
		pos += int(rawLen)

		var payload []byte
		meth := "Store"
		if indivPacked || (uSize > 0 && rawLen != uSize) {
			if _, err := archiveutil.CheckOutputSize(uSize, 0); err != nil {
				return fmt.Errorf("allegro: %w", err)
			}
			var err error
			payload, err = decompressLZSS(chunk, uSize)
			if err != nil {
				return err
			}
			meth = "Allegro-LZSS"
		} else {
			payload = chunk
		}

		// Build clean object name.
		base := propName
		if base == "" && propOrig != "" {
			origClean := strings.ReplaceAll(propOrig, `\`, "/")
			base = filepath.Base(origClean)
		}
		if base == "" {
			base = fmt.Sprintf("obj_%04d", idx)
		}
		ext := strings.ToLower(strings.TrimSpace(string(objType)))
		if ext != "" && ext != "file" && !strings.Contains(base, ".") {
			base = base + "." + ext
		}
		fullRaw := base
		if prefix != "" {
			fullRaw = prefix + "/" + base
		}
		clean, err := archiveutil.CleanName([]byte(fullRaw))
		if err != nil || clean == "" {
			clean = fmt.Sprintf("obj_%04d.bin", idx)
		}

		if string(objType) == "FILE" && len(payload) >= 8 && string(payload[0:4]) == "ALL." {
			if err := parseALLDatafile(payload, clean, depth+1, seen, out); err == nil {
				continue
			}
		}

		if n := seen[clean]; n > 0 {
			extPart := filepath.Ext(clean)
			stem := strings.TrimSuffix(clean, extPart)
			clean = fmt.Sprintf("%s_%d%s", stem, n, extPart)
		}
		seen[clean]++

		*out = append(*out, datEntry{
			name:   clean,
			data:   payload,
			method: meth,
		})
	}
	return nil
}

func defaultSingleName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	return base + ".out"
}

func decodeArchive(r io.ReaderAt, size int64, origName string) ([]datEntry, string, error) {
	if size < 5 {
		return nil, "", fmt.Errorf("allegro: file too short")
	}
	var mag [4]byte
	if _, err := r.ReadAt(mag[:], 0); err != nil {
		return nil, "", err
	}
	var body []byte
	var variant string
	switch string(mag[:]) {
	case magicPacked:
		variant = "LZSS"
		src, err := archiveutil.ReadSlice(r, size, 4, size-4)
		if err != nil {
			return nil, "", err
		}
		body, err = decompressLZSS(src, 0)
		if err != nil {
			return nil, "", err
		}
		if len(body) == 0 {
			return nil, "", fmt.Errorf("allegro: empty decompressed payload")
		}
	case magicUnpacked:
		variant = "Uncompressed"
		if size < 12 {
			return nil, "", fmt.Errorf("allegro: uncompressed packfile too short")
		}
		var err error
		body, err = archiveutil.ReadSlice(r, size, 4, size-4)
		if err != nil {
			return nil, "", err
		}
		if string(body[0:4]) != "ALL." && string(body[0:4]) != "all." {
			return nil, "", fmt.Errorf("allegro: uncompressed packfile missing ALL. signature")
		}
	default:
		return nil, "", fmt.Errorf("allegro: invalid magic")
	}

	if len(body) >= 8 && string(body[0:4]) == "ALL." {
		var entries []datEntry
		seen := make(map[string]int)
		if err := parseALLDatafile(body, "", 0, seen, &entries); err == nil && len(entries) > 0 {
			if variant == "LZSS" {
				for i := range entries {
					if entries[i].method == "Store" {
						entries[i].method = "Allegro-LZSS"
					}
				}
			}
			return entries, variant + "+ALL", nil
		}
	}

	meth := "Allegro-LZSS"
	if variant == "Uncompressed" {
		meth = "Store"
	}
	return []datEntry{{
		name:   defaultSingleName(origName),
		data:   body,
		method: meth,
	}}, variant, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 8 {
		return format.ProbeResult{}
	}
	var head [12]byte
	n := int64(len(head))
	if size < n {
		n = size
	}
	if _, err := r.ReadAt(head[:n], 0); err != nil {
		return format.ProbeResult{}
	}
	switch string(head[0:4]) {
	case magicUnpacked:
		if n >= 12 && (string(head[4:8]) == "ALL." || string(head[4:8]) == "all.") {
			cnt := binary.BigEndian.Uint32(head[8:12])
			if cnt > 0 && cnt <= maxObjects {
				return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "Uncompressed"}
			}
		}
	case magicPacked:
		// Peek up to 512 compressed bytes and confirm clean LZSS decode.
		peek := size - 4
		if peek > 512 {
			peek = 512
		}
		src, err := archiveutil.ReadSlice(r, size, 4, peek)
		if err != nil {
			return format.ProbeResult{}
		}
		dec, err := decompressLZSS(src, 1024)
		if err != nil || len(dec) == 0 {
			return format.ProbeResult{}
		}
		return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "LZSS"}
	}
	return format.ProbeResult{}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	entries, _, err := decodeArchive(r, size, opts.OriginalName)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(entries))
	for i, e := range entries {
		out[i] = format.Entry{
			Name:   e.name,
			Size:   int64(len(e.data)),
			Method: e.method,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	entries, _, err := decodeArchive(r, size, opts.OriginalName)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := sink.WriteEntry(format.Entry{
			Name:   e.name,
			Size:   int64(len(e.data)),
			Method: e.method,
		}, bytes.NewReader(e.data)); err != nil {
			return err
		}
	}
	return nil
}
