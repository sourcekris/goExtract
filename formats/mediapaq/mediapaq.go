// Package mediapaq implements extraction for MasterClips / IMSI MediaPaq DCF
// catalog archives ("EKIF" header + 0x009B TOC + 0x0096 media records with
// GIF/BMP/TIFF/JPEG/PNG previews and placeable WMF / ZIP-wrapped native assets).
package mediapaq

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic         = "EKIF"
	tocMarker     = 0x009b
	recordSig     = 0x0096
	recordAppID   = 0x03e7
)

var (
	wmfPlaceable = []byte{0xd7, 0xcd, 0xc6, 0x9a}
	zipLocal     = []byte{'P', 'K', 0x03, 0x04}
	nativeMarker = []byte{0xf7, 0xff, 0xff, 0xff}
)

type resSig struct {
	sig []byte
	ext string
}

var resourceSigs = []resSig{
	{[]byte("GIF87a"), "gif"},
	{[]byte("GIF89a"), "gif"},
	{[]byte("BM"), "bmp"},
	{[]byte{'I', 'I', '*', 0x00}, "tif"},
	{[]byte{'M', 'M', 0x00, '*'}, "tif"},
	{[]byte{0xff, 0xd8, 0xff}, "jpg"},
	{[]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, "png"},
}

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for MediaPaq DCF/PAQ catalog archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "mediapaq" }
func (f *Format) Name() string         { return "MediaPaq DCF Catalog" }
func (f *Format) Extensions() []string { return []string{"dcf", "paq"} }
func (f *Format) Headerless() bool     { return false }

type tocEntry struct {
	index        int
	recordOffset int64
	recordLength int64
	name         string
}

type extent struct {
	offset int64
	length int64
	toc    *tocEntry
}

type resource struct {
	role string // "preview" or "native"
	ext  string
	data []byte
}

type extractedItem struct {
	name   string
	method string
	data   []byte
}

func parseTOC(r io.ReaderAt, size int64) (int64, []tocEntry, error) {
	if size < 13 {
		return 0, nil, fmt.Errorf("mediapaq: file too short")
	}
	var head [12]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return 0, nil, err
	}
	if string(head[0:4]) != magic {
		return 0, nil, fmt.Errorf("mediapaq: invalid magic")
	}
	tocOff := int64(binary.LittleEndian.Uint32(head[8:12]))
	if tocOff < 12 || tocOff+7 > size {
		return 0, nil, fmt.Errorf("mediapaq: TOC offset %d outside file", tocOff)
	}
	var trail [1]byte
	if _, err := r.ReadAt(trail[:], size-1); err != nil {
		return 0, nil, err
	}
	if trail[0] != 0 {
		return 0, nil, fmt.Errorf("mediapaq: missing trailing NUL terminator")
	}

	tocLen := size - tocOff
	if tocLen > 16<<20 {
		return 0, nil, fmt.Errorf("mediapaq: TOC exceeds safety limit")
	}
	tocBuf, err := archiveutil.ReadSlice(r, size, tocOff, tocLen)
	if err != nil {
		return 0, nil, err
	}
	entryCount := int(binary.LittleEndian.Uint16(tocBuf[0:2]))
	pos := 6
	limit := len(tocBuf) - 1
	entries := make([]tocEntry, 0, entryCount)

	for i := 0; i < entryCount; i++ {
		if pos+12 > limit {
			return 0, nil, fmt.Errorf("mediapaq: TOC entry %d exceeds bounds", i)
		}
		marker := binary.LittleEndian.Uint16(tocBuf[pos : pos+2])
		if marker != tocMarker {
			return 0, nil, fmt.Errorf("mediapaq: unexpected TOC marker 0x%04x", marker)
		}
		recOff := int64(binary.LittleEndian.Uint32(tocBuf[pos+2 : pos+6]))
		recLen := int64(binary.LittleEndian.Uint32(tocBuf[pos+6 : pos+10]))
		nameLen := int(binary.LittleEndian.Uint16(tocBuf[pos+10 : pos+12]))
		pos += 12
		if pos+nameLen > limit {
			return 0, nil, fmt.Errorf("mediapaq: TOC entry %d name exceeds bounds", i)
		}
		name := string(tocBuf[pos : pos+nameLen])
		pos += nameLen
		if recOff < 12 || recLen <= 0 || recOff+recLen > tocOff {
			return 0, nil, fmt.Errorf("mediapaq: TOC entry %d outside object area", i)
		}
		entries = append(entries, tocEntry{
			index:        i,
			recordOffset: recOff,
			recordLength: recLen,
			name:         name,
		})
	}
	if pos != limit {
		return 0, nil, fmt.Errorf("mediapaq: TOC ends at %d, want %d", pos, limit)
	}
	return tocOff, entries, nil
}

func collectExtents(tocOff int64, entries []tocEntry) ([]extent, error) {
	sorted := make([]tocEntry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].recordOffset < sorted[j].recordOffset
	})

	var exts []extent
	cursor := int64(12)
	for i := range sorted {
		e := &sorted[i]
		if e.recordOffset < cursor {
			return nil, fmt.Errorf("mediapaq: overlapping TOC entries")
		}
		if e.recordOffset > cursor {
			exts = append(exts, extent{offset: cursor, length: e.recordOffset - cursor})
		}
		exts = append(exts, extent{offset: e.recordOffset, length: e.recordLength, toc: e})
		cursor = e.recordOffset + e.recordLength
	}
	if cursor < tocOff {
		exts = append(exts, extent{offset: cursor, length: tocOff - cursor})
	}
	return exts, nil
}

func validateResource(data []byte, ext string) bool {
	switch ext {
	case "gif":
		return len(data) > 6 && data[len(data)-1] == 0x3b
	case "bmp":
		return len(data) >= 14 && data[0] == 'B' && data[1] == 'M' && int(binary.LittleEndian.Uint32(data[2:6])) == len(data)
	case "tif":
		return len(data) >= 8
	case "jpg":
		return len(data) >= 4 && data[len(data)-2] == 0xff && data[len(data)-1] == 0xd9
	case "png":
		return len(data) >= 20 && bytes.HasSuffix(data, []byte{'I', 'E', 'N', 'D', 0xae, 0x42, 0x60, 0x82})
	}
	return true
}

func extForPayload(payload []byte) string {
	for _, s := range resourceSigs {
		if bytes.HasPrefix(payload, s.sig) {
			return s.ext
		}
	}
	if bytes.HasPrefix(payload, wmfPlaceable) {
		return "wmf"
	}
	return ""
}

func classifyAfterResource(rec []byte, payloadEnd int) (nativeStart int, hasNative bool, ok bool) {
	rem := len(rec) - payloadEnd
	if rem == 0 || rem == 6 || rem == 18 {
		return 0, false, true
	}
	if rem > 6 {
		len6 := int(binary.LittleEndian.Uint32(rec[payloadEnd : payloadEnd+4]))
		mark6 := binary.LittleEndian.Uint16(rec[payloadEnd+4 : payloadEnd+6])
		if mark6 == 1 && len6 == rem-6 {
			return payloadEnd + 6, true, true
		}
	}
	if rem > 18 {
		len18 := int(binary.LittleEndian.Uint32(rec[payloadEnd : payloadEnd+4]))
		if len18 == rem-18 {
			return payloadEnd + 18, true, true
		}
	}
	return 0, false, false
}

func parseNative(native []byte, prefExt string) ([]resource, error) {
	if bytes.HasPrefix(native, wmfPlaceable) {
		return []resource{{role: "native", ext: "wmf", data: native}}, nil
	}
	if bytes.HasPrefix(native, zipLocal) {
		zr, err := zip.NewReader(bytes.NewReader(native), int64(len(native)))
		if err == nil && len(zr.File) == 1 {
			rc, err := zr.File[0].Open()
			if err == nil {
				defer rc.Close()
				payload, err := io.ReadAll(io.LimitReader(rc, archiveutil.DefaultMaxMemberBytes+1))
				if err == nil && int64(len(payload)) <= archiveutil.DefaultMaxMemberBytes {
					ext := prefExt
					if ext == "" {
						ext = extForPayload(payload)
					}
					if ext == "" {
						ext = "bin"
					}
					return []resource{{role: "native", ext: ext, data: payload}}, nil
				}
			}
		}
	}
	ext := extForPayload(native)
	if ext == "" {
		ext = prefExt
	}
	if ext == "" {
		ext = "bin"
	}
	return []resource{{role: "native", ext: ext, data: native}}, nil
}

func safeComponent(s, fallback string) string {
	s = strings.ReplaceAll(s, `\`, "/")
	if idx := strings.LastIndexByte(s, '/'); idx >= 0 {
		s = s[idx+1:]
	}
	var sb strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || strings.ContainsRune(`<>:"/\|?*`, r) {
			sb.WriteByte('_')
		} else {
			sb.WriteRune(r)
		}
	}
	out := strings.Trim(sb.String(), " .")
	if out == "" {
		return fallback
	}
	return out
}

func splitName(name, fallback string) (stem, ext string) {
	safe := safeComponent(name, fallback)
	if dot := strings.LastIndexByte(safe, '.'); dot > 0 {
		return safe[:dot], strings.ToLower(safe[dot+1:])
	}
	return safe, ""
}

func parseRecordResources(rec []byte) (label string, resources []resource, err error) {
	if len(rec) >= 10 && binary.LittleEndian.Uint16(rec[0:2]) == recordSig {
		tag := binary.LittleEndian.Uint32(rec[2:6])
		appID := binary.LittleEndian.Uint16(rec[6:8])
		if (tag != 0x23 && tag != 0x24 && tag != 0x25) || appID != recordAppID {
			return "", nil, fmt.Errorf("mediapaq: invalid 0x0096 record tag=0x%x app=0x%x", tag, appID)
		}
		nul := bytes.IndexByte(rec[8:], 0)
		if nul < 0 {
			return "", nil, fmt.Errorf("mediapaq: unterminated record label")
		}
		label = string(rec[8 : 8+nul])
		labelEnd := 8 + nul + 1

		type cand struct {
			pos         int
			ext         string
			declLen     int
			nativeStart int
			hasNative   bool
		}
		var best *cand
		for _, rs := range resourceSigs {
			start := 4
			for start < len(rec) {
				idx := bytes.Index(rec[start:], rs.sig)
				if idx < 0 {
					break
				}
				pos := start + idx
				start = pos + 1
				if best != nil && pos >= best.pos {
					break
				}
				declLen := int(binary.LittleEndian.Uint32(rec[pos-4 : pos]))
				if declLen <= 0 || pos+declLen > len(rec) {
					continue
				}
				nStart, hasN, ok := classifyAfterResource(rec, pos+declLen)
				if !ok {
					continue
				}
				if !validateResource(rec[pos:pos+declLen], rs.ext) {
					continue
				}
				best = &cand{pos: pos, ext: rs.ext, declLen: declLen, nativeStart: nStart, hasNative: hasN}
				break
			}
		}

		if best != nil {
			resources = append(resources, resource{
				role: "preview",
				ext:  best.ext,
				data: rec[best.pos : best.pos+best.declLen],
			})
			if best.hasNative {
				_, prefExt := splitName(label, "resource")
				nat, err := parseNative(rec[best.nativeStart:], prefExt)
				if err != nil {
					return label, nil, err
				}
				resources = append(resources, nat...)
			}
			return label, resources, nil
		}

		if nmIdx := bytes.Index(rec[labelEnd:], nativeMarker); nmIdx >= 0 {
			nm := labelEnd + nmIdx
			if nm+10 <= len(rec) {
				nLen := int(binary.LittleEndian.Uint32(rec[nm+4 : nm+8]))
				mark := binary.LittleEndian.Uint16(rec[nm+8 : nm+10])
				if mark == 1 && nm+10+nLen == len(rec) {
					_, prefExt := splitName(label, "resource")
					nat, err := parseNative(rec[nm+10:], prefExt)
					if err != nil {
						return label, nil, err
					}
					return label, nat, nil
				}
			}
		}
		return label, nil, nil
	}

	if len(rec) == 225 && rec[0] == 0 && rec[1] == 0 && rec[2] == 0 {
		nul := bytes.IndexByte(rec[3:], 0)
		if nul <= 0 {
			return "", nil, fmt.Errorf("mediapaq: invalid DCT index record")
		}
		return string(rec[3 : 3+nul]), nil, nil
	}
	return "", nil, fmt.Errorf("mediapaq: unknown record type")
}

func extractAll(r io.ReaderAt, size int64) ([]extractedItem, error) {
	tocOff, entries, err := parseTOC(r, size)
	if err != nil {
		return nil, err
	}
	exts, err := collectExtents(tocOff, entries)
	if err != nil {
		return nil, err
	}

	used := make(map[string]int)
	unique := func(name string) string {
		used[name]++
		if used[name] == 1 {
			return name
		}
		stem := name
		ext := ""
		if dot := strings.LastIndexByte(name, '.'); dot > 0 {
			stem = name[:dot]
			ext = name[dot:]
		}
		return fmt.Sprintf("%s_%d%s", stem, used[name], ext)
	}

	var items []extractedItem
	var catalogLines []string
	for seq, ex := range exts {
		recBuf, err := archiveutil.ReadSlice(r, size, ex.offset, ex.length)
		if err != nil {
			return nil, err
		}
		label, resources, err := parseRecordResources(recBuf)
		if err != nil {
			return nil, err
		}
		tocName := ""
		if ex.toc != nil {
			tocName = ex.toc.name
		}
		disp := tocName
		if disp == "" {
			disp = label
		}
		if disp == "" {
			disp = fmt.Sprintf("record_%04d", seq)
		}
		catalogLines = append(catalogLines, fmt.Sprintf("%04d\t%s\t%d bytes", seq, disp, ex.length))

		stem, origExt := splitName(disp, fmt.Sprintf("record_%04d", seq))
		prefix := fmt.Sprintf("%04d_%s", seq, safeComponent(stem, fmt.Sprintf("record_%04d", seq)))
		for _, res := range resources {
			var rawName string
			if res.role == "preview" {
				rawName = fmt.Sprintf("%s_preview.%s", prefix, res.ext)
			} else {
				ext := origExt
				if ext == "" || (res.ext != "" && res.ext != "bin" && !strings.EqualFold(ext, res.ext)) {
					ext = res.ext
				}
				if ext == "" {
					ext = "bin"
				}
				rawName = fmt.Sprintf("%s_native.%s", prefix, ext)
			}
			clean, err := archiveutil.CleanName([]byte(rawName))
			if err != nil || clean == "" {
				clean = fmt.Sprintf("%04d_%s.%s", seq, res.role, res.ext)
			}
			items = append(items, extractedItem{
				name:   unique(clean),
				method: res.role,
				data:   res.data,
			})
		}
	}

	if len(items) == 0 {
		body := []byte(strings.Join(catalogLines, "\n") + "\n")
		items = append(items, extractedItem{
			name:   "catalog.txt",
			method: "metadata",
			data:   body,
		})
	}
	return items, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	tocOff, entries, err := parseTOC(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	if _, err := collectExtents(tocOff, entries); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "EKIF",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := extractAll(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           int64(len(it.data)),
			CompressedSize: int64(len(it.data)),
			Method:         it.method,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, err := extractAll(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		if err := sink.WriteEntry(format.Entry{
			Name:           it.name,
			Size:           int64(len(it.data)),
			CompressedSize: int64(len(it.data)),
			Method:         it.method,
		}, bytes.NewReader(it.data)); err != nil {
			return err
		}
	}
	return nil
}
