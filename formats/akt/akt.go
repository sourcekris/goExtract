// Package akt implements native extraction for TRT/Agyhalal's AKT (.akt)
// DOS archiver (v0.70 beta 5 / header version 9), supporting Store (method 0),
// Data (method 1: Philip Gage's SIXPACK 23003-byte LZSS + adaptive Huffman
// with optional per-4 KiB multimedia delta-N unfilter or 216x100 transpose),
// and Text (method 2: SIXPACK + static English di/tri/quad-gram dictionary).
package akt

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic          = "AKT"
	archiveHdrSize = 9  // "AKT" + ver(1) + flags(5)
	entryFixedSize = 33 // name(12) + csize(4) + usize(4) + crc32(4) + dosdt(4) + attr(1) + method(1) + extra(1) + mmLen(2)

	methodRaw  = 0
	methodData = 1
	methodText = 2

	// SIXPACK adaptive Huffman + LZSS constants (from akt.exe seg 0x47c).
	spMaxChar  = 7229  // 0x1c3d: 256 literals + 1 EOF + 6*1162 match codes
	spTwiceMax = 14457 // 0x3879: 2*spMaxChar - 1
	spMaxFreq  = 3500  // 0x0dac
	spRingSize = 23003 // 0x59db
	spSlotLen  = 1162  // 0x048a

	maxMembers = 65536
)

var (
	spBitLen   = [6]int{4, 6, 8, 10, 12, 14}
	spBaseDist = [6]int{0, 16, 80, 336, 1360, 5456}

	// Static English word/gram dictionary for method 2 (text), verbatim from AKT v0.70b5 DSEG.
	textQuads = [16]string{
		"that", "said", "with", "have", "this", "from", "whic", "were",
		"been", "what", "more", "ight", "your", "ever", "ould", "tion",
	}
	textTrigs = [33]string{
		"all", "and", "but", "dow", "ear", "ess", "for", "had",
		"hav", "her", "him", "his", "ing", "man", "mor", "not",
		"now", "ome", "one", "out", "she", "ter", "the", "too",
		"two", "was", "wer", "whi", "whe", "wit", "you", "any", "are",
	}
	textDigrams = [91]string{
		"th", "he", "in", "er", "an", "re", "nd", "at", "ou", "ed",
		"on", "ha", "en", "ng", "to", "as", "hi", "is", "it", "or",
		"ar", "es", "st", "te", "ve", "of", "se", "me", "ea", "ti",
		"ne", "ll", "sh", "wa", "nt", "le", "al", "ro", "no", "be",
		"el", "de", "ow", "om", "ur", "ri", "id", "ai", "ma", "ho",
		"ad", "li", "ly", "ee", "oo", "co", "ch", "ce", "ut", "ot",
		"wh", "lo", "wi", "fo", "ss", "sa", "we", "si", "pe", "ra",
		"ld", "wo", "us", "gh", "et", "im", "il", "la", "un", "ul",
		"so", "\r\n", "--", "__", "Th", "19", ", ", ". ", ": ", "; ", "qu",
	}
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for AKT (.akt) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "akt" }
func (f *Format) Name() string         { return "AKT Archive" }
func (f *Format) Extensions() []string { return []string{"akt"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name      string
	compSize  int64
	origSize  int64
	crc32     uint32
	modTime   time.Time
	method    byte
	extraByte byte
	mmLen     int64
	mmOff     int64
	dataOff   int64
}

func dosDateTime(dosDate, dosTime uint16) time.Time {
	if dosDate == 0 && dosTime == 0 {
		return time.Time{}
	}
	year := int((dosDate>>9)&0x7F) + 1980
	month := time.Month((dosDate >> 5) & 0x0F)
	day := int(dosDate & 0x1F)
	hour := int((dosTime >> 11) & 0x1F)
	minute := int((dosTime >> 5) & 0x3F)
	second := int(dosTime&0x1F) * 2
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, second, 0, time.UTC)
}

func methodName(m byte) string {
	switch m {
	case methodRaw:
		return "raw"
	case methodData:
		return "data"
	case methodText:
		return "text"
	default:
		return fmt.Sprintf("method-%d", m)
	}
}

func parseArchive(r io.ReaderAt, size int64) ([]member, byte, error) {
	if size < archiveHdrSize+1+entryFixedSize {
		return nil, 0, fmt.Errorf("akt: file too short (%d bytes)", size)
	}
	var head [archiveHdrSize]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, 0, err
	}
	if string(head[0:3]) != magic {
		return nil, 0, fmt.Errorf("akt: invalid magic %q", string(head[0:3]))
	}
	ver := head[3]
	if ver != 9 {
		return nil, 0, fmt.Errorf("akt: unsupported header version %d", ver)
	}

	pos := int64(archiveHdrSize)
	var members []member
	var hdr [entryFixedSize]byte

	for pos < size && len(members) < maxMembers {
		var pLenBuf [1]byte
		if _, err := r.ReadAt(pLenBuf[:], pos); err != nil {
			return nil, 0, err
		}
		pos++
		pathLen := int64(pLenBuf[0])
		if pos+pathLen+entryFixedSize > size {
			return nil, 0, fmt.Errorf("akt: truncated member header at %d", pos-1)
		}

		var dirPath string
		if pathLen > 0 {
			rawDir, err := archiveutil.ReadSlice(r, size, pos, pathLen)
			if err != nil {
				return nil, 0, err
			}
			dirPath = archiveutil.NormalizePath(string(rawDir))
			pos += pathLen
		}

		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, 0, err
		}
		pos += entryFixedSize

		fileName, err := archiveutil.CleanName(hdr[0:12])
		if err != nil {
			return nil, 0, fmt.Errorf("akt: invalid filename: %w", err)
		}
		fullName := fileName
		if dirPath != "" {
			if !strings.HasSuffix(dirPath, "/") {
				dirPath += "/"
			}
			fullName, err = archiveutil.CleanName([]byte(dirPath + fileName))
			if err != nil {
				return nil, 0, fmt.Errorf("akt: invalid path: %w", err)
			}
		}

		compSize := int64(binary.LittleEndian.Uint32(hdr[12:16]))
		origSize := int64(binary.LittleEndian.Uint32(hdr[16:20]))
		crcVal := binary.LittleEndian.Uint32(hdr[20:24])
		dosTime := binary.LittleEndian.Uint16(hdr[24:26])
		dosDate := binary.LittleEndian.Uint16(hdr[26:28])
		method := hdr[29]
		extraByte := hdr[30]
		mmLen := int64(binary.LittleEndian.Uint16(hdr[31:33]))

		if method > methodText {
			return nil, 0, fmt.Errorf("akt: unsupported method %d for %q", method, fullName)
		}
		if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
			return nil, 0, fmt.Errorf("akt: %s: %w", fullName, err)
		}
		if method == methodRaw && compSize != origSize {
			return nil, 0, fmt.Errorf("akt: stored member %q size mismatch (%d != %d)", fullName, compSize, origSize)
		}

		var mmOff int64
		var effectiveMMLen int64
		if method == methodData && origSize != 0 && origSize != 513216 && mmLen > 0 {
			mmOff = pos
			effectiveMMLen = mmLen
			pos += effectiveMMLen
		}

		dataOff := pos
		if compSize < 0 || dataOff+compSize > size {
			return nil, 0, fmt.Errorf("akt: member %q payload exceeds archive bounds", fullName)
		}
		pos = dataOff + compSize

		members = append(members, member{
			name:      fullName,
			compSize:  compSize,
			origSize:  origSize,
			crc32:     crcVal,
			modTime:   dosDateTime(dosDate, dosTime),
			method:    method,
			extraByte: extraByte,
			mmLen:     effectiveMMLen,
			mmOff:     mmOff,
			dataOff:   dataOff,
		})
	}

	if len(members) == 0 {
		return nil, 0, fmt.Errorf("akt: archive contains no members")
	}
	return members, ver, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	members, ver, err := parseArchive(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("v%d", ver),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		entries = append(entries, format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize + m.mmLen,
			ModTime:        m.modTime,
			Method:         methodName(m.method),
			CRC:            m.crc32,
			HasCRC:         true,
		})
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.origSize > 0 {
			if _, err := archiveutil.CheckOutputSize(m.origSize, 0); err != nil {
				return fmt.Errorf("akt: %s: %w", m.name, err)
			}
		}

		var out []byte
		switch {
		case m.origSize == 0:
			out = nil
		case m.method == methodRaw:
			out, err = archiveutil.ReadSlice(r, size, m.dataOff, m.compSize)
			if err != nil {
				return fmt.Errorf("akt: %s: %w", m.name, err)
			}
		default:
			raw, err := archiveutil.ReadSlice(r, size, m.dataOff, m.compSize)
			if err != nil {
				return fmt.Errorf("akt: %s: %w", m.name, err)
			}
			// Guard decompressed intermediate size against runaway streams.
			maxInterm := m.origSize + 4096
			if maxInterm > archiveutil.DefaultMaxMemberBytes {
				maxInterm = archiveutil.DefaultMaxMemberBytes
			}
			out, err = decompressSixpack(raw, int(maxInterm))
			if err != nil {
				return fmt.Errorf("akt: %s: %w", m.name, err)
			}

			switch m.method {
			case methodData:
				if m.origSize == 513216 {
					out = untranpose216(out)
				} else if m.mmLen > 0 {
					mmTable, err := archiveutil.ReadSlice(r, size, m.mmOff, m.mmLen)
					if err != nil {
						return fmt.Errorf("akt: %s: %w", m.name, err)
					}
					out = applyMMDeltaFilter(out, mmTable)
				}
			case methodText:
				out, err = expandTextDict(out, int(m.origSize))
				if err != nil {
					return fmt.Errorf("akt: %s: %w", m.name, err)
				}
			}

			// AKT stores the trailing byte in header+30 when the SIXPACK encoder
			// stops 1 byte short of origSize.
			if int64(len(out))+1 == m.origSize {
				out = append(out, m.extraByte)
			}
		}

		if int64(len(out)) != m.origSize {
			return fmt.Errorf("akt: %s: decoded size %d != expected %d", m.name, len(out), m.origSize)
		}
		if m.origSize > 0 {
			if gotCRC := crc32.ChecksumIEEE(out); gotCRC != m.crc32 {
				return fmt.Errorf("akt: %s: CRC-32 mismatch (got 0x%08x, want 0x%08x)", m.name, gotCRC, m.crc32)
			}
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(out)),
			CompressedSize: m.compSize + m.mmLen,
			ModTime:        m.modTime,
			Method:         methodName(m.method),
			CRC:            m.crc32,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}

// decompressSixpack decodes AKT's modified Philip Gage SIXPACK stream
// (23,003-byte LZSS ring buffer + 7,229-symbol adaptive Huffman tree).
func decompressSixpack(src []byte, maxOut int) ([]byte, error) {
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

	pos := 0
	var word uint16
	bitsLeft := 0

	nextBit := func() (uint16, bool) {
		if bitsLeft == 0 {
			if pos+2 <= len(src) {
				word = binary.LittleEndian.Uint16(src[pos : pos+2])
				pos += 2
			} else if pos < len(src) {
				word = uint16(src[pos])
				pos++
			} else {
				return 0, false
			}
			bitsLeft = 15
		} else {
			bitsLeft--
		}
		var b uint16
		if word > 0x7FFF {
			b = 1
		}
		word <<= 1
		return b, true
	}

	readBits := func(n int) (int, bool) {
		val := 0
		for i := 0; i < n; i++ {
			b, ok := nextBit()
			if !ok {
				return 0, false
			}
			if b != 0 {
				val |= 1 << uint(i)
			}
		}
		return val, true
	}

	ring := make([]byte, spRingSize)
	rpos := 0
	capHint := maxOut
	if capHint > 65536 {
		capHint = 65536
	}
	out := make([]byte, 0, capHint)

	for {
		node := uint16(1)
		for node < spMaxChar {
			b, ok := nextBit()
			if !ok {
				return nil, fmt.Errorf("unexpected EOF in SIXPACK Huffman stream")
			}
			if b != 0 {
				node = right[node]
			} else {
				node = left[node]
			}
		}
		sym := node - spMaxChar
		updateModel(sym)

		if sym == 256 {
			return out, nil
		}
		if sym < 256 {
			if len(out) >= maxOut {
				return nil, fmt.Errorf("SIXPACK output exceeds limit %d", maxOut)
			}
			b := byte(sym)
			out = append(out, b)
			ring[rpos] = b
			rpos++
			if rpos == spRingSize {
				rpos = 0
			}
			continue
		}

		t := int(sym) - 257
		slot := t / spSlotLen
		if slot < 0 || slot >= len(spBitLen) {
			return nil, fmt.Errorf("invalid SIXPACK distance slot %d", slot)
		}
		length := (t % spSlotLen) + 3
		extra, ok := readBits(spBitLen[slot])
		if !ok {
			return nil, fmt.Errorf("unexpected EOF reading SIXPACK match offset")
		}
		dist := extra + length + spBaseDist[slot]
		if dist <= 0 || dist > spRingSize {
			return nil, fmt.Errorf("invalid SIXPACK match distance %d", dist)
		}
		if len(out)+length > maxOut {
			return nil, fmt.Errorf("SIXPACK match exceeds output limit %d", maxOut)
		}
		srcIdx := rpos - dist
		if srcIdx < 0 {
			srcIdx += spRingSize
		}
		for i := 0; i < length; i++ {
			b := ring[srcIdx]
			out = append(out, b)
			ring[rpos] = b
			rpos++
			if rpos == spRingSize {
				rpos = 0
			}
			srcIdx++
			if srcIdx == spRingSize {
				srcIdx = 0
			}
		}
	}
}

// expandTextDict reverses AKT v9's method 2 static English word/gram substitution.
func expandTextDict(in []byte, maxOut int) ([]byte, error) {
	capHint := maxOut
	if capHint > 65536 {
		capHint = 65536
	}
	out := make([]byte, 0, capHint)
	for _, b := range in {
		switch {
		case b >= 0x0E && b <= 0x19:
			out = append(out, textQuads[b-0x0E]...)
		case b >= 0x1B && b <= 0x1E:
			out = append(out, textQuads[b-0x0F]...)
		case b >= 0x80 && b <= 0xDA:
			out = append(out, textDigrams[b-0x80]...)
		case b >= 0xDB && b <= 0xFB:
			out = append(out, textTrigs[b-0xDB]...)
		default:
			out = append(out, b)
		}
		if len(out) > maxOut+1 {
			return nil, fmt.Errorf("text expansion exceeds declared size %d", maxOut)
		}
	}
	return out, nil
}

// applyMMDeltaFilter reverses AKT's per-4096-byte-block delta-N multimedia filter.
func applyMMDeltaFilter(data, steps []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	for blk := 0; blk*4096 < len(out); blk++ {
		if blk >= len(steps) {
			break
		}
		step := int(steps[blk])
		if step == 0 {
			continue
		}
		start := blk * 4096
		end := start + 4096
		if end > len(out) {
			end = len(out)
		}
		archiveutil.UndoDelta(out[start:end], step)
	}
	return out
}

// untranpose216 reverses AKT's 216x100 column-to-row block transpose used for
// 513,216-byte method 1 entries.
func untranpose216(data []byte) []byte {
	const blockLen = 216 * 100 // 0x5460
	out := make([]byte, len(data))
	for off := 0; off < len(data); off += blockLen {
		end := off + blockLen
		if end > len(data) {
			end = len(data)
		}
		n := end - off
		src := data[off:end]
		dst := out[off:end]
		k := 0
		for col := 0; col < 216; col++ {
			for row := 0; row < 100; row++ {
				idx := row*216 + col
				if idx >= n {
					break
				}
				dst[idx] = src[k]
				k++
			}
		}
	}
	return out
}
