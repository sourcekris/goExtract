package crunch

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/rle90"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic0 = 0x76
	magic1 = 0xfe

	tableSize   = 4096
	xlatblSize  = 5003
	noPred      = 0x3fff
	emptySlot   = 0x8000
	referenced  = 0x2000
	imPred      = 0x7fff
	eofCode     = 0x100
	resetCode   = 0x101
	nullCode    = 0x102
	spareCode   = 0x103
)

func init() {
	format.Register(&Format{})
}

// Format implements CP/M Crunch v1 & v2 (76 FE / .zzz) extraction.
type Format struct{}

func (f *Format) ID() string           { return "crunch" }
func (f *Format) Name() string         { return "CP/M Crunch (LZW+RLE90)" }
func (f *Format) Extensions() []string { return []string{"zzz", "crn"} }
func (f *Format) Headerless() bool     { return false }

type crunchHeader struct {
	name        string
	verRef      byte
	verSig      byte
	oldVersion  bool
	hasChecksum bool
	dataOffset  int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "v2"
	if hdr.oldVersion {
		variant = "v1"
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func parseHeader(r io.ReaderAt, size int64) (*crunchHeader, error) {
	if size < 9 {
		return nil, fmt.Errorf("crunch: file too small (%d bytes)", size)
	}
	scanLen := size
	if scanLen > 320 {
		scanLen = 320
	}
	buf := make([]byte, scanLen)
	if _, err := r.ReadAt(buf, 0); err != nil {
		return nil, err
	}
	if buf[0] != magic0 || buf[1] != magic1 {
		return nil, fmt.Errorf("crunch: invalid magic %02x %02x", buf[0], buf[1])
	}
	if buf[2] == 0 {
		return nil, fmt.Errorf("crunch: empty filename")
	}

	nulIdx := bytes.IndexByte(buf[2:], 0)
	if nulIdx < 0 {
		return nil, fmt.Errorf("crunch: unterminated filename")
	}
	fnEnd := 2 + nulIdx
	if int64(fnEnd+5) > size {
		return nil, fmt.Errorf("crunch: truncated metadata header")
	}

	verRef := buf[fnEnd+1]
	verSig := buf[fnEnd+2]
	errDetect := buf[fnEnd+3]
	if verRef < 0x10 || verRef > 0x2f || verSig < 0x10 || verSig > 0x2f {
		return nil, fmt.Errorf("crunch: invalid revision bytes 0x%02x 0x%02x", verRef, verSig)
	}

	name := cleanCPMName(buf[2:fnEnd])
	if name == "" {
		return nil, fmt.Errorf("crunch: invalid filename")
	}

	return &crunchHeader{
		name:        name,
		verRef:      verRef,
		verSig:      verSig,
		oldVersion:  (verSig & 0xf0) == 0x10,
		hasChecksum: errDetect == 0,
		dataOffset:  int64(fnEnd + 5),
	}, nil
}

func cleanCPMName(raw []byte) string {
	var b strings.Builder
	foundDot := false
	extChars := 0
	inComment := false
	for _, c := range raw {
		c &= 0x7f
		if c == 0x01 {
			break
		}
		if inComment {
			if c == ']' {
				inComment = false
			}
			continue
		}
		if c == '[' {
			inComment = true
			continue
		}
		if foundDot && extChars >= 3 {
			continue
		}
		if c < 0x20 || c > 0x7e {
			return ""
		}
		b.WriteByte(c)
		if foundDot {
			extChars++
		} else if c == '.' {
			foundDot = true
		}
	}
	name := strings.TrimRight(b.String(), " ")
	if strings.HasSuffix(name, ".") && !strings.HasSuffix(name, "..") {
		name = strings.TrimSuffix(name, ".")
	}
	return name
}

type tableEntry struct {
	pred uint16
	suff byte
}

type v2Decoder struct {
	lastpr  uint16
	entry   uint16
	xlatbl  [xlatblSize]uint16
	table   [tableSize]tableEntry
	stack   [tableSize]byte
	codlen  int
	fulflg  byte
	entflg  bool
	finchar byte
	out     *bytes.Buffer
}

func (d *v2Decoder) init() {
	d.entry = 0
	d.fulflg = 0
	d.codlen = 9
	d.entflg = true
	for i := range d.xlatbl {
		d.xlatbl[i] = emptySlot
	}
	for i := 0; i < 256; i++ {
		d.enterx(noPred, byte(i))
	}
	for i := 0; i < 4; i++ {
		d.enterx(imPred, 0)
	}
}

func (d *v2Decoder) enterx(pred uint16, suff byte) error {
	if int(d.entry) >= tableSize {
		return nil
	}
	idx := ((((int(pred) >> 4) & 0xff) ^ int(suff)) | ((int(pred) & 0xf) << 8)) + 1
	step := idx - xlatblSize
	probes := 0
	for d.xlatbl[idx] != emptySlot {
		idx += step
		if idx < 0 || idx >= xlatblSize {
			idx += xlatblSize
		}
		probes++
		if probes > xlatblSize {
			return errors.New("crunch: hash table full")
		}
	}
	d.xlatbl[idx] = d.entry
	d.table[d.entry] = tableEntry{pred: pred, suff: suff}
	d.entry++

	if int(d.entry) >= (1<<uint(d.codlen))-1 {
		if d.codlen < 12 {
			d.codlen++
		} else {
			d.fulflg++
		}
	}
	return nil
}

func (d *v2Decoder) entfil(pred uint16, suff byte) {
	idx := ((((int(pred) >> 4) & 0xff) ^ int(suff)) | ((int(pred) & 0xf) << 8)) + 1
	step := idx - xlatblSize
	probes := 0
	for d.xlatbl[idx] != emptySlot {
		ep := &d.table[d.xlatbl[idx]]
		if (ep.pred & referenced) == 0 {
			ep.pred = pred
			ep.suff = suff
			return
		}
		idx += step
		if idx < 0 || idx >= xlatblSize {
			idx += xlatblSize
		}
		probes++
		if probes > xlatblSize {
			return
		}
	}
}

func (d *v2Decoder) decodeCode(code uint16) (bool, error) {
	if int(code) >= tableSize {
		return false, fmt.Errorf("crunch: code %d out of range", code)
	}
	if code >= d.entry {
		d.entflg = true
		if err := d.enterx(d.lastpr, d.finchar); err != nil {
			return false, err
		}
	}
	d.table[code].pred |= referenced

	sp := 0
	cur := int(code)
	for cur > 255 {
		if sp >= tableSize {
			return false, errors.New("crunch: decode stack overflow")
		}
		d.stack[sp] = d.table[cur].suff
		sp++
		cur = int(d.table[cur].pred & 0xfff)
	}
	d.finchar = d.table[cur].suff
	d.out.WriteByte(d.finchar)
	for sp > 0 {
		sp--
		d.out.WriteByte(d.stack[sp])
	}
	return d.entflg, nil
}

func decodeV2(br *bitreader.MSBReader) ([]byte, error) {
	var raw bytes.Buffer
	d := &v2Decoder{out: &raw}
	d.init()

	var pred uint16 = noPred
	for {
		d.lastpr = pred
		c, err := br.ReadBits(d.codlen)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return nil, err
		}
		pred = uint16(c)
		switch pred {
		case eofCode:
			return raw.Bytes(), nil
		case resetCode:
			pred = noPred
			d.init()
		case nullCode, spareCode:
			pred = d.lastpr
		default:
			if d.fulflg != 2 {
				inhibit, err := d.decodeCode(pred)
				if err != nil {
					return nil, err
				}
				if !inhibit {
					if err := d.enterx(d.lastpr, d.finchar); err != nil {
						return nil, err
					}
				} else {
					d.entflg = false
				}
			} else {
				if _, err := d.decodeCode(pred); err != nil {
					return nil, err
				}
				d.entfil(d.lastpr, d.finchar)
			}
		}
	}
	return raw.Bytes(), nil
}

func decodeV1(br *bitreader.MSBReader) ([]byte, error) {
	var xlatbl [tableSize]uint16
	var table [tableSize]tableEntry
	var stack [tableSize]byte
	var entryCount int

	for i := range xlatbl {
		xlatbl[i] = emptySlot
	}
	table[0].pred = noPred
	for i := 1; i < tableSize; i++ {
		table[i].pred = emptySlot
	}

	enterOld := func(pred uint16, suff byte) error {
		var hashval int
		if pred == noPred && suff == 0 {
			hashval = 0x800
		} else {
			a := (int(pred) + int(suff)) | 0x800
			a &= 0x1fff
			hv := a >> 1
			hashval = ((hv * (hv + (a & 1))) >> 4) & 0xfff
		}
		steps := 0
		for xlatbl[hashval] != emptySlot {
			hashval = int(xlatbl[hashval])
			steps++
			if steps > tableSize {
				return errors.New("crunch v1: hash cycle")
			}
		}
		if table[hashval].pred != emptySlot {
			lastHash := hashval
			hashval = (hashval + 101) & 0xfff
			found := false
			for a := 0; a < tableSize; a++ {
				if table[hashval].pred == emptySlot {
					found = true
					break
				}
				hashval = (hashval + 1) & 0xfff
			}
			if !found {
				return errors.New("crunch v1: table full")
			}
			xlatbl[lastHash] = uint16(hashval)
		}
		table[hashval] = tableEntry{pred: pred, suff: suff}
		entryCount++
		return nil
	}

	for i := 0; i < 256; i++ {
		if err := enterOld(noPred, byte(i)); err != nil {
			return nil, err
		}
	}

	var raw bytes.Buffer
	var pred uint16 = noPred
	var lastpr uint16
	var finchar byte

	for {
		lastpr = pred
		c, err := br.ReadBits(12)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return nil, err
		}
		pred = uint16(c)
		if pred == 0 {
			break
		}
		if int(pred) >= tableSize {
			return nil, fmt.Errorf("crunch v1: invalid code %d", pred)
		}
		kwkwk := table[pred].pred == emptySlot
		cur := pred
		if kwkwk {
			cur = lastpr
			if int(cur) >= tableSize {
				return nil, errors.New("crunch v1: invalid KwKwK predecessor")
			}
		}

		sp := 0
		for table[cur].pred < tableSize {
			if sp >= tableSize-2 {
				return nil, errors.New("crunch v1: stack overflow")
			}
			stack[sp] = table[cur].suff
			sp++
			cur = table[cur].pred
		}
		if table[cur].pred != emptySlot {
			stack[sp] = table[cur].suff
			sp++
		}
		if sp == 0 {
			return nil, errors.New("crunch v1: empty code expansion")
		}
		finchar = stack[sp-1]
		for sp > 0 {
			sp--
			raw.WriteByte(stack[sp])
		}
		if kwkwk {
			raw.WriteByte(finchar)
		}
		if entryCount < tableSize-1 && lastpr != noPred {
			if err := enterOld(lastpr, finchar); err != nil {
				return nil, err
			}
		}
	}
	return raw.Bytes(), nil
}

func decodePayload(r io.ReaderAt, size int64, hdr *crunchHeader) ([]byte, uint16, error) {
	sr := io.NewSectionReader(r, hdr.dataOffset, size-hdr.dataOffset)
	br := bitreader.NewMSB(sr)

	var lzwBytes []byte
	var err error
	if hdr.oldVersion {
		lzwBytes, err = decodeV1(br)
	} else {
		lzwBytes, err = decodeV2(br)
	}
	if err != nil {
		return nil, 0, err
	}

	raw, err := io.ReadAll(rle90.NewReaderType2(bytes.NewReader(lzwBytes)))
	if err != nil {
		return nil, 0, fmt.Errorf("crunch: rle90 decode: %w", err)
	}

	calcSum := crc16.Sum16(raw)
	if hdr.hasChecksum {
		br.AlignByte()
		lo, err1 := br.ReadBits(8)
		hi, err2 := br.ReadBits(8)
		if err1 == nil && err2 == nil {
			want := uint16(lo | (hi << 8))
			if calcSum != want {
				return nil, 0, fmt.Errorf("crunch: checksum mismatch for %q (expected 0x%04X, got 0x%04X)", hdr.name, want, calcSum)
			}
		}
	}
	return raw, calcSum, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	raw, sum, err := decodePayload(r, size, hdr)
	if err != nil {
		return nil, err
	}
	method := "Crunch v2 (LZW+RLE90)"
	if hdr.oldVersion {
		method = "Crunch v1 (LZW+RLE90)"
	}
	return []format.Entry{{
		Name:           hdr.name,
		Size:           int64(len(raw)),
		CompressedSize: size - hdr.dataOffset,
		Method:         method,
		CRC:            uint32(sum),
		HasCRC:         hdr.hasChecksum,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	raw, sum, err := decodePayload(r, size, hdr)
	if err != nil {
		return err
	}
	method := "Crunch v2 (LZW+RLE90)"
	if hdr.oldVersion {
		method = "Crunch v1 (LZW+RLE90)"
	}
	entry := format.Entry{
		Name:           hdr.name,
		Size:           int64(len(raw)),
		CompressedSize: size - hdr.dataOffset,
		Method:         method,
		CRC:            uint32(sum),
		HasCRC:         hdr.hasChecksum,
	}
	return sink.WriteEntry(entry, bytes.NewReader(raw))
}
