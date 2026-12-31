// Package wraptor implements extraction for Bill Lucier's Commodore 64/128
// WRAptor (.wra / .wr3) archives ("\xFFBL\xFF" dynamic-width LZSS), emitting
// raw C64 SEQ/PRG/USR files and Convert 2.5 (.cvt) containers for GEOS files.
package wraptor

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic = "\xffBL\xff"

	typeSEQ  = 1
	typePRG  = 2
	typeUSR  = 3
	typeGEOS = 4

	geosStructVLIR = 1
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Commodore 64/128 WRAptor archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "wraptor" }
func (f *Format) Name() string         { return "Commodore 64 WRAptor" }
func (f *Format) Extensions() []string { return []string{"wra", "wr3"} }
func (f *Format) Headerless() bool     { return false }

type extractedMember struct {
	name     string
	method   string
	compSize int64
	data     []byte
}

func decompressLZSS(data []byte, startOff int) ([]byte, int, error) {
	bp := startOff
	bitp := 7
	getBits := func(n int) (int, error) {
		res := 0
		for i := 0; i < n; i++ {
			if bp >= len(data) {
				return 0, io.ErrUnexpectedEOF
			}
			bit := int((data[bp] >> uint(bitp)) & 1)
			res = (res << 1) | bit
			bitp--
			if bitp < 0 {
				bitp = 7
				bp++
			}
		}
		return res, nil
	}

	var out []byte
	readBits := 8
	for {
		tb, err := getBits(1)
		if err != nil {
			return nil, 0, err
		}
		if tb == 0 {
			b, err := getBits(8)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, byte(b))
		} else {
			dictOff, err := getBits(readBits)
			if err != nil {
				return nil, 0, err
			}
			if dictOff == 0 {
				flag, err := getBits(1)
				if err != nil {
					return nil, 0, err
				}
				if flag == 0 {
					break
				}
				readBits++
				if readBits > 24 {
					return nil, 0, fmt.Errorf("wraptor: bit width overflow")
				}
			} else {
				repLen, err := getBits(5)
				if err != nil {
					return nil, 0, err
				}
				for i := 0; i < repLen; i++ {
					srcIdx := dictOff - 1 + i
					if srcIdx < len(out) {
						out = append(out, out[srcIdx])
					} else {
						out = append(out, 0)
					}
				}
			}
		}
		if int64(len(out)) > archiveutil.DefaultMaxMemberBytes {
			return nil, 0, fmt.Errorf("wraptor: output exceeds safety limit")
		}
	}

	endPos := bp
	if bitp < 7 {
		endPos++
	}
	return out, endPos, nil
}

func sanitizeName(raw string) string {
	var sb strings.Builder
	for _, c := range raw {
		if c < 0x20 || strings.ContainsRune(`<>:"/\|?*`, c) {
			sb.WriteByte('_')
		} else {
			sb.WriteRune(c)
		}
	}
	s := strings.TrimSpace(sb.String())
	if s == "" {
		return "unnamed"
	}
	return s
}

func buildGEOSCVT(name string, dec []byte) ([]byte, error) {
	if len(dec) < 9 {
		return nil, fmt.Errorf("wraptor: GEOS entry too short (%d bytes)", len(dec))
	}
	hdr := dec[:9]
	structure := hdr[0]

	var info [254]byte
	copy(info[:], dec[9:])

	var dirEntry [30]byte
	if info[0x42] != 0 {
		dirEntry[0] = info[0x42]
	} else {
		dirEntry[0] = 0x83
	}
	dirEntry[1] = 0x01
	dirEntry[2] = 0x01
	for i := 0; i < 16; i++ {
		if i < len(name) {
			dirEntry[3+i] = name[i]
		} else {
			dirEntry[3+i] = 0xa0
		}
	}
	dirEntry[19] = 0x01
	dirEntry[20] = 0x02
	copy(dirEntry[21:30], hdr)

	var out bytes.Buffer
	out.Write(dirEntry[:])
	out.Write(info[:])
	if structure == geosStructVLIR {
		var recTable [254]byte
		if len(dec) > 9+254 {
			copy(recTable[:], dec[9+254:])
		}
		out.Write(recTable[:])
		if len(dec) > 9+254+254 {
			out.Write(dec[9+254+254:])
		}
	} else if len(dec) > 9+254 {
		out.Write(dec[9+254:])
	}
	return out.Bytes(), nil
}

func parseArchive(r io.ReaderAt, size int64) ([]extractedMember, error) {
	if size < 8 {
		return nil, fmt.Errorf("wraptor: file too short")
	}
	var lead [4]byte
	if _, err := r.ReadAt(lead[:], 0); err != nil {
		return nil, err
	}
	if string(lead[:]) != magic {
		return nil, fmt.Errorf("wraptor: invalid magic")
	}
	data, err := archiveutil.ReadSlice(r, size, 0, size)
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

	var members []extractedMember
	pos := 0
	for pos+4 <= len(data) {
		if string(data[pos:pos+4]) != magic {
			return nil, fmt.Errorf("wraptor: expected signature at offset %d", pos)
		}
		nameStart := pos + 4
		nulRel := bytes.IndexByte(data[nameStart:], 0)
		if nulRel <= 0 || nulRel > 64 || nameStart+nulRel+2 > len(data) {
			return nil, fmt.Errorf("wraptor: invalid entry header at %d", pos)
		}
		rawName := string(data[nameStart : nameStart+nulRel])
		ftype := data[nameStart+nulRel+1]
		if ftype < typeSEQ || ftype > typeGEOS {
			return nil, fmt.Errorf("wraptor: invalid file type %d at %d", ftype, pos)
		}
		compStart := nameStart + nulRel + 2

		dec, endPos, err := decompressLZSS(data, compStart)
		if err != nil {
			return nil, fmt.Errorf("wraptor: entry %q LZSS decode failed: %w", rawName, err)
		}

		// Trailing 2-byte checksum follows the LZSS bitstream.
		nextPos := endPos + 2
		if nextPos > len(data) {
			nextPos = len(data)
		}
		compSize := int64(endPos - compStart)

		safe := sanitizeName(rawName)
		var outData []byte
		var ext, method string

		isGEOS := ftype == typeGEOS ||
			(ftype == typeUSR && len(dec) > 11 && dec[1] != 0 && dec[9] == 0x03 && dec[10] == 0x15)
		if isGEOS {
			outData, err = buildGEOSCVT(rawName, dec)
			if err != nil {
				return nil, err
			}
			ext = ".cvt"
			method = "LZSS-GEOS"
		} else {
			outData = dec
			switch ftype {
			case typeSEQ:
				ext = ".seq"
				method = "LZSS-SEQ"
			case typePRG:
				ext = ".prg"
				method = "LZSS-PRG"
			case typeUSR:
				if len(dec) >= 9 && (dec[0] == 0 || dec[0] == 1) && dec[1] == 0 &&
					dec[2] < 100 && dec[3] < 100 && dec[4] < 100 && dec[5] < 100 && dec[6] < 100 {
					outData = dec[9:]
				}
				ext = ".usr"
				method = "LZSS-USR"
			}
		}

		finalName := safe
		if !strings.HasSuffix(strings.ToLower(finalName), ext) {
			finalName += ext
		}
		clean, err := archiveutil.CleanName([]byte(finalName))
		if err != nil || clean == "" {
			clean = fmt.Sprintf("file_%d%s", len(members)+1, ext)
		}
		members = append(members, extractedMember{
			name:     unique(clean),
			method:   method,
			compSize: compSize,
			data:     outData,
		})

		pos = nextPos
		if pos == len(data) {
			break
		}
		if pos+4 > len(data) && len(data)-pos <= 2 {
			break
		}
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("wraptor: no entries found")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 8 {
		return format.ProbeResult{}
	}
	var head [72]byte
	n := int64(len(head))
	if size < n {
		n = size
	}
	if _, err := r.ReadAt(head[:n], 0); err != nil {
		return format.ProbeResult{}
	}
	if string(head[0:4]) != magic {
		return format.ProbeResult{}
	}
	nul := bytes.IndexByte(head[4:n], 0)
	if nul <= 0 || 4+nul+2 > int(n) {
		return format.ProbeResult{}
	}
	ftype := head[4+nul+1]
	if ftype < typeSEQ || ftype > typeGEOS {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "WRA",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           int64(len(m.data)),
			CompressedSize: m.compSize,
			Method:         m.method,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(len(m.data)),
			CompressedSize: m.compSize,
			Method:         m.method,
		}, bytes.NewReader(m.data)); err != nil {
			return err
		}
	}
	return nil
}
