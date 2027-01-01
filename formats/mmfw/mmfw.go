// Package mmfw implements native extraction for Microsoft Multimedia Framework
// (MMFW) resource archive containers (Pictures, Sounds, Movies, Blobs, Films, Scripts).
package mmfw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	mmfwTypeBlobs = iota + 1
	mmfwTypePictures
	mmfwTypeSounds
	mmfwTypeMovies
	mmfwTypeFilms
	mmfwTypeScript
	mmfwTypeScripts
	mmfwType3Script

	maxResources = 65535
)

var typeNames = [...]string{
	"Blobs", "Pictures", "Sounds", "Movies",
	"Films", "Script", "Scripts", "3 Script",
}

func init() {
	format.Register(&Format{})
}

type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "mmfw" }
func (f *Format) Name() string         { return "Microsoft Multimedia Framework Archive" }
func (f *Format) Extensions() []string { return []string{"mmp", "cpk", "pic", "snd"} }
func (f *Format) Headerless() bool     { return false }

type resource struct {
	name   string
	offset int64
	size   int64
}

func detectMMFW(hdr []byte) (mmfwType int, isLE bool, ver uint16, ok bool) {
	if len(hdr) < 22 {
		return 0, false, 0, false
	}
	if string(hdr[0:5]) != "MMFW " {
		return 0, false, 0, false
	}
	en := binary.BigEndian.Uint16(hdr[16:18])
	if en != 0x4D4D && en != 0x4949 {
		return 0, false, 0, false
	}
	isLE = en == 0x4949
	for i, name := range typeNames {
		t := i + 1
		if isLE && t != mmfwTypeScript && t != mmfwTypeScripts && t != mmfwType3Script {
			continue
		}
		sig := append([]byte(name), 0)
		if len(sig) <= 11 && bytes.HasPrefix(hdr[5:16], sig) {
			if isLE {
				ver = binary.LittleEndian.Uint16(hdr[18:20])
			} else {
				ver = binary.BigEndian.Uint16(hdr[18:20])
			}
			return t, isLE, ver, true
		}
	}
	return 0, false, 0, false
}

func getU16(r io.ReaderAt, size, off int64, isLE bool) (uint16, error) {
	b, err := archiveutil.ReadSlice(r, size, off, 2)
	if err != nil {
		return 0, err
	}
	if isLE {
		return binary.LittleEndian.Uint16(b), nil
	}
	return binary.BigEndian.Uint16(b), nil
}

func getU32(r io.ReaderAt, size, off int64, isLE bool) (uint32, error) {
	b, err := archiveutil.ReadSlice(r, size, off, 4)
	if err != nil {
		return 0, err
	}
	if isLE {
		return binary.LittleEndian.Uint32(b), nil
	}
	return binary.BigEndian.Uint32(b), nil
}

type layoutResult struct {
	numResources int
	offsets      []int64
	namesPos     int64
}

func tryLayout(r io.ReaderAt, size, startPos int64, isLE bool, dscrp string) (*layoutResult, bool) {
	if startPos <= 0 || startPos >= size {
		return nil, false
	}
	pos := startPos
	var numRes int
	var offPos, namesPos int64
	var firstOff int64

	for i := 0; i < len(dscrp); i++ {
		switch dscrp[i] {
		case ' ', '.':
			// '.' marks expected start of data segment (informational)
		case 'a':
			i++
			if i >= len(dscrp) {
				return nil, false
			}
			pos += int64(numRes) * int64(dscrp[i]-'0')
		case 'b':
			i++
			if i >= len(dscrp) {
				return nil, false
			}
			pos += int64(dscrp[i] - '0')
		case 'c':
			v, err := getU16(r, size, pos, isLE)
			if err != nil || v == 0 || int(v) > maxResources {
				return nil, false
			}
			numRes = int(v)
			pos += 2
		case 'd':
			pos += int64(numRes) * 4
		case 'f', 'g', 'p':
			pos += int64(numRes)
		case 'h', 'q':
			pos += int64(numRes) * 2
		case 'o':
			offPos = pos
			v, err := getU32(r, size, pos, isLE)
			if err != nil {
				return nil, false
			}
			firstOff = int64(v)
			pos += int64(numRes+1) * 4
		case 'n':
			namesPos = pos
			pos += int64(numRes) * 32
		case 'P':
			v, err := getU16(r, size, pos, isLE)
			if err != nil {
				return nil, false
			}
			pos += 2 + int64(v)*1024
		default:
			return nil, false
		}
		if pos > size {
			return nil, false
		}
	}

	if numRes == 0 || offPos == 0 {
		return nil, false
	}
	tableBytes := int64(numRes+1) * 4
	if offPos+tableBytes > size || firstOff < offPos+tableBytes {
		return nil, false
	}
	rawOffs, err := archiveutil.ReadSlice(r, size, offPos, tableBytes)
	if err != nil {
		return nil, false
	}
	offs := make([]int64, numRes+1)
	for i := 0; i <= numRes; i++ {
		if isLE {
			offs[i] = int64(binary.LittleEndian.Uint32(rawOffs[i*4 : (i+1)*4]))
		} else {
			offs[i] = int64(binary.BigEndian.Uint32(rawOffs[i*4 : (i+1)*4]))
		}
		if offs[i] > size {
			return nil, false
		}
		if i > 0 && offs[i] < offs[i-1] {
			return nil, false
		}
	}
	return &layoutResult{
		numResources: numRes,
		offsets:      offs,
		namesPos:     namesPos,
	}, true
}

func parseArchive(r io.ReaderAt, size int64) ([]resource, string, error) {
	if size < 32 {
		return nil, "", errors.New("mmfw: file too short")
	}
	hdr, err := archiveutil.ReadSlice(r, size, 0, 32)
	if err != nil {
		return nil, "", err
	}
	mtype, isLE, ver, ok := detectMMFW(hdr)
	if !ok {
		return nil, "", errors.New("mmfw: invalid signature")
	}

	var rcPos int64
	switch ver {
	case 0:
		rcPos = 102
	case 1:
		rcPos = 30
	default:
		if hdr[21] == 0 {
			rcPos = 26
		} else {
			rcPos = 34
		}
	}

	var lay *layoutResult
	try := func(pos int64, d string) bool {
		if lay != nil {
			return true
		}
		if res, ok := tryLayout(r, size, pos, isLE, d); ok {
			lay = res
			return true
		}
		return false
	}

	switch mtype {
	case mmfwTypePictures:
		switch {
		case ver == 0:
			try(rcPos, "codhna4a4qP.")
		case ver == 1:
			try(rcPos, "cob2na4b2fgda4pP.")
		case ver == 2 && rcPos == 26:
			try(rcPos, "cona4hda4qP.")
		case ver == 2 && rcPos == 34:
			try(rcPos, "cob2na4b2fgda4pP.")
		case ver == 3 && rcPos == 26:
			try(rcPos, "cona4fda4pP.")
		case ver == 3 && rcPos == 34:
			try(rcPos, "cob2na4b2fgda4pP.")
		}
	case mmfwTypeSounds:
		switch ver {
		case 1:
			try(rcPos, "cob2na4b2f.")
		case 2:
			try(rcPos, "cona4h.")
		case 3:
			try(rcPos, "cona4f.")
		}
	case mmfwTypeScript:
		if ver == 1 && !isLE {
			try(rcPos, "co")
		} else if (ver == 1 && isLE) || (ver == 2 && rcPos == 26) {
			try(26, "cb2o")
		}
	case mmfwType3Script:
		if ver == 2 && isLE {
			try(34, "co")
		}
	case mmfwTypeScripts:
		if ver == 3 && (isLE || rcPos == 34) {
			try(34, "co")
		}
	}

	isScript := mtype == mmfwTypeScript || mtype == mmfwTypeScripts || mtype == mmfwType3Script
	if lay == nil && ver >= 1 && !isScript {
		if rcPos == 26 {
			try(rcPos, "con")
		} else {
			try(rcPos, "cob2n")
		}
	}
	if lay == nil {
		return nil, "", errors.New("mmfw: unrecognized table layout")
	}

	var nameBuf []byte
	if lay.namesPos > 0 && lay.namesPos+int64(lay.numResources)*32 <= size {
		nameBuf, _ = archiveutil.ReadSlice(r, size, lay.namesPos, int64(lay.numResources)*32)
	}

	usedNames := make(map[string]int, lay.numResources)
	res := make([]resource, 0, lay.numResources)
	for i := 0; i < lay.numResources; i++ {
		off := lay.offsets[i]
		length := lay.offsets[i+1] - off
		var rawName string
		if nameBuf != nil {
			nb := nameBuf[i*32 : (i+1)*32]
			if nul := bytes.IndexByte(nb, 0); nul >= 0 {
				nb = nb[:nul]
			}
			rawName = strings.TrimSpace(string(nb))
		}
		clean, err := archiveutil.CleanName([]byte(rawName))
		if err != nil || clean == "" {
			clean = fmt.Sprintf("resource_%04d.bin", i)
		}
		key := strings.ToLower(clean)
		if cnt := usedNames[key]; cnt > 0 {
			clean = fmt.Sprintf("%s_%d", clean, cnt)
		}
		usedNames[key]++
		res = append(res, resource{
			name:   clean,
			offset: off,
			size:   length,
		})
	}
	return res, typeNames[mtype-1], nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	res, variant, err := parseArchive(r, size)
	if err != nil || len(res) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	res, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(res))
	for i, item := range res {
		out[i] = format.Entry{
			Name:           item.name,
			Size:           item.size,
			CompressedSize: item.size,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	res, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, item := range res {
		if item.size > 0 {
			if _, err := archiveutil.CheckOutputSize(item.size, 0); err != nil {
				return fmt.Errorf("mmfw: %s: %w", item.name, err)
			}
		}
		data, err := archiveutil.ReadSlice(r, size, item.offset, item.size)
		if err != nil {
			return fmt.Errorf("mmfw: %s: %w", item.name, err)
		}
		entry := format.Entry{
			Name:           item.name,
			Size:           item.size,
			CompressedSize: item.size,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
