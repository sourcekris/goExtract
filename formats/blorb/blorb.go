// Package blorb implements extraction for Interactive Fiction Blorb (IFF
// "FORM....IFRS") resource archives per the Blorb 2.0.4 specification.
package blorb

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Interactive Fiction Blorb archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "blorb" }
func (f *Format) Name() string         { return "Interactive Fiction Blorb" }
func (f *Format) Extensions() []string { return []string{"blb", "blorb", "gblorb", "zblorb", "glb", "zlb"} }
func (f *Format) Headerless() bool     { return false }

type resourceRef struct {
	usage  string
	number uint32
}

type chunkMember struct {
	name    string
	chunkID string
	dataOff int64
	size    int64
}

func parseBlorb(r io.ReaderAt, size int64) ([]chunkMember, error) {
	if size < 24 {
		return nil, fmt.Errorf("blorb: file too short")
	}
	var head [12]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != "FORM" || string(head[8:12]) != "IFRS" {
		return nil, fmt.Errorf("blorb: invalid FORM/IFRS magic")
	}
	formLen := int64(binary.BigEndian.Uint32(head[4:8]))
	formEnd := 8 + formLen
	if formLen < 4 || formEnd > size || size-formEnd > 4 {
		return nil, fmt.Errorf("blorb: invalid FORM length %d (file size %d)", formLen, size)
	}

	type rawChunk struct {
		id       string
		startOff int64
		dataOff  int64
		dataLen  int64
	}
	var chunks []rawChunk
	ridxMap := make(map[int64]resourceRef)
	hasRIdx := false

	pos := int64(12)
	var chHdr [8]byte
	for pos < formEnd {
		if pos+8 > formEnd {
			return nil, fmt.Errorf("blorb: truncated chunk header at %d", pos)
		}
		if _, err := r.ReadAt(chHdr[:], pos); err != nil {
			return nil, err
		}
		id := string(chHdr[0:4])
		cLen := int64(binary.BigEndian.Uint32(chHdr[4:8]))
		dataOff := pos + 8
		if dataOff+cLen > formEnd {
			return nil, fmt.Errorf("blorb: chunk %q at %d exceeds FORM bounds", id, pos)
		}
		if id == "RIdx" {
			hasRIdx = true
			if cLen < 4 {
				return nil, fmt.Errorf("blorb: truncated RIdx chunk")
			}
			idxBuf, err := archiveutil.ReadSlice(r, size, dataOff, cLen)
			if err != nil {
				return nil, err
			}
			numRes := int(binary.BigEndian.Uint32(idxBuf[0:4]))
			if int64(4+numRes*12) > cLen {
				return nil, fmt.Errorf("blorb: RIdx count %d exceeds chunk size %d", numRes, cLen)
			}
			for i := 0; i < numRes; i++ {
				base := 4 + i*12
				usage := strings.TrimSpace(string(idxBuf[base : base+4]))
				num := binary.BigEndian.Uint32(idxBuf[base+4 : base+8])
				start := int64(binary.BigEndian.Uint32(idxBuf[base+8 : base+12]))
				ridxMap[start] = resourceRef{usage: usage, number: num}
			}
		}
		chunks = append(chunks, rawChunk{
			id:       id,
			startOff: pos,
			dataOff:  dataOff,
			dataLen:  cLen,
		})
		pos = dataOff + cLen + (cLen & 1)
	}
	if !hasRIdx {
		return nil, fmt.Errorf("blorb: missing RIdx resource index")
	}

	used := make(map[string]int)
	uniqueName := func(base string) string {
		used[base]++
		if used[base] == 1 {
			return base
		}
		ext := ""
		stem := base
		if dot := strings.LastIndexByte(base, '.'); dot > 0 {
			stem = base[:dot]
			ext = base[dot:]
		}
		return fmt.Sprintf("%s_%d%s", stem, used[base], ext)
	}

	var members []chunkMember
	for _, ch := range chunks {
		switch ch.id {
		case "RIdx", "Fspc", "RelN", "Plte", "Loop", "RDes", "APal":
			continue
		}

		// Embedded IFF FORM chunks (e.g. AIFF audio) include their 8-byte
		// "FORM"+len prefix so the extracted file is a valid standalone IFF.
		off := ch.dataOff
		length := ch.dataLen
		if ch.id == "FORM" {
			off = ch.startOff
			length = ch.dataLen + 8
		}

		var name string
		if ref, ok := ridxMap[ch.startOff]; ok {
			prefix := strings.ToLower(ref.usage)
			if prefix == "" {
				prefix = "res"
			}
			ext := chunkExt(ch.id, r, ch.dataOff, ch.dataLen)
			name = fmt.Sprintf("%s_%d%s", prefix, ref.number, ext)
		} else {
			name = metaChunkName(ch.id, r, ch.dataOff, ch.dataLen)
		}
		cleaned, err := archiveutil.CleanName([]byte(name))
		if err != nil || cleaned == "" {
			cleaned = fmt.Sprintf("chunk_%d.bin", ch.startOff)
		}
		members = append(members, chunkMember{
			name:    uniqueName(cleaned),
			chunkID: ch.id,
			dataOff: off,
			size:    length,
		})
	}
	return members, nil
}

func chunkExt(id string, r io.ReaderAt, dataOff, dataLen int64) string {
	switch id {
	case "GLUL":
		return ".ulx"
	case "ZCOD":
		return ".zcode"
	case "TAD2", "TAD3":
		return ".gam"
	case "HUGO":
		return ".hex"
	case "ALAN":
		return ".acd"
	case "ADRI":
		return ".taf"
	case "LEV9":
		return ".l9"
	case "MAGS":
		return ".mag"
	case "AGT ":
		return ".agx"
	case "PNG ":
		return ".png"
	case "JPEG":
		return ".jpg"
	case "Rect":
		return ".rect"
	case "OGGV":
		return ".ogg"
	case "MOD ":
		return ".mod"
	case "SONG":
		return ".song"
	case "MP3 ":
		return ".mp3"
	case "TEXT":
		return ".txt"
	case "BINA":
		return ".bin"
	case "FORM":
		if dataLen >= 4 {
			var sub [4]byte
			if _, err := r.ReadAt(sub[:], dataOff); err == nil {
				switch string(sub[:]) {
				case "AIFF", "AIFC":
					return ".aiff"
				}
			}
		}
		return ".iff"
	default:
		return ".bin"
	}
}

func metaChunkName(id string, r io.ReaderAt, dataOff, dataLen int64) string {
	switch id {
	case "IFmd":
		return "ifiction.xml"
	case "AUTH":
		return "author.txt"
	case "(c) ":
		return "copyright.txt"
	case "ANNO":
		return "annotation.txt"
	case "SNam":
		return "storyname.txt"
	default:
		tag := strings.TrimSpace(id)
		if tag == "" {
			tag = "chunk"
		}
		return strings.ToLower(tag) + chunkExt(id, r, dataOff, dataLen)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseBlorb(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "IFRS",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseBlorb(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.size,
			CompressedSize: m.size,
			Method:         strings.TrimSpace(m.chunkID),
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseBlorb(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		sr := io.NewSectionReader(r, m.dataOff, m.size)
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.size,
			CompressedSize: m.size,
			Method:         strings.TrimSpace(m.chunkID),
		}, sr); err != nil {
			return err
		}
	}
	return nil
}
