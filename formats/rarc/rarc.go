package rarc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	rarcHeaderSize    = 64
	rarcNodeSize      = 16
	rarcFileEntrySize = 20
	maxRARCNodes      = 16384
	maxRARCFiles      = 65535
	maxRARCDepth      = 32
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Nintendo GameCube / Wii RARC (.arc, .rarc)
// resource archives.
type Format struct{}

func (f *Format) ID() string           { return "rarc" }
func (f *Format) Name() string         { return "Nintendo RARC" }
func (f *Format) Extensions() []string { return []string{"rarc", "arc"} }
func (f *Format) Headerless() bool     { return false }

type rarcEntry struct {
	name   string
	isDir  bool
	offset int64
	size   int64
}

func readCString(tab []byte, off int) (string, error) {
	if off < 0 || off >= len(tab) {
		return "", errors.New("rarc: string table offset out of bounds")
	}
	nul := bytes.IndexByte(tab[off:], 0)
	if nul < 0 {
		return "", errors.New("rarc: unterminated string table entry")
	}
	return string(tab[off : off+nul]), nil
}

func parseRARC(r io.ReaderAt, size int64) ([]rarcEntry, error) {
	if size < rarcHeaderSize {
		return nil, errors.New("rarc: file too small")
	}
	var hdr [rarcHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:4]) != "RARC" {
		return nil, errors.New("rarc: invalid magic")
	}
	dataHdrOff := int64(binary.BigEndian.Uint32(hdr[8:12]))
	if dataHdrOff != 0x20 {
		return nil, fmt.Errorf("rarc: unexpected data header offset 0x%X", dataHdrOff)
	}
	dataOff := dataHdrOff + int64(binary.BigEndian.Uint32(hdr[12:16]))
	numNodes := int64(binary.BigEndian.Uint32(hdr[32:36]))
	nodesOff := dataHdrOff + int64(binary.BigEndian.Uint32(hdr[36:40]))
	numFiles := int64(binary.BigEndian.Uint32(hdr[40:44]))
	filesOff := dataHdrOff + int64(binary.BigEndian.Uint32(hdr[44:48]))
	strSize := int64(binary.BigEndian.Uint32(hdr[48:52]))
	strOff := dataHdrOff + int64(binary.BigEndian.Uint32(hdr[52:56]))

	if numNodes < 1 || numNodes > maxRARCNodes || numFiles < 1 || numFiles > maxRARCFiles {
		return nil, errors.New("rarc: implausible node/file count")
	}
	nodesBuf, err := archiveutil.ReadSlice(r, size, nodesOff, numNodes*rarcNodeSize)
	if err != nil {
		return nil, fmt.Errorf("rarc: nodes table: %w", err)
	}
	filesBuf, err := archiveutil.ReadSlice(r, size, filesOff, numFiles*rarcFileEntrySize)
	if err != nil {
		return nil, fmt.Errorf("rarc: files table: %w", err)
	}
	strTab, err := archiveutil.ReadSlice(r, size, strOff, strSize)
	if err != nil {
		return nil, fmt.Errorf("rarc: string table: %w", err)
	}

	var out []rarcEntry
	visited := make(map[int64]bool)

	var walk func(nodeIdx int64, prefix string, depth int) error
	walk = func(nodeIdx int64, prefix string, depth int) error {
		if depth > maxRARCDepth {
			return errors.New("rarc: directory nesting too deep")
		}
		if nodeIdx < 0 || nodeIdx >= numNodes {
			return fmt.Errorf("rarc: directory node %d out of range", nodeIdx)
		}
		if visited[nodeIdx] {
			return errors.New("rarc: cyclic directory node")
		}
		visited[nodeIdx] = true

		nb := nodesBuf[nodeIdx*rarcNodeSize : (nodeIdx+1)*rarcNodeSize]
		entryCount := int64(binary.BigEndian.Uint16(nb[10:12]))
		firstIdx := int64(binary.BigEndian.Uint32(nb[12:16]))
		if firstIdx < 0 || firstIdx+entryCount > numFiles {
			return fmt.Errorf("rarc: node %d file range out of bounds", nodeIdx)
		}

		for i := int64(0); i < entryCount; i++ {
			fb := filesBuf[(firstIdx+i)*rarcFileEntrySize : (firstIdx+i+1)*rarcFileEntrySize]
			fileID := binary.BigEndian.Uint16(fb[0:2])
			attr := fb[4]
			nameOff := int(binary.BigEndian.Uint16(fb[6:8]))
			dataOrNode := int64(binary.BigEndian.Uint32(fb[8:12]))
			dataSize := int64(binary.BigEndian.Uint32(fb[12:16]))

			name, err := readCString(strTab, nameOff)
			if err != nil {
				return err
			}
			if name == "." || name == ".." || name == "" {
				continue
			}
			fullPath := name
			if prefix != "" {
				fullPath = path.Join(prefix, name)
			}

			isDir := fileID == 0xFFFF || (attr&0x02) != 0
			if isDir {
				out = append(out, rarcEntry{name: fullPath, isDir: true})
				if dataOrNode != nodeIdx {
					if err := walk(dataOrNode, fullPath, depth+1); err != nil {
						return err
					}
				}
				continue
			}

			absOff := dataOff + dataOrNode
			if absOff < 0 || dataSize < 0 || absOff > size || dataSize > size-absOff {
				return fmt.Errorf("rarc: file %q payload out of bounds", fullPath)
			}
			out = append(out, rarcEntry{name: fullPath, offset: absOff, size: dataSize})
		}
		return nil
	}

	if err := walk(0, "", 0); err != nil {
		return nil, err
	}
	return out, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseRARC(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "RARC"}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	ents, err := parseRARC(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(ents))
	for i, e := range ents {
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.size,
			CompressedSize: e.size,
			IsDir:          e.isDir,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	ents, err := parseRARC(r, size)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.isDir {
			if err := sink.WriteEntry(format.Entry{Name: e.name, IsDir: true}, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if _, err := archiveutil.CheckOutputSize(e.size, 0); err != nil {
			return fmt.Errorf("rarc: %w", err)
		}
		entry := format.Entry{
			Name:           e.name,
			Size:           e.size,
			CompressedSize: e.size,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, io.NewSectionReader(r, e.offset, e.size)); err != nil {
			return err
		}
	}
	return nil
}
