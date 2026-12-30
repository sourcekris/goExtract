// Package selectware implements extraction for SelectWare Technologies demo
// archive containers ("SelectWare Technologies demo file\n\x1a").
package selectware

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	sigPrefix  = "SelectWare Technologies demo file\n\x1a"
	fileHdrLen = 44 // 40-byte signature + 4-byte uint32 LE freeSpace
	itemHdrLen = 46 // int16 dirLevel + 43-byte DOS FindFirst + 1-byte pad
	maxEntries = 100000
	maxDepth   = 64
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for SelectWare Technologies demo archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "selectware" }
func (f *Format) Name() string         { return "SelectWare Archive" }
func (f *Format) Extensions() []string { return []string{"swt"} }
func (f *Format) Headerless() bool     { return false }

type item struct {
	name    string
	isDir   bool
	dataPos int64
	size    int64
	modTime time.Time
}

func checkSignature(r io.ReaderAt, size int64) bool {
	if size < fileHdrLen {
		return false
	}
	var hdr [fileHdrLen]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return false
	}
	return string(hdr[0:len(sigPrefix)]) == sigPrefix
}

func parseArchive(r io.ReaderAt, size int64) ([]item, error) {
	if !checkSignature(r, size) {
		return nil, fmt.Errorf("selectware: invalid header signature")
	}
	var items []item
	var dirStack []string
	seen := make(map[string]int)
	pos := int64(fileHdrLen)

	for pos+itemHdrLen <= size {
		var rec [itemHdrLen]byte
		if _, err := r.ReadAt(rec[:], pos); err != nil {
			return nil, err
		}
		rawName := rec[32:45]
		if rawName[0] == 0 {
			break
		}
		pos += itemHdrLen

		dirLevel := int(int16(binary.LittleEndian.Uint16(rec[0:2])))
		dosAttr := rec[23]
		dosTime := binary.LittleEndian.Uint16(rec[24:26])
		dosDate := binary.LittleEndian.Uint16(rec[26:28])
		fileSize := int64(binary.LittleEndian.Uint32(rec[28:32]))
		isDir := (dosAttr & 0x10) != 0

		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		comp, err := archiveutil.CleanName(rawName)
		if err != nil || comp == "" {
			return nil, fmt.Errorf("selectware: invalid entry name %q", string(rawName))
		}
		// Keep single path component per record.
		comp = strings.ReplaceAll(comp, "/", "_")

		parentDepth := dirLevel
		if isDir {
			parentDepth--
		}
		if parentDepth < 0 {
			parentDepth = 0
		}
		if parentDepth > maxDepth {
			return nil, fmt.Errorf("selectware: directory depth %d too deep", parentDepth)
		}
		if parentDepth < len(dirStack) {
			dirStack = dirStack[:parentDepth]
		}

		parts := append(append([]string(nil), dirStack...), comp)
		fullPath, err := archiveutil.CleanName([]byte(strings.Join(parts, "/")))
		if err != nil || fullPath == "" {
			return nil, fmt.Errorf("selectware: invalid entry path")
		}
		modTime := archtime.FromDOSParts(dosDate, dosTime)

		if isDir {
			dirStack = append(dirStack, comp)
			items = append(items, item{
				name:    fullPath,
				isDir:   true,
				modTime: modTime,
			})
		} else {
			if fileSize < 0 || pos+fileSize > size {
				return nil, fmt.Errorf("selectware: file %q exceeds archive bounds", fullPath)
			}
			if n := seen[fullPath]; n > 0 {
				fullPath = fmt.Sprintf("%s_%d", fullPath, n)
			}
			seen[fullPath]++
			items = append(items, item{
				name:    fullPath,
				isDir:   false,
				dataPos: pos,
				size:    fileSize,
				modTime: modTime,
			})
			pos += fileSize
		}
		if len(items) > maxEntries {
			return nil, fmt.Errorf("selectware: too many entries")
		}
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("selectware: empty archive")
	}
	return items, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if !checkSignature(r, size) {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.size,
			CompressedSize: it.size,
			ModTime:        it.modTime,
			Method:         "Store",
			IsDir:          it.isDir,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		if it.isDir {
			if err := sink.WriteEntry(format.Entry{
				Name:    it.name,
				ModTime: it.modTime,
				IsDir:   true,
			}, nil); err != nil {
				return err
			}
			continue
		}
		if _, err := archiveutil.CheckOutputSize(it.size, 0); err != nil {
			return fmt.Errorf("selectware: %s: %w", it.name, err)
		}
		data, err := archiveutil.ReadSlice(r, size, it.dataPos, it.size)
		if err != nil {
			return fmt.Errorf("selectware: %s: %w", it.name, err)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           it.name,
			Size:           it.size,
			CompressedSize: it.size,
			ModTime:        it.modTime,
			Method:         "Store",
		}, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return nil
}
