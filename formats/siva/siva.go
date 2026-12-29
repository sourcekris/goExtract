package siva

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements Siva (.siva) v1 seekable indexed verifiable archive extraction.
//
// Specification: https://github.com/src-d/go-siva/blob/master/SPEC.md
// All integers are big-endian. An archive is a sequence of blocks, each ending
// with an index ("IBA" + version 1 + entries) and a 24-byte footer. Later blocks
// override or delete (flag 0x1) entries from earlier blocks.
type Format struct{}

func (f *Format) ID() string           { return "siva" }
func (f *Format) Name() string         { return "Siva Archive" }
func (f *Format) Extensions() []string { return []string{"siva"} }
func (f *Format) Headerless() bool     { return false }

const (
	indexSignature = "IBA"
	indexVersion   = 1
	footerSize     = 24
	flagDeleted    = 1 << 0
	maxEntries     = 1_000_000
	maxIndexBytes  = 64 << 20
)

type sivaMember struct {
	entry      format.Entry
	dataOffset int64
	crc        uint32
}

func parseArchive(r io.ReaderAt, size int64) ([]sivaMember, error) {
	if size < footerSize+4 {
		return nil, fmt.Errorf("siva: archive too small (%d bytes)", size)
	}

	type rawEntry struct {
		name       string
		mode       uint32
		mtime      time.Time
		dataOffset int64
		size       int64
		crc        uint32
		deleted    bool
	}

	var blockEntries [][]rawEntry
	blockEnd := size
	blockCount := 0

	for blockEnd > 0 {
		if blockEnd < footerSize+4 {
			return nil, fmt.Errorf("siva: truncated block footer at offset %d", blockEnd)
		}
		var foot [footerSize]byte
		if _, err := r.ReadAt(foot[:], blockEnd-footerSize); err != nil {
			return nil, fmt.Errorf("siva: read footer: %w", err)
		}
		entryCount := binary.BigEndian.Uint32(foot[0:4])
		indexSize := binary.BigEndian.Uint64(foot[4:12])
		blockSize := binary.BigEndian.Uint64(foot[12:20])
		wantCRC := binary.BigEndian.Uint32(foot[20:24])

		if entryCount > maxEntries {
			return nil, fmt.Errorf("siva: unreasonable entry count %d", entryCount)
		}
		if indexSize < 4+footerSize || indexSize > maxIndexBytes {
			return nil, fmt.Errorf("siva: invalid index size %d", indexSize)
		}
		if blockSize < indexSize || blockSize > uint64(blockEnd) {
			return nil, fmt.Errorf("siva: invalid block size %d (remaining %d)", blockSize, blockEnd)
		}

		blockStart := blockEnd - int64(blockSize)
		indexStart := blockEnd - int64(indexSize)
		indexBodyLen := int64(indexSize) - footerSize
		indexBody, err := archiveutil.ReadSlice(r, size, indexStart, indexBodyLen)
		if err != nil {
			return nil, fmt.Errorf("siva: read index: %w", err)
		}
		if len(indexBody) < 4 || string(indexBody[0:3]) != indexSignature || indexBody[3] != indexVersion {
			return nil, fmt.Errorf("siva: invalid index signature/version")
		}
		gotCRC := crc32.ChecksumIEEE(indexBody)
		if gotCRC != wantCRC {
			return nil, fmt.Errorf("siva: index CRC-32 mismatch (got 0x%08x, want 0x%08x)", gotCRC, wantCRC)
		}

		pos := 4
		entries := make([]rawEntry, 0, entryCount)
		for i := uint32(0); i < entryCount; i++ {
			if pos+4 > len(indexBody) {
				return nil, fmt.Errorf("siva: truncated name length at entry %d", i)
			}
			nameLen := int(binary.BigEndian.Uint32(indexBody[pos : pos+4]))
			pos += 4
			if nameLen <= 0 || nameLen > 4096 || pos+nameLen+36 > len(indexBody) {
				return nil, fmt.Errorf("siva: truncated entry %d", i)
			}
			rawName := indexBody[pos : pos+nameLen]
			pos += nameLen

			mode := binary.BigEndian.Uint32(indexBody[pos : pos+4])
			mtimeNs := int64(binary.BigEndian.Uint64(indexBody[pos+4 : pos+12]))
			relOff := binary.BigEndian.Uint64(indexBody[pos+12 : pos+20])
			entSize := binary.BigEndian.Uint64(indexBody[pos+20 : pos+28])
			entCRC := binary.BigEndian.Uint32(indexBody[pos+28 : pos+32])
			flags := binary.BigEndian.Uint32(indexBody[pos+32 : pos+36])
			pos += 36

			name, err := archiveutil.CleanName(rawName)
			if err != nil {
				return nil, fmt.Errorf("siva: entry %d name: %w", i, err)
			}
			deleted := (flags & flagDeleted) != 0
			absOff := blockStart + int64(relOff)
			if !deleted {
				if relOff > uint64(indexStart-blockStart) || entSize > uint64(indexStart-absOff) {
					return nil, fmt.Errorf("siva: entry %q data out of block bounds", name)
				}
			}
			var mt time.Time
			if mtimeNs != 0 {
				mt = time.Unix(0, mtimeNs).UTC()
			}
			entries = append(entries, rawEntry{
				name:       name,
				mode:       mode,
				mtime:      mt,
				dataOffset: absOff,
				size:       int64(entSize),
				crc:        entCRC,
				deleted:    deleted,
			})
		}

		blockEntries = append(blockEntries, entries)
		blockEnd = blockStart
		blockCount++
		if blockCount > 100_000 {
			return nil, fmt.Errorf("siva: too many blocks")
		}
	}

	if len(blockEntries) == 0 {
		return nil, fmt.Errorf("siva: empty archive")
	}

	// Merge blocks in chronological order (oldest first -> newest last) so
	// later blocks override or delete earlier versions of the same path.
	order := make([]string, 0)
	latest := make(map[string]rawEntry)
	for b := len(blockEntries) - 1; b >= 0; b-- {
		for _, e := range blockEntries[b] {
			if _, seen := latest[e.name]; !seen {
				order = append(order, e.name)
			}
			latest[e.name] = e
		}
	}

	members := make([]sivaMember, 0, len(order))
	for _, name := range order {
		e := latest[name]
		if e.deleted {
			continue
		}
		// Skip symlinks and special non-regular files safely.
		fm := os.FileMode(e.mode)
		if fm&os.ModeSymlink != 0 {
			continue
		}
		isDir := fm.IsDir()
		members = append(members, sivaMember{
			entry: format.Entry{
				Name:           e.name,
				Size:           e.size,
				CompressedSize: e.size,
				ModTime:        e.mtime,
				Method:         "Store",
				CRC:            e.crc,
				HasCRC:         !isDir,
				IsDir:          isDir,
			},
			dataOffset: e.dataOffset,
			crc:        e.crc,
		})
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < footerSize+4 {
		return format.ProbeResult{}
	}
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "Siva v1",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		entries = append(entries, m.entry)
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.entry.IsDir {
			if err := sink.WriteEntry(m.entry, nil); err != nil {
				return err
			}
			continue
		}
		sr := io.NewSectionReader(r, m.dataOffset, m.entry.Size)
		h := crc32.NewIEEE()
		tr := io.TeeReader(sr, h)
		if err := sink.WriteEntry(m.entry, tr); err != nil {
			return err
		}
		if m.entry.HasCRC && h.Sum32() != m.crc {
			return fmt.Errorf("siva: %s CRC-32 mismatch (got 0x%08x, want 0x%08x)", m.entry.Name, h.Sum32(), m.crc)
		}
	}
	return nil
}
