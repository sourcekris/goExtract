package identify

import (
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/codec/lzma"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	maxLayerDepth         = 3
	layerPeekBytes        = 256 * 1024      // max bytes decoded/read when peeking inside a wrapper
	layerMaxNativeExtract = 4 * 1024 * 1024 // max outer size when invoking native single-file Extract
)

var errPeekDone = errors.New("peek limit reached")

// detectInnerLayer checks whether a matched single-file compressor or wrapper
// container (e.g. gzip, bzip2, compress, macbinary, applesingle, binhex, uue,
// xxe, freeze, pack, squeeze, crunch, crlzh, mscompress, diet, lzz) wraps
// another recognizable archive (e.g. .tar.gz, .sit.bin, .sit.hqx, .tar.Z,
// .lzh.gz, .tar.gz.uu), up to maxLayerDepth levels deep.
func detectInnerLayer(r io.ReaderAt, size int64, outer Match, depth int) *Match {
	if depth >= maxLayerDepth || outer.DataOffset < 0 || outer.DataOffset >= size {
		return nil
	}
	subSize := size - outer.DataOffset
	if subSize <= 0 {
		return nil
	}
	sr := io.NewSectionReader(r, outer.DataOffset, subSize)

	switch outer.Kind {
	case KindNative:
		switch outer.ID {
		case "gzip":
			return peekStreamWrapper(func() (io.Reader, io.Closer, error) {
				gz, err := gzip.NewReader(sr)
				if err != nil {
					return nil, nil, err
				}
				return gz, gz, nil
			}, depth)
		case "bzip2":
			return peekStreamWrapper(func() (io.Reader, io.Closer, error) {
				return bzip2.NewReader(sr), nil, nil
			}, depth)
		case "compress":
			return peekUnixCompress(sr, subSize, depth)
		case "xz":
			return peekStreamWrapper(func() (io.Reader, io.Closer, error) {
				xr, err := lzma.NewXZReader(sr)
				if err != nil {
					return nil, nil, err
				}
				return xr, nil, nil
			}, depth)
		case "lzip":
			return peekLzip(sr, subSize, depth)
		case "macbinary":
			return peekMacBinaryDataFork(sr, subSize, depth)
		case "applesingle":
			return peekAppleSingleDataFork(sr, subSize, depth)
		case "binhex", "binscii", "btoa", "yenc", "xx34", "uue", "xxe",
			"pack", "freeze", "squeeze", "crunch", "crlzh", "mscompress", "mszp",
			"diet", "lzz", "squash", "ttcomp", "lzs221", "npack", "cork", "compact",
			"powerpacker", "rnc", "packice", "imploder", "crm", "atomik", "stc",
			"lob", "packfire", "xpk",
			"bzip", "lgcompress", "zsq", "turbopacker", "mmcmp", "pmc", "vic2",
			"jampacker", "jfx1", "tlzrw1", "zooz", "diskdoubler",
			"spacemaker", "exepack", "lzexe":
			if outer.Format != nil && subSize <= layerMaxNativeExtract {
				return peekNativeSingleWrapper(outer.Format, sr, subSize, depth)
			}
		}
	}
	return nil
}

func peekStreamWrapper(open func() (io.Reader, io.Closer, error), depth int) *Match {
	rc, closer, err := open()
	if err != nil || rc == nil {
		return nil
	}
	if closer != nil {
		defer closer.Close()
	}
	buf, err := io.ReadAll(io.LimitReader(rc, layerPeekBytes+1))
	if len(buf) < 16 {
		return nil
	}
	// Tolerate EOF/ErrUnexpectedEOF only if we actually decoded enough header bytes.
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && len(buf) < 512 {
		return nil
	}
	truncated := false
	if len(buf) > layerPeekBytes {
		buf = buf[:layerPeekBytes]
		truncated = true
	}
	return identifyInner(bytes.NewReader(buf), int64(len(buf)), truncated, depth+1)
}

func peekUnixCompress(r io.ReaderAt, size int64, depth int) *Match {
	if size < 4 {
		return nil
	}
	var hdr [3]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil
	}
	if hdr[0] == 0x1f && hdr[1] == 0xa1 {
		// Quasijarus strong compress: raw DEFLATE stream after 2-byte magic.
		return peekStreamWrapper(func() (io.Reader, io.Closer, error) {
			fr := flate.NewReader(io.NewSectionReader(r, 2, size-2))
			return fr, fr, nil
		}, depth)
	}
	if hdr[0] != 0x1f || hdr[1] != 0x9d {
		return nil
	}
	maxBits := int(hdr[2] & 0x1f)
	if maxBits < 9 || maxBits > 16 {
		return nil
	}
	blockMode := (hdr[2] & 0x80) != 0
	cfg := lzwstd.UnixCompressConfig(maxBits, layerPeekBytes+1)
	if !blockMode {
		cfg.ClearCode = -1
		cfg.FirstDynCode = 256
	}
	var out bytes.Buffer
	sr := io.NewSectionReader(r, 3, size-3)
	_ = lzwstd.Decode(sr, &out, cfg)
	buf := out.Bytes()
	if len(buf) < 16 {
		return nil
	}
	truncated := false
	if len(buf) > layerPeekBytes {
		buf = buf[:layerPeekBytes]
		truncated = true
	}
	return identifyInner(bytes.NewReader(buf), int64(len(buf)), truncated, depth+1)
}

func peekLzip(r io.ReaderAt, size int64, depth int) *Match {
	if size < 31 {
		return nil
	}
	var hdr [6]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil
	}
	if string(hdr[0:4]) != "LZIP" || hdr[4] != 1 {
		return nil
	}
	exp := hdr[5] & 0x1F
	if exp < 12 || exp > 29 {
		return nil
	}
	base := uint32(1) << exp
	dictSize := base - (base/16)*uint32(hdr[5]>>5)
	if dictSize < 4096 || dictSize > 512<<20 {
		return nil
	}
	var props5 [5]byte
	props5[0] = 0x5D
	binary.LittleEndian.PutUint32(props5[1:5], dictSize)
	buf, err := lzma.DecodeRawPrefix(io.NewSectionReader(r, 6, size-6), props5, layerPeekBytes+1)
	if len(buf) < 16 {
		return nil
	}
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && len(buf) < 512 {
		return nil
	}
	truncated := false
	if len(buf) > layerPeekBytes {
		buf = buf[:layerPeekBytes]
		truncated = true
	}
	return identifyInner(bytes.NewReader(buf), int64(len(buf)), truncated, depth+1)
}

// peekMacBinaryDataFork zero-copy peeks the MacBinary data fork starting at byte 128.
func peekMacBinaryDataFork(r io.ReaderAt, size int64, depth int) *Match {
	if size < 128+16 {
		return nil
	}
	var hdr [128]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil
	}
	dataLen := int64(binary.BigEndian.Uint32(hdr[83:87]))
	if dataLen < 16 || 128+dataLen > size {
		return nil
	}
	return identifyInner(io.NewSectionReader(r, 128, dataLen), dataLen, false, depth+1)
}

// peekAppleSingleDataFork zero-copy peeks Entry ID 1 (Data Fork) of an AppleSingle stream.
func peekAppleSingleDataFork(r io.ReaderAt, size int64, depth int) *Match {
	if size < 26 {
		return nil
	}
	var hdr [26]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil
	}
	if binary.BigEndian.Uint32(hdr[0:4]) != 0x00051600 {
		return nil
	}
	numEntries := int(binary.BigEndian.Uint16(hdr[24:26]))
	if numEntries <= 0 || numEntries > 64 || int64(26+numEntries*12) > size {
		return nil
	}
	var ent [12]byte
	for i := 0; i < numEntries; i++ {
		if _, err := r.ReadAt(ent[:], int64(26+i*12)); err != nil {
			return nil
		}
		id := binary.BigEndian.Uint32(ent[0:4])
		off := int64(binary.BigEndian.Uint32(ent[4:8]))
		length := int64(binary.BigEndian.Uint32(ent[8:12]))
		if id == 1 && length >= 16 && off >= 26 && off+length <= size {
			return identifyInner(io.NewSectionReader(r, off, length), length, false, depth+1)
		}
	}
	return nil
}

type peekSink struct {
	data      []byte
	truncated bool
	captured  bool
}

func (s *peekSink) WriteEntry(entry format.Entry, r io.Reader) error {
	if s.captured || entry.IsDir {
		return nil
	}
	// Skip Apple resource forks when peeking for a wrapped archive payload.
	lower := strings.ToLower(entry.Name)
	if strings.HasSuffix(lower, ".rsrc") || strings.HasPrefix(lower, "._") {
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(r, layerPeekBytes+1))
	if err != nil && len(buf) < 16 {
		return err
	}
	if len(buf) > layerPeekBytes {
		buf = buf[:layerPeekBytes]
		s.truncated = true
	}
	s.data = buf
	s.captured = true
	return errPeekDone
}

func peekNativeSingleWrapper(f format.Format, r io.ReaderAt, size int64, depth int) *Match {
	sink := &peekSink{}
	_ = f.Extract(r, size, sink, format.ExtractOptions{TestOnly: true})
	if !sink.captured || len(sink.data) < 16 {
		return nil
	}
	return identifyInner(bytes.NewReader(sink.data), int64(len(sink.data)), sink.truncated, depth+1)
}

// identifyInner runs ONLY high-confidence content probes (native >= Strong,
// common system magics, and structural/EOF system signatures when non-truncated)
// on a peeked inner layer. Loose idarc and extension fallbacks are intentionally
// excluded so plain text/binary payloads inside wrappers never false-positive.
func identifyInner(r io.ReaderAt, size int64, truncated bool, depth int) *Match {
	if size < 16 {
		return nil
	}

	// 1. Registered native format probes at offset 0 (high-confidence only).
	var best Match
	for _, f := range format.All() {
		if f.Headerless() {
			continue
		}
		pr := f.Probe(r, size)
		if pr.Confidence < format.ConfidenceExact {
			continue
		}
		if pr.Confidence > best.Confidence {
			best = Match{
				Kind:       KindNative,
				Format:     f,
				ID:         f.ID(),
				Name:       f.Name(),
				Variant:    pr.Variant,
				Confidence: pr.Confidence,
				Source:     "probe",
			}
		}
		if best.Confidence >= format.ConfidenceExact {
			break
		}
	}
	if best.Kind == KindNative {
		best.Inner = detectInnerLayer(r, size, best, depth)
		return &best
	}

	// 2. Common & structural system-package signatures via upstream idarc.
	if id, name, src, ok := detectSystemFormat(r, size); ok {
		if truncated && src == "system-eof" {
			return nil
		}
		m := Match{
			Kind:       KindSystemPackage,
			ID:         id,
			Name:       name,
			Confidence: format.ConfidenceExact,
			Source:     src,
		}
		m.Inner = detectInnerLayer(r, size, m, depth)
		return &m
	}

	return nil
}

// ChainNames returns the outer-to-inner human-readable format names joined by " -> "
// (e.g. "GZIP -> TAR (ustar)" or "MacBinary -> StuffIt Archive").
func (m Match) ChainNames() string {
	if m.Inner == nil {
		return m.Name
	}
	var parts []string
	for cur := &m; cur != nil; cur = cur.Inner {
		parts = append(parts, cur.Name)
	}
	return strings.Join(parts, " -> ")
}
