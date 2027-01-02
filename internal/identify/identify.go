package identify

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/format"
)

// Kind classifies the result of archive identification.
type Kind string

const (
	KindNative            Kind = "native"
	KindSystemPackage     Kind = "system"
	KindUnsupportedLegacy Kind = "unsupported_legacy"
	KindUnknown           Kind = "unknown"
)

// Match holds the outcome of identifying an archive file or stream.
type Match struct {
	Kind       Kind              `json:"kind"`
	Format     format.Format     `json:"-"`
	ID         string            `json:"id,omitempty"`
	Name       string            `json:"name,omitempty"`
	Variant    string            `json:"variant,omitempty"`
	Confidence format.Confidence `json:"confidence"`
	Source     string            `json:"source,omitempty"`
	DataOffset int64             `json:"data_offset,omitempty"`
	Inner      *Match            `json:"inner,omitempty"`
}

func isRawStreamFormat(id string) bool {
	switch id {
	case "bzip", "bzip2", "gzip", "compress", "xz", "lzip", "pack", "freeze", "diet",
		"turbopacker", "pmc", "mmcmp", "vic2", "jampacker",
		"spacemaker", "exepack", "lzexe",
		"adf", "d64", "atr", "stx", "jfx1", "tlzrw1":
		return true
	}
	return false
}

func isDOSExePacker(id string) bool {
	switch id {
	case "diet", "spacemaker", "exepack", "lzexe":
		return true
	}
	return false
}

// Identify inspects an archive stream using a multi-stage, content-first pipeline:
//  0. Explicit format override (-f/--format)
//  1. Native registered format probes (checking offset 0 and any MZ/PE SFX overlay)
//  2. Common system-package magic detection (explicit non-goals)
//  3. Broad legacy signature fallback via github.com/sourcekris/idarc
//  4. Extension fallback strictly for headerless registered formats (e.g. mw, lzw)
func Identify(r io.ReaderAt, size int64, filePath string, forceFormat string) (Match, error) {
	r = newCachedReaderAt(r, size)
	if forceFormat != "" {
		f, ok := format.ByID(forceFormat)
		if !ok {
			return Match{Kind: KindUnknown}, fmt.Errorf("unknown format %q (run 'goextract formats' to list supported formats)", forceFormat)
		}
		offsets := CandidateOffsets(r, size)
		for _, off := range offsets {
			sr := io.NewSectionReader(r, off, size-off)
			pr := f.Probe(sr, size-off)
			if pr.Confidence > format.ConfidenceNone {
				return Match{
					Kind:       KindNative,
					Format:     f,
					ID:         f.ID(),
					Name:       f.Name(),
					Variant:    pr.Variant,
					Confidence: pr.Confidence,
					Source:     "override",
					DataOffset: off,
				}, nil
			}
		}
		if sfxMatch, ok := scanNativeSFX(r, size, offsets, f.ID()); ok {
			sfxMatch.Source = "override+sfx"
			return sfxMatch, nil
		}
		return Match{
			Kind:       KindNative,
			Format:     f,
			ID:         f.ID(),
			Name:       f.Name(),
			Confidence: format.ConfidenceExtension,
			Source:     "override",
			DataOffset: 0,
		}, nil
	}

	offsets := CandidateOffsets(r, size)

	// Stage 1: Probe all registered native formats by content (filename-agnostic).
	var best Match
	var deferredExePacker Match
	hasOverlay := len(offsets) > 1
	registered := format.All()
	for _, off := range offsets {
		subSize := size - off
		if subSize <= 0 {
			continue
		}
		sr := io.NewSectionReader(r, off, subSize)
		for _, f := range registered {
			if f.Headerless() {
				continue
			}
			// Raw single-file compression streams are not standalone SFX EXE formats;
			// skip them at non-zero executable overlay offsets to prevent false
			// positives on custom installers (e.g. DeployMaster) that embed raw
			// bzip2/gzip/xz chunks inside proprietary multi-file containers.
			if off > 0 && isRawStreamFormat(f.ID()) {
				continue
			}
			pr := f.Probe(sr, subSize)
			if pr.Confidence <= format.ConfidenceNone {
				continue
			}
			// When an executable has an overlay past end_of_dos_code, defer DOS EXE
			// packers (DIET, LZEXE, EXEPACK, Spacemaker) so embedded SFX archive
			// payloads (e.g. ARJ/LHA/ZIP/DiskExpress SFX whose stub is packed) win.
			if off == 0 && hasOverlay && isDOSExePacker(f.ID()) {
				if pr.Confidence > deferredExePacker.Confidence || deferredExePacker.Kind != KindNative {
					deferredExePacker = Match{
						Kind:       KindNative,
						Format:     f,
						ID:         f.ID(),
						Name:       f.Name(),
						Variant:    pr.Variant,
						Confidence: pr.Confidence,
						Source:     "probe",
						DataOffset: 0,
					}
				}
				continue
			}
			// Prefer higher confidence; on tie prefer offset 0 over SFX offset.
			if pr.Confidence > best.Confidence || (pr.Confidence == best.Confidence && best.Kind != KindNative) {
				src := "probe"
				if off > 0 {
					src = "probe+sfx"
				}
				best = Match{
					Kind:       KindNative,
					Format:     f,
					ID:         f.ID(),
					Name:       f.Name(),
					Variant:    pr.Variant,
					Confidence: pr.Confidence,
					Source:     src,
					DataOffset: off,
				}
			}
		}
		if best.Kind == KindNative && best.Confidence >= format.ConfidenceExact {
			best.Inner = detectInnerLayer(r, size, best, 0)
			return best, nil
		}
	}
	if best.Kind == KindNative {
		best.Inner = detectInnerLayer(r, size, best, 0)
		return best, nil
	}

	// Stage 2: Common system-package formats (content-first, no extension required),
	// delegated to github.com/sourcekris/idarc's DetectSystem (head magics,
	// filesystems, virtual/optical disk images, installers, and EOF trailers).
	for _, off := range offsets {
		subSize := size - off
		if subSize <= 0 {
			continue
		}
		sr := io.NewSectionReader(r, off, subSize)
		if id, name, src, ok := detectSystemFormat(sr, subSize); ok {
			m := Match{
				Kind:       KindSystemPackage,
				ID:         id,
				Name:       name,
				Confidence: format.ConfidenceExact,
				Source:     src,
				DataOffset: off,
			}
			m.Inner = detectInnerLayer(r, size, m, 0)
			return m, nil
		}
	}

	// Stage 2.5: Bounded executable-stub SFX scanning (DOS .COM, Win16 NE,
	// Win32 PE with SFX config headers, Amiga Hunk, Atari GEMDOS, Human68k, ELF).
	if sfxMatch, ok := scanNativeSFX(r, size, offsets, ""); ok {
		return sfxMatch, nil
	}
	if sysSFX, ok := detectSystemSFXFormat(r, size, offsets); ok {
		return sysSFX, nil
	}

	// If no SFX archive was found in the overlay, fall back to any deferred DOS EXE packer.
	if deferredExePacker.Kind == KindNative {
		deferredExePacker.Inner = detectInnerLayer(r, size, deferredExePacker, 0)
		return deferredExePacker, nil
	}

	// Stage 3: Broad fallback via sourcekris/idarc (190+ signatures, full-stream
	// structural checks, PE/NE/MZ overlay detection, and Tier 3 EXE packers/SFX).
	if t, name, off, ok := detectViaIDArc(r, size, filePath); ok {
		kind := KindUnsupportedLegacy
		if isIDArcSystemType(t) {
			kind = KindSystemPackage
		}
		return Match{
			Kind:       kind,
			ID:         strings.ToLower(strings.ReplaceAll(name, " ", "_")),
			Name:       name,
			Confidence: format.ConfidenceHeuristic,
			Source:     "idarc",
			DataOffset: off,
		}, nil
	}

	// Stage 4: Extension fallback ONLY for headerless native formats (e.g. mw, lzw).
	if ext := filepath.Ext(filePath); ext != "" {
		for _, f := range format.ByExtension(ext) {
			if f.Headerless() {
				return Match{
					Kind:       KindNative,
					Format:     f,
					ID:         f.ID(),
					Name:       f.Name(),
					Confidence: format.ConfidenceExtension,
					Source:     "extension",
					DataOffset: 0,
				}, nil
			}
		}
	}

	return Match{Kind: KindUnknown}, nil
}

// IdentifyFile opens path and runs the multi-stage Identify pipeline.
func IdentifyFile(path string, forceFormat string) (Match, error) {
	f, err := os.Open(path)
	if err != nil {
		return Match{Kind: KindUnknown}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return Match{Kind: KindUnknown}, err
	}
	if info.IsDir() {
		return Match{Kind: KindUnknown}, fmt.Errorf("%s is a directory", path)
	}

	return Identify(f, info.Size(), path, forceFormat)
}
