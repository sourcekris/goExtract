package format

import (
	"io"
	"time"
)

// Confidence indicates how strongly a format recognizes an input byte stream.
type Confidence int

const (
	ConfidenceNone      Confidence = 0
	ConfidenceExtension Confidence = 10 // Fallback only for headerless raw streams
	ConfidenceHeuristic Confidence = 50 // Structural header validation without strong magic
	ConfidenceExact     Confidence = 90 // Unambiguous magic/trailer + structural validation
)

func (c Confidence) String() string {
	switch {
	case c >= ConfidenceExact:
		return "exact"
	case c >= ConfidenceHeuristic:
		return "heuristic"
	case c >= ConfidenceExtension:
		return "extension"
	default:
		return "none"
	}
}

// ProbeResult describes the result of probing raw archive bytes.
type ProbeResult struct {
	Confidence Confidence
	Variant    string // Optional format subtype/version (e.g. "ASD02", "FAR 1B")
}

// Entry describes a single file or directory inside an archive.
type Entry struct {
	Name           string    `json:"name"`
	Size           int64     `json:"size"`            // -1 if unknown (e.g. raw single-file streams)
	CompressedSize int64     `json:"compressed_size"` // -1 if unknown
	ModTime        time.Time `json:"mod_time,omitempty"`
	Method         string    `json:"method,omitempty"`
	CRC            uint32    `json:"crc,omitempty"`
	HasCRC         bool      `json:"has_crc,omitempty"`
	IsDir          bool      `json:"is_dir,omitempty"`
}

// ExtractOptions controls archive listing and extraction behavior.
type ExtractOptions struct {
	DestDir      string
	Overwrite    bool
	TestOnly     bool   // Decompress and verify integrity without writing files
	Flatten      bool   // Strip directory components and extract basenames only
	Verbose      bool
	Quiet        bool
	OriginalName string // Original archive filename (used for headerless single-file streams)
}

// EntrySink receives decoded archive entries from format implementations.
// Centralizing writes through EntrySink guarantees consistent path sanitization
// (Zip-Slip defense), overwrite rules, --test mode, and reporting.
type EntrySink interface {
	// WriteEntry writes an entry's contents from r to the destination.
	// If entry.IsDir is true, r may be nil and a directory is ensured.
	WriteEntry(entry Entry, r io.Reader) error
}

// Format is the interface every native archive module implements.
type Format interface {
	// ID returns the canonical lowercase identifier (e.g. "zar", "mar", "pak").
	ID() string
	// Name returns a human-readable format name (e.g. "Zip-Archiv (ZAR)").
	Name() string
	// Extensions returns common file extensions without leading dots (lowercase).
	Extensions() []string
	// Headerless returns true only for raw compression streams that have no
	// magic header/trailer and require extension hints or explicit -f selection.
	Headerless() bool

	// Probe inspects raw archive bytes independently of the filename.
	// It must never panic on truncated, empty, or arbitrary data.
	Probe(r io.ReaderAt, size int64) ProbeResult

	// List returns metadata for all entries in the archive without extracting data.
	List(r io.ReaderAt, size int64, opts ExtractOptions) ([]Entry, error)

	// Extract decodes all archive entries and streams them to sink.
	Extract(r io.ReaderAt, size int64, sink EntrySink, opts ExtractOptions) error
}
