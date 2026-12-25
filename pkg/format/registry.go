package format

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

var (
	mu       sync.RWMutex
	registry = map[string]Format{}
)

// Register adds a native format to the global registry.
// It panics if a format with the same ID is registered twice.
func Register(f Format) {
	if f == nil {
		panic("format: Register called with nil Format")
	}
	id := strings.ToLower(strings.TrimSpace(f.ID()))
	if id == "" {
		panic("format: Register called with empty format ID")
	}

	mu.Lock()
	defer mu.Unlock()
	if _, exists := registry[id]; exists {
		panic(fmt.Sprintf("format: duplicate registration for ID %q", id))
	}
	registry[id] = f
}

// ByID returns the registered Format matching id (case-insensitive).
func ByID(id string) (Format, bool) {
	mu.RLock()
	defer mu.RUnlock()
	f, ok := registry[strings.ToLower(strings.TrimSpace(id))]
	return f, ok
}

// All returns all registered formats sorted alphabetically by ID.
func All() []Format {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Format, 0, len(registry))
	for _, f := range registry {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID() < out[j].ID()
	})
	return out
}

// ByExtension returns all registered formats declaring ext (with or without leading dot).
func ByExtension(ext string) []Format {
	clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ext), "."))
	if clean == "" {
		return nil
	}

	mu.RLock()
	defer mu.RUnlock()
	var matches []Format
	for _, f := range registry {
		for _, e := range f.Extensions() {
			if strings.ToLower(strings.TrimPrefix(e, ".")) == clean {
				matches = append(matches, f)
				break
			}
		}
	}
	sort.Slice(matches, func(i, j int) bool {
		return matches[i].ID() < matches[j].ID()
	})
	return matches
}
