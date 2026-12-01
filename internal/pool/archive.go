package pool

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"sync"
)

// ArchiveName is the batch archive next to the journal: every settlement the node accepted, as the pool
// publishes it (window log, body, signature, expected payouts), one gzip member per batch. The journal keeps a
// slim record with the member's offset, so the pool never holds window logs in memory and reads a record only
// when /batches asks for it.
const ArchiveName = "pulse-batches.jsonl.gz"

// Archive is an append-only file of gzip members, synced on every append.
type Archive struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
}

// OpenArchive opens (or creates) the archive at path with mode 0600; truncate starts it empty.
func OpenArchive(path string, truncate bool) (*Archive, error) {
	flags := os.O_CREATE | os.O_RDWR
	if truncate {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Archive{path: path, f: f, size: st.Size()}, nil
}

// Append writes rec as one gzip member at the end of the file, syncs it and returns its offset + 1 (the value
// a journal batch event carries). A torn member left by a crash is never referenced: the next append goes after it.
func (a *Archive) Append(rec *BatchRecord) (int64, error) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err := json.NewEncoder(zw).Encode(rec); err != nil {
		return 0, err
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	off := a.size
	if _, err := a.f.WriteAt(buf.Bytes(), off); err != nil {
		return 0, err
	}
	if err := a.f.Sync(); err != nil {
		return 0, err
	}
	a.size += int64(buf.Len())
	return off + 1, nil
}

// Read returns the record at ref (an offset + 1 from Append).
func (a *Archive) Read(ref int64) (*BatchRecord, error) {
	a.mu.Lock()
	size := a.size
	a.mu.Unlock()
	if ref <= 0 || ref > size {
		return nil, io.ErrUnexpectedEOF
	}
	zr, err := gzip.NewReader(bufio.NewReader(io.NewSectionReader(a.f, ref-1, size-(ref-1))))
	if err != nil {
		return nil, err
	}
	zr.Multistream(false)
	var rec BatchRecord
	if err := json.NewDecoder(zr).Decode(&rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// Size is the archive's length in bytes.
func (a *Archive) Size() int64 { a.mu.Lock(); defer a.mu.Unlock(); return a.size }

// Close closes the file.
func (a *Archive) Close() error { return a.f.Close() }
