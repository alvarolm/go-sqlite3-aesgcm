package aesgcm

import (
	"crypto/rand"
	"encoding/binary"
	"io"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/util/vfsutil"
	"github.com/ncruces/go-sqlite3/vfs"
)

// logBlockSize is the plaintext block unit the wrapper presents to SQLite.
// Chosen to match the main-DB page size so aux files (WAL / journal /
// subjournal / transient DB) share an encryption block with a page.
const logBlockSize = pageSize

// physBlockSize is the on-disk block size: logical block + nonce + tag.
// Per-block layout on disk: [ciphertext(logBlockSize) | nonce(nonceSize) | tag(tagSize)].
const physBlockSize = logBlockSize + reserveBytes

// auxHeader is an 18-byte plaintext prologue written at offset 0 of every
// aux file. It carries a format version and a per-file random 128-bit ID
// that is folded into the AEAD AAD on every block, so ciphertext replayed
// from a different file fails authentication.
const (
	auxHeaderSize    = 2 + auxFileIDSize
	auxHeaderVersion = 1
	auxFileIDSize    = 16
)

func logRoundDown(i int64) int64 { return i &^ (logBlockSize - 1) }
func logRoundUp[T int | int64](i T) T {
	return (i + (logBlockSize - 1)) &^ (logBlockSize - 1)
}
func physRoundUp[T int | int64](i T) T {
	return (logRoundUp(i) / logBlockSize) * physBlockSize
}

// physBlockOff returns the on-disk offset of block blockN. With the 18-byte
// prologue, block N lives at offset auxHeaderSize + N*physBlockSize.
func physBlockOff(blockN int64) int64 { return int64(auxHeaderSize) + blockN*physBlockSize }

// Aux-file roles. One byte per role is folded into the AEAD AAD alongside the
// fileID and block number, so blocks cannot be swapped across roles without
// failing authentication. Cross-file replay within the same role is prevented
// by the per-file random ID in AAD.
const (
	auxRoleJournal     byte = 0x01 // OPEN_MAIN_JOURNAL
	auxRoleWAL         byte = 0x02 // OPEN_WAL
	auxRoleSubjournal  byte = 0x03 // OPEN_SUBJOURNAL
	auxRoleTempJournal byte = 0x04 // OPEN_TEMP_JOURNAL
	auxRoleTransient   byte = 0x05 // OPEN_TRANSIENT_DB / unknown
)

func auxRoleFromFlags(flags vfs.OpenFlag) byte {
	switch {
	case flags&vfs.OPEN_WAL != 0:
		return auxRoleWAL
	case flags&vfs.OPEN_MAIN_JOURNAL != 0:
		return auxRoleJournal
	case flags&vfs.OPEN_SUBJOURNAL != 0:
		return auxRoleSubjournal
	case flags&vfs.OPEN_TEMP_JOURNAL != 0:
		return auxRoleTempJournal
	default:
		return auxRoleTransient
	}
}

// auxFile wraps rollback journal / WAL / subjournal / transient-DB / temp files
// with per-block AES-256-GCM AEAD. Every 4096-byte logical block becomes a
// 4136-byte physical block on disk, preceded by an 18-byte plaintext prologue
// at offset 0 carrying a format version and a per-file random 128-bit ID.
//
// Offsets are translated at the VFS layer and Size() reports the logical size
// so SQLite still sees block-aligned files.
//
// Fresh random 24-byte nonces are generated per write, so ciphertext is
// non-deterministic across snapshots. AAD = role_byte || fileID || blockNumber_be64.
type auxFile struct {
	vfs.File
	aead     aead
	role     byte
	fileID   [auxFileIDSize]byte
	hasID    bool // true once the prologue has been read (open) or written (fresh file)
	buf      [physBlockSize]byte
	scratch  [logBlockSize]byte              // reused plaintext scratch for WriteAt
	aadBuf   [1 + auxFileIDSize + 8]byte     // role || fileID || blockNumber_be64
	nonceBuf [nonceSize]byte                 // nonce scratch — sealBlock generates here, readBlock saves here
}

// loadHeader reads the prologue if present. Returns (true, nil) if the header
// was successfully loaded and f.fileID is populated; (false, nil) if the file
// is empty or shorter than auxHeaderSize (caller should treat as "nothing on
// disk yet"); (false, err) on corruption (bad version → NOTADB) or IO error.
//
// Idempotent: subsequent calls are no-ops once f.hasID is set.
func (f *auxFile) loadHeader() (ok bool, err error) {
	if f.hasID {
		return true, nil
	}
	size, err := f.File.Size()
	if err != nil {
		return false, err
	}
	if size < auxHeaderSize {
		return false, nil
	}
	var h [auxHeaderSize]byte
	if _, err := f.File.ReadAt(h[:], 0); err != nil && err != io.EOF {
		return false, err
	}
	if binary.BigEndian.Uint16(h[:2]) != auxHeaderVersion {
		return false, sqlite3.NOTADB
	}
	copy(f.fileID[:], h[2:])
	f.hasID = true
	return true, nil
}

// ensureHeader is for the write path. Loads an existing prologue, or creates
// one with a fresh random fileID if the file is currently empty/short.
//
// Order matters: the prologue is written to disk BEFORE any block ciphertext
// lands. If the process crashes between ensureHeader and sealBlock, the file
// contains just an 18-byte prologue — still openable, readBlock for any block
// will hit EOF cleanly.
func (f *auxFile) ensureHeader() error {
	ok, err := f.loadHeader()
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	var h [auxHeaderSize]byte
	binary.BigEndian.PutUint16(h[:2], auxHeaderVersion)
	if _, err := rand.Read(h[2:]); err != nil {
		return err
	}
	if _, err := f.File.WriteAt(h[:], 0); err != nil {
		return err
	}
	copy(f.fileID[:], h[2:])
	f.hasID = true
	return nil
}

// aad builds the AAD for a block into f.aadBuf and returns the valid slice.
// Reused across calls; caller must hand it to Seal/Open before the next aad().
func (f *auxFile) aad(blockN int64) []byte {
	f.aadBuf[0] = f.role
	copy(f.aadBuf[1:1+auxFileIDSize], f.fileID[:])
	binary.BigEndian.PutUint64(f.aadBuf[1+auxFileIDSize:], uint64(blockN))
	return f.aadBuf[:]
}

// readBlock reads the physical block for blockN, decrypts it, and returns the
// plaintext. Returns io.EOF (or io.ErrUnexpectedEOF) if the block isn't on
// disk, sqlite3.IOERR_DATA on authentication failure, or any other lower-level
// read error unchanged.
//
// Caller is responsible for ensuring f.hasID is true before calling — readBlock
// does not load the prologue itself, because the hot path has already loaded it
// on the first syscall and we want the AAD to be stable from then on.
//
// Zero-alloc path (modulo whatever the AEAD internals allocate). Decrypts in
// place inside f.buf using the cipher.AEAD documented ciphertext[:0] form: the
// nonce is saved off, the tag is moved down to be contiguous with the
// ciphertext, then Open writes plaintext over the ciphertext region.
func (f *auxFile) readBlock(blockN int64) ([]byte, error) {
	m, rerr := f.File.ReadAt(f.buf[:], physBlockOff(blockN))
	if m != physBlockSize {
		if rerr == nil {
			rerr = io.ErrUnexpectedEOF
		}
		return nil, rerr
	}
	// Save the nonce before the tag move clobbers part of its slot.
	copy(f.nonceBuf[:], f.buf[logBlockSize:logBlockSize+nonceSize])
	// Move the tag down so f.buf[:logBlockSize+tagSize] = ct||tag. Source
	// [logBlockSize+nonceSize : physBlockSize] and destination
	// [logBlockSize : logBlockSize+tagSize] do not overlap (gap at
	// [logBlockSize+tagSize : logBlockSize+nonceSize]); plain copy() is safe.
	copy(f.buf[logBlockSize:logBlockSize+tagSize], f.buf[logBlockSize+nonceSize:physBlockSize])
	ct := f.buf[:logBlockSize+tagSize]
	if _, err := f.aead.Open(ct[:0], f.nonceBuf[:], ct, f.aad(blockN)); err != nil {
		return nil, sqlite3.IOERR_DATA
	}
	return f.buf[:logBlockSize], nil
}

// sealBlock encrypts plain (logBlockSize bytes) with a fresh random nonce and
// writes the resulting physical block to disk at physBlockOff(blockN).
//
// Caller is responsible for ensuring f.hasID is true before calling.
//
// Seals directly into f.buf to avoid the 4 KB ciphertext memcpy. Seal writes
// ct(logBlockSize) || tag(tagSize) starting at f.buf[0]; we then move the tag
// to its on-disk slot at the end and place the nonce in the middle. Ordering
// matters: the tag move must read from [logBlockSize : logBlockSize+tagSize]
// before the nonce write overwrites that range.
func (f *auxFile) sealBlock(blockN int64, plain []byte) error {
	if _, err := rand.Read(f.nonceBuf[:]); err != nil {
		return err
	}
	f.aead.Seal(f.buf[:0], f.nonceBuf[:], plain, f.aad(blockN))
	// f.buf now: [ct(logBlockSize) | tag(tagSize) | stale(nonceSize-tagSize)].
	// Required on-disk: [ct(logBlockSize) | nonce(nonceSize) | tag(tagSize)].
	// Move the tag first (its source range is about to be overwritten by the nonce).
	copy(f.buf[logBlockSize+nonceSize:physBlockSize], f.buf[logBlockSize:logBlockSize+tagSize])
	// Place the nonce into its on-disk slot.
	copy(f.buf[logBlockSize:logBlockSize+nonceSize], f.nonceBuf[:])

	m, werr := f.File.WriteAt(f.buf[:], physBlockOff(blockN))
	if m != physBlockSize {
		return werr
	}
	return nil
}

func (f *auxFile) ReadAt(p []byte, off int64) (n int, err error) {
	ok, lerr := f.loadHeader()
	if lerr != nil {
		return 0, lerr
	}
	if !ok {
		// File is empty or shorter than a prologue — SQLite treats this as
		// "nothing to read" (matches xchacha behavior for empty aux files).
		return 0, io.EOF
	}

	min := logRoundDown(off)
	max := logRoundUp(off + int64(len(p)))

	for ; min < max; min += logBlockSize {
		blockN := min / logBlockSize
		plain, rerr := f.readBlock(blockN)
		if rerr != nil {
			if n == 0 && (rerr == io.EOF || rerr == io.ErrUnexpectedEOF) {
				return 0, io.EOF
			}
			return n, rerr
		}
		data := plain
		if off > min {
			data = data[off-min:]
		}
		n += copy(p[n:], data)
	}
	return n, nil
}

func (f *auxFile) WriteAt(p []byte, off int64) (n int, err error) {
	if err := f.ensureHeader(); err != nil {
		return 0, err
	}

	min := logRoundDown(off)
	max := logRoundUp(off + int64(len(p)))

	for ; min < max; min += logBlockSize {
		blockN := min / logBlockSize
		plain := f.scratch[:]
		full := off <= min && len(p[n:]) >= logBlockSize

		if full {
			copy(plain, p[n:n+logBlockSize])
		} else {
			start := int64(0)
			if off > min {
				start = off - min
			}
			writeLen := int64(logBlockSize) - start
			if writeLen > int64(len(p)-n) {
				writeLen = int64(len(p) - n)
			}

			existing, rerr := f.readBlock(blockN)
			switch rerr {
			case nil:
				// readBlock returns f.buf[:logBlockSize]; full overwrite of plain.
				copy(plain, existing)
			case io.EOF, io.ErrUnexpectedEOF:
				// Past EOF: explicitly zero the holes the partial copy won't
				// touch — buffer reuse means we can't rely on implicit zero-init.
				clear(plain[:start])
				clear(plain[start+writeLen:])
			default:
				return n, rerr
			}
			copy(plain[start:], p[n:n+int(writeLen)])
		}

		if err := f.sealBlock(blockN, plain); err != nil {
			return n, err
		}

		if full {
			n += logBlockSize
		} else {
			start := int64(0)
			if off > min {
				start = off - min
			}
			consumed := int64(logBlockSize) - start
			if consumed > int64(len(p)-n) {
				consumed = int64(len(p) - n)
			}
			n += int(consumed)
		}
	}
	return n, nil
}

func (f *auxFile) Truncate(size int64) error {
	return f.File.Truncate(int64(auxHeaderSize) + physRoundUp(size))
}

// Size translates the physical on-disk size back to what SQLite expects
// (multiples of logBlockSize). A trailing partial block from an interrupted
// write is floored out — SQLite's WAL recovery trusts mxFrame in the header
// over file size, so trailing garbage is harmless. A file with no prologue
// (or less than the prologue) reports logical size 0.
func (f *auxFile) Size() (int64, error) {
	phys, err := f.File.Size()
	if err != nil {
		return 0, err
	}
	if phys < auxHeaderSize {
		return 0, nil
	}
	blocks := (phys - int64(auxHeaderSize)) / physBlockSize
	return blocks * logBlockSize, nil
}

func (f *auxFile) SectorSize() int {
	if s := lcm(f.File.SectorSize(), logBlockSize); s > 0 {
		return s
	}
	return logBlockSize
}

func (f *auxFile) DeviceCharacteristics() vfs.DeviceCharacteristic {
	// Strip IOCAP_ATOMIC4K and IOCAP_BATCH_ATOMIC: physical blocks are 4136 B,
	// so the underlying FS cannot atomically write one block.
	return f.File.DeviceCharacteristics() & (0 |
		vfs.IOCAP_IMMUTABLE |
		vfs.IOCAP_SEQUENTIAL |
		vfs.IOCAP_SUBPAGE_READ |
		vfs.IOCAP_UNDELETABLE_WHEN_OPEN)
}

func (f *auxFile) ChunkSize(size int)                 { vfsutil.WrapChunkSize(f.File, physRoundUp(size)) }
func (f *auxFile) SizeHint(size int64) error          { return vfsutil.WrapSizeHint(f.File, physRoundUp(size)) }
func (f *auxFile) Pragma(n, v string) (string, error) { return vfsutil.WrapPragma(f.File, n, v) }
func (f *auxFile) Unwrap() vfs.File                   { return f.File }
func (f *auxFile) SharedMemory() vfs.SharedMemory     { return vfsutil.WrapSharedMemory(f.File) }
func (f *auxFile) LockState() vfs.LockLevel           { return vfsutil.WrapLockState(f.File) }
func (f *auxFile) PersistWAL() bool                   { return vfsutil.WrapPersistWAL(f.File) }
func (f *auxFile) SetPersistWAL(keep bool)            { vfsutil.WrapSetPersistWAL(f.File, keep) }
func (f *auxFile) HasMoved() (bool, error)            { return vfsutil.WrapHasMoved(f.File) }
func (f *auxFile) Overwrite() error                   { return vfsutil.WrapOverwrite(f.File) }
func (f *auxFile) SyncSuper(s string) error           { return vfsutil.WrapSyncSuper(f.File, s) }
func (f *auxFile) CommitPhaseTwo() error              { return vfsutil.WrapCommitPhaseTwo(f.File) }
func (f *auxFile) BeginAtomicWrite() error            { return vfsutil.WrapBeginAtomicWrite(f.File) }
func (f *auxFile) CommitAtomicWrite() error           { return vfsutil.WrapCommitAtomicWrite(f.File) }
func (f *auxFile) RollbackAtomicWrite() error         { return vfsutil.WrapRollbackAtomicWrite(f.File) }
func (f *auxFile) CheckpointStart()                   { vfsutil.WrapCheckpointStart(f.File) }
func (f *auxFile) CheckpointDone()                    { vfsutil.WrapCheckpointDone(f.File) }
func (f *auxFile) BusyHandler(h func() bool)          { vfsutil.WrapBusyHandler(f.File, h) }
