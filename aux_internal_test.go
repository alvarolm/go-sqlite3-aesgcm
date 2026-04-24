package aesgcm

import (
	"crypto/rand"
	"errors"
	"testing"

	"github.com/ncruces/go-sqlite3"
)

// Test_aux_cross_file_replay: same key, same role, same block number — but a
// different per-file random ID in each aux file. Ciphertext lifted from one
// file and dropped into the other's backing at the matching physical offset
// must fail AEAD authentication, because the fileID in the AAD no longer
// matches the ciphertext-producing fileID.
//
// This is the invariant gocryptfs relies on and that the xchacha sibling
// package did not provide (its README documents "same-role cross-file replay
// is out of scope").
func Test_aux_cross_file_replay(t *testing.T) {
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	a, _ := aesgcmCreator{}.Keys(key)
	if a == nil {
		t.Fatal("Keys returned nil AEAD")
	}

	// Two auxFiles that share the cipher but will have different fileIDs.
	fA := &auxFile{File: &nopFile{}, aead: a, role: auxRoleWAL}
	fB := &auxFile{File: &nopFile{}, aead: a, role: auxRoleWAL}

	// ensureHeader rolls a fresh random fileID and writes the 18B prologue
	// into each backing. After this, fA and fB have different fileIDs.
	if err := fA.ensureHeader(); err != nil {
		t.Fatalf("fA ensureHeader: %v", err)
	}
	if err := fB.ensureHeader(); err != nil {
		t.Fatalf("fB ensureHeader: %v", err)
	}
	if fA.fileID == fB.fileID {
		t.Fatalf("fileIDs collided unexpectedly: %x", fA.fileID)
	}

	// Seal a known plaintext into fA's block 0.
	plain := make([]byte, logBlockSize)
	for i := range plain {
		plain[i] = byte(i)
	}
	if err := fA.sealBlock(0, plain); err != nil {
		t.Fatalf("fA sealBlock: %v", err)
	}

	// Sanity: fA can read its own block back.
	if _, err := fA.readBlock(0); err != nil {
		t.Fatalf("fA readBlock self: %v", err)
	}

	// Transplant the raw 4136 on-disk bytes of fA's block 0 into fB's
	// backing at the matching physical offset. Any existing block data in
	// fB at that offset is overwritten; fB's 18B prologue is untouched.
	srcBacking := fA.File.(*nopFile).backing
	off := physBlockOff(0)
	if int64(len(srcBacking)) < off+physBlockSize {
		t.Fatalf("fA backing too short: %d", len(srcBacking))
	}
	src := srcBacking[off : off+physBlockSize]

	dst := fB.File.(*nopFile)
	// Make sure dst is large enough.
	if _, err := dst.WriteAt(make([]byte, physBlockSize), off); err != nil {
		t.Fatalf("grow dst: %v", err)
	}
	if _, err := dst.WriteAt(src, off); err != nil {
		t.Fatalf("transplant: %v", err)
	}

	// fB.readBlock(0) must refuse the transplanted block — the AAD contains
	// fB's fileID, not fA's, so the GCM tag fails to verify.
	_, err := fB.readBlock(0)
	if err == nil {
		t.Fatalf("expected IOERR_DATA on cross-file replay, got nil")
	}
	if !errors.Is(err, sqlite3.IOERR_DATA) {
		t.Errorf("expected IOERR_DATA, got %v", err)
	}
}

// Test_aux_same_file_roundtrip_after_header: after ensureHeader is called,
// seal-then-read a block round-trips correctly. Regression for the ordering
// in ensureHeader (header must be written before first seal or a crash leaves
// unrecoverable ciphertext).
func Test_aux_same_file_roundtrip_after_header(t *testing.T) {
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	a, _ := aesgcmCreator{}.Keys(key)

	f := &auxFile{File: &nopFile{}, aead: a, role: auxRoleJournal}
	if err := f.ensureHeader(); err != nil {
		t.Fatalf("ensureHeader: %v", err)
	}
	plain := make([]byte, logBlockSize)
	for i := range plain {
		plain[i] = byte(i * 7)
	}
	if err := f.sealBlock(3, plain); err != nil {
		t.Fatalf("sealBlock: %v", err)
	}
	got, err := f.readBlock(3)
	if err != nil {
		t.Fatalf("readBlock: %v", err)
	}
	for i := range plain {
		if got[i] != plain[i] {
			t.Fatalf("byte %d: got %x want %x", i, got[i], plain[i])
		}
	}
}
