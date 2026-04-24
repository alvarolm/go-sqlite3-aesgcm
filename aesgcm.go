package aesgcm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

// pepper domain-separates this VFS's keys from other adapters.
// It is baked into the file format and must not change without a version bump.
//
// Replaceable with:
//
//	go build -ldflags="-X github.com/alvarolm/go-sqlite3-aesgcm.pepper=..."
var pepper = "go-sqlite3-aesgcm/v1"

const (
	keySize   = 32 // AES-256
	nonceSize = 24 // 192-bit — pushes AES-GCM random-nonce birthday bound to ~2^96
	tagSize   = 16 // GCM tag

	// reserveBytes is the per-page tail reserved for nonce + GCM tag.
	// The user must set PRAGMA reserve_bytes = 40 before the first write to a new DB.
	reserveBytes = nonceSize + tagSize // 40

	// pageSize is fixed at 4096. SQLite's default and the only value supported here.
	pageSize = 4096

	// usablePerPage is the plaintext region inside each main-DB page.
	usablePerPage = pageSize - reserveBytes // 4056

	// auxHKDFInfoKey domain-separates the aux subkey from the main key.
	auxHKDFInfoKey = "aesgcm-aux-v1"
)

// Creator produces an AES-256-GCM AEAD and aux key given raw key material.
// A nil AEAD means the key material is not the expected length.
type Creator interface {
	// KDF derives 32 bytes of key material from a passphrase.
	// If text is empty, a random key is returned.
	KDF(text string) []byte

	// Keys constructs the main-DB AEAD and the aux-file subkey.
	// Returns (nil, nil) if key is not 32 bytes.
	Keys(key []byte) (mainAEAD aead, auxKey []byte)
}

// aead is a narrow view of cipher.AEAD sufficient for this package.
// Kept as an interface to allow test substitution.
type aead interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

type aesgcmCreator struct{}

func (aesgcmCreator) KDF(text string) []byte {
	if text == "" {
		k := make([]byte, keySize)
		if _, err := rand.Read(k); err != nil {
			panic(err)
		}
		return k
	}
	return argon2.IDKey([]byte(text), []byte(pepper), 3, 64*1024, 4, keySize)
}

// lcm returns the least common multiple of a and b, or 0 if either is <= 0.
// Used by SectorSize to align the base VFS sector size with our crypto block.
func lcm(a, b int) int {
	if a <= 0 || b <= 0 {
		return 0
	}
	g := a
	for n := b; n != 0; {
		g, n = n, g%n
	}
	return a / g * b
}

func (aesgcmCreator) Keys(key []byte) (aead, []byte) {
	if len(key) != keySize {
		return nil, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil
	}
	a, err := cipher.NewGCMWithNonceSize(block, nonceSize)
	if err != nil {
		return nil, nil
	}
	aux := make([]byte, keySize)
	r := hkdf.New(sha256.New, key, nil, []byte(auxHKDFInfoKey))
	if _, err := io.ReadFull(r, aux); err != nil {
		return nil, nil
	}
	return a, aux
}
