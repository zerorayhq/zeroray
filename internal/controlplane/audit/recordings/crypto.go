package recordings

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// Labels of api/spec/recording.md section 4 and IF-2 OpenRecording.
const (
	chunkADLabel = "zeroray/recording/v1"
	keyInfoLabel = "zeroray/recording-key/v1"
	// keyWrapLabel binds a wrapped recording key to its recording in the
	// master key envelope (ADR-0034).
	keyWrapLabel = "zeroray/recording-key-wrap/v1"
)

// Size limits of api/spec/recording.md section 3.
const (
	MaxChunkPlaintext = 4 << 20
	gcmTagSize        = 16
	keySize           = 32
)

var errChunkAuth = errors.New("recordings: chunk authentication failed")

// chunkNonce is 4 zero bytes followed by the sequence number, big-endian.
func chunkNonce(seq uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

// chunkAD is the label, the 16 raw bytes of the recording ID and the
// sequence number, big-endian.
func chunkAD(id [16]byte, seq uint64) []byte {
	ad := make([]byte, 0, len(chunkADLabel)+16+8)
	ad = append(ad, chunkADLabel...)
	ad = append(ad, id[:]...)
	return binary.BigEndian.AppendUint64(ad, seq)
}

// openChunk decrypts and authenticates one chunk.
func openChunk(key []byte, id [16]byte, seq uint64, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, chunkNonce(seq), ciphertext, chunkAD(id, seq))
	if err != nil {
		return nil, errChunkAuth
	}
	return pt, nil
}

// sealChunk encrypts one chunk as the data plane does; used by tests and
// tools.
func sealChunk(key []byte, id [16]byte, seq uint64, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, chunkNonce(seq), plaintext, chunkAD(id, seq)), nil
}

// sealKey seals the recording key to the data plane's one-time X25519 key
// with HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM
// and info label || recording ID (IF-2 OpenRecordingResponse).
func sealKey(recipient []byte, id [16]byte, key []byte) (enc, sealed []byte, err error) {
	pub, err := ecdh.X25519().NewPublicKey(recipient)
	if err != nil {
		return nil, nil, err
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), keyInfo(id))
	if err != nil {
		return nil, nil, err
	}
	sealed, err = sender.Seal(nil, key)
	if err != nil {
		return nil, nil, err
	}
	return enc, sealed, nil
}

func keyInfo(id [16]byte) []byte {
	return append([]byte(keyInfoLabel), id[:]...)
}

func wrapAD(id [16]byte) []byte {
	return append([]byte(keyWrapLabel), id[:]...)
}

// chunkListSHA256 is lowercase hex of SHA-256 over the concatenated 32-byte
// plaintext hashes (api/spec/recording.md section 5).
func chunkListSHA256(hashes [][]byte) string {
	h := sha256.New()
	for _, c := range hashes {
		h.Write(c)
	}
	return hex.EncodeToString(h.Sum(nil))
}
