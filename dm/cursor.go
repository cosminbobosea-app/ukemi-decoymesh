package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"time"
)

const (
	cursorKeyVersion  = byte(1)
	maxLabyrinthDepth = 20
	cursorTTL         = 30 * time.Minute
	cursorPlainLen    = 17 // version(1) | depth(1) | exp(8) | canaryNonce(7)
	maxCursorChars    = 128
)

var cursorAAD = []byte("mesh-page-v1")

type cursorCodec struct {
	aead     cipher.AEAD
	prevAEAD cipher.AEAD
	depthCap uint8
}

func newLabyrinthAEAD(secret []byte) cipher.AEAD {
	// Derive an isolated 256-bit AES key from the secret under its own domain.
	block, err := aes.NewCipher(macWith(secret, "labyrinth", nil))
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func clampDepthCap(depthCap uint8) uint8 {
	if depthCap == 0 || depthCap > maxLabyrinthDepth {
		return maxLabyrinthDepth
	}
	return depthCap
}

func newCursorCodec(keys keyring) *cursorCodec {
	return newCursorCodecWithDepth(keys, maxLabyrinthDepth)
}

func newCursorCodecWithDepth(keys keyring, depthCap uint8) *cursorCodec {
	c := &cursorCodec{
		aead:     newLabyrinthAEAD(keys.secret),
		depthCap: clampDepthCap(depthCap),
	}
	if len(keys.prevSecret) > 0 {
		c.prevAEAD = newLabyrinthAEAD(keys.prevSecret)
	}
	return c
}

func (c *cursorCodec) effectiveDepthCap() uint8 {
	return clampDepthCap(c.depthCap)
}

func (c *cursorCodec) seal(canaryID string, depth uint8, now time.Time) (string, bool) {
	if depth > c.effectiveDepthCap() {
		return "", false
	}
	nonceID, err := hex.DecodeString(canaryID)
	if err != nil || len(nonceID) != 7 {
		return "", false
	}
	var pt [cursorPlainLen]byte
	pt[0] = cursorKeyVersion
	pt[1] = depth
	binary.BigEndian.PutUint64(pt[2:10], uint64(now.Add(cursorTTL).Unix()))
	copy(pt[10:17], nonceID)

	iv := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", false
	}
	sealed := c.aead.Seal(iv, iv, pt[:], cursorAAD)
	return base64.RawURLEncoding.EncodeToString(sealed), true
}

// open verifies and decrypts a cursor silently; any invalid input returns ok=false.
func (c *cursorCodec) open(raw, expectedCanaryID string, now time.Time) (uint8, bool) {
	if len(raw) == 0 || len(raw) > maxCursorChars {
		return 0, false
	}
	blob, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	ns := c.aead.NonceSize()
	if err != nil || len(blob) < ns+c.aead.Overhead()+cursorPlainLen {
		return 0, false
	}
	pt, err := c.aead.Open(nil, blob[:ns], blob[ns:], cursorAAD)
	if err != nil && c.prevAEAD != nil {
		pt, err = c.prevAEAD.Open(nil, blob[:ns], blob[ns:], cursorAAD)
	}
	if err != nil || len(pt) != cursorPlainLen || pt[0] != cursorKeyVersion {
		return 0, false
	}
	depth := pt[1]
	if depth > c.effectiveDepthCap() {
		return 0, false
	}
	exp := int64(binary.BigEndian.Uint64(pt[2:10]))
	if now.Unix() > exp || exp > now.Add(cursorTTL+time.Minute).Unix() {
		return 0, false
	}
	gotID := hex.EncodeToString(pt[10:17])
	if !hmac.Equal([]byte(gotID), []byte(expectedCanaryID)) {
		return 0, false
	}
	return depth, true
}
