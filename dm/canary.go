package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const maxAgeDays = 30

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

type keyring struct {
	secret     []byte
	prevSecret []byte
	maxAgeDays int
}

func macWith(secret []byte, label string, data []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(label + "\x00"))
	m.Write(data)
	return m.Sum(nil)
}

func (k keyring) mac(label string, data []byte) []byte {
	return macWith(k.secret, label, data)
}

func (k keyring) effectiveMaxAgeDays() int {
	if k.maxAgeDays <= 0 {
		return maxAgeDays
	}
	return k.maxAgeDays
}

func day(t time.Time) uint16 { return uint16(t.Unix() / 86400) }

// mint: masked(day(2)|lure(1)) | nonce(7) | sig(10) = 32 base32 chars (v2, uniform prefix).
func (k keyring) mint(lure byte, now time.Time) string {
	p := make([]byte, 10, 20)
	binary.BigEndian.PutUint16(p, day(now))
	p[2] = lure
	if _, err := rand.Read(p[3:10]); err != nil {
		panic(err)
	}
	sig := macWith(k.secret, "canary-v2", p)[:10]
	mask := macWith(k.secret, "tok-mask", p[3:10])[:3]
	out := make([]byte, 20)
	out[0], out[1], out[2] = p[0]^mask[0], p[1]^mask[1], p[2]^mask[2]
	copy(out[3:10], p[3:10])
	copy(out[10:20], sig)
	return b32.EncodeToString(out)
}

func checkWithSecret(sec, b []byte) (uint16, byte, bool) {
	mask := macWith(sec, "tok-mask", b[3:10])[:3]
	var p [10]byte
	p[0], p[1], p[2] = b[0]^mask[0], b[1]^mask[1], b[2]^mask[2]
	copy(p[3:10], b[3:10])
	if hmac.Equal(b[10:], macWith(sec, "canary-v2", p[:])[:10]) {
		return binary.BigEndian.Uint16(p[:2]), p[2], true
	}
	// Legacy v1 unmasked token verification compatibility.
	if hmac.Equal(b[10:], macWith(sec, "canary", b[:10])[:10]) {
		return binary.BigEndian.Uint16(b[:2]), b[2], true
	}
	return 0, 0, false
}

type verdict int

const (
	invalid verdict = iota
	expired
	valid
)

func (k keyring) check(tok string, now time.Time) (verdict, byte, string) {
	if len(tok) != 32 {
		return invalid, 0, ""
	}
	b, err := b32.DecodeString(strings.ToUpper(tok))
	if err != nil || len(b) != 20 {
		return invalid, 0, ""
	}
	d, lure, ok := checkWithSecret(k.secret, b)
	if !ok && len(k.prevSecret) > 0 {
		d, lure, ok = checkWithSecret(k.prevSecret, b)
	}
	if !ok {
		return invalid, 0, ""
	}
	id := hex.EncodeToString(b[3:10])
	age := int(day(now)) - int(d)
	if age < -1 || age > k.effectiveMaxAgeDays() {
		return expired, lure, id
	}
	return valid, lure, id
}

func prefixFor(secret []byte) string {
	return "/mesh-" + hex.EncodeToString(macWith(secret, "prefix", nil)[:4])
}

// prefix derives a unique internal route per installation from the secret.
func (k keyring) prefix() string {
	return prefixFor(k.secret)
}

// prefixes returns the active prefix plus the previous prefix during rotation.
func (k keyring) prefixes() []string {
	cur := prefixFor(k.secret)
	if len(k.prevSecret) == 0 {
		return []string{cur}
	}
	prev := prefixFor(k.prevSecret)
	if prev == cur {
		return []string{cur}
	}
	return []string{cur, prev}
}

// ipHash produces a daily-rotating pseudonym (still personal data).
func (k keyring) ipHash(ip string, now time.Time) string {
	d := binary.BigEndian.AppendUint16(nil, day(now))
	return hex.EncodeToString(k.mac("ip", append(d, ip...))[:8])
}

func hasAnyPrefix(path string, prefixes []string) bool {
	for _, pref := range prefixes {
		if strings.HasPrefix(path, pref+"/") {
			return true
		}
	}
	return false
}

func validatePrevSecret(name, cur, prev string) error {
	if prev == "" {
		return nil
	}
	if len(prev) < 32 {
		return fmt.Errorf("%s is shorter than 32 characters", name)
	}
	if hmac.Equal([]byte(prev), []byte(cur)) {
		return fmt.Errorf("%s must differ from current secret", name)
	}
	return nil
}
