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

// mint: day(2) | lure(1) | nonce(7) | sig(10) = 32 base32 chars.
func (k keyring) mint(lure byte, now time.Time) string {
	b := make([]byte, 10, 20)
	binary.BigEndian.PutUint16(b, day(now))
	b[2] = lure
	if _, err := rand.Read(b[3:10]); err != nil {
		panic(err)
	}
	return b32.EncodeToString(append(b, k.mac("canary", b)[:10]...))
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
	ok := hmac.Equal(b[10:], macWith(k.secret, "canary", b[:10])[:10])
	if !ok && len(k.prevSecret) > 0 {
		ok = hmac.Equal(b[10:], macWith(k.prevSecret, "canary", b[:10])[:10])
	}
	if !ok {
		return invalid, 0, ""
	}
	id := hex.EncodeToString(b[3:10])
	age := int(day(now)) - int(binary.BigEndian.Uint16(b))
	if age < -1 || age > k.effectiveMaxAgeDays() {
		return expired, b[2], id
	}
	return valid, b[2], id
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
