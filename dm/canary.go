package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"time"
)

const maxAgeDays = 30

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

type keyring struct{ secret []byte }

func (k keyring) mac(label string, data []byte) []byte {
	m := hmac.New(sha256.New, k.secret)
	m.Write([]byte(label + "\x00"))
	m.Write(data)
	return m.Sum(nil)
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
	b, err := b32.DecodeString(tok)
	if err != nil || len(b) != 20 || !hmac.Equal(b[10:], k.mac("canary", b[:10])[:10]) {
		return invalid, 0, ""
	}
	id := hex.EncodeToString(b[3:10])
	age := int(day(now)) - int(binary.BigEndian.Uint16(b))
	if age < 0 || age > maxAgeDays {
		return expired, b[2], id
	}
	return valid, b[2], id
}

// prefix derives a unique internal route per installation from the secret.
func (k keyring) prefix() string {
	return "/mesh-" + hex.EncodeToString(k.mac("prefix", nil)[:4])
}

// ipHash produces a daily-rotating pseudonym (still personal data).
func (k keyring) ipHash(ip string, now time.Time) string {
	d := binary.BigEndian.AppendUint16(nil, day(now))
	return hex.EncodeToString(k.mac("ip", append(d, ip...))[:8])
}
