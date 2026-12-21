package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	webhookSigHeader  = "X-DecoyMesh-Signature"
	maxForensicLen    = 128
	minSigningSecret  = 32
	defaultSigMaxSkew = 5 * time.Minute
)

// loadWebhookSigningSecret reads optional WEBHOOK_SIGNING_SECRET (>= 32 bytes when set).
func loadWebhookSigningSecret() ([]byte, error) {
	raw := os.Getenv("WEBHOOK_SIGNING_SECRET")
	if raw == "" {
		return nil, nil
	}
	if len(raw) < minSigningSecret {
		return nil, fmt.Errorf("WEBHOOK_SIGNING_SECRET must be at least %d characters", minSigningSecret)
	}
	return []byte(raw), nil
}

func mustLoadWebhookSigningSecret() []byte {
	sec, err := loadWebhookSigningSecret()
	if err != nil {
		log.Fatal(err)
	}
	return sec
}

// signWebhookPayload builds a Stripe-style anti-replay signature over "<unix>.<body>".
func signWebhookPayload(secret, body []byte, now time.Time) string {
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// verifyWebhookSignature validates timestamp skew and constant-time HMAC-SHA256 signature.
func verifyWebhookSignature(secret, body []byte, sigHeader string, now time.Time, maxSkew time.Duration) bool {
	if len(secret) == 0 || sigHeader == "" {
		return false
	}
	if maxSkew <= 0 {
		maxSkew = defaultSigMaxSkew
	}
	var tsStr, v1Hex string
	for _, part := range strings.Split(sigHeader, ",") {
		p := strings.TrimSpace(part)
		if strings.HasPrefix(p, "t=") {
			tsStr = strings.TrimPrefix(p, "t=")
		} else if strings.HasPrefix(p, "v1=") {
			v1Hex = strings.TrimPrefix(p, "v1=")
		}
	}
	if tsStr == "" || v1Hex == "" {
		return false
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false
	}
	diff := now.UTC().Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > maxSkew {
		return false
	}
	gotMAC, err := hex.DecodeString(v1Hex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(body)
	return hmac.Equal(gotMAC, mac.Sum(nil))
}

// sanitizeForensicField strips control/non-ASCII bytes, trims whitespace, and truncates to maxLen.
func sanitizeForensicField(s string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = maxForensicLen
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxLen {
		return out[:maxLen]
	}
	return out
}

func newReplayAlert(lure, canaryID, ip string, isSeeded bool, r *http.Request) alert {
	a := alert{Event: "canary_replay", Lure: lure, Canary: canaryID, IP: ip, priority: isSeeded}
	if r != nil {
		a.Method = sanitizeForensicField(r.Method, 16)
		if r.URL != nil {
			a.Path = sanitizeForensicField(r.URL.Path, maxForensicLen)
		}
		a.UA = sanitizeForensicField(r.UserAgent(), maxForensicLen)
	}
	return a
}
