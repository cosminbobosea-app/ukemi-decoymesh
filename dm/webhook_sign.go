package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func (g *aggregator) deliverOne(client *http.Client, targetURL string, a alert) {
	if targetURL == "" {
		return
	}
	body, _ := json.Marshal(a)
	status, err := sendWebhookWithRetry(client, targetURL, body, g.signingSecret)
	if err != nil {
		g.metrics.incAlertFailed()
		slog.Error("webhook_failed", "canary_id", a.Canary)
		return
	}
	if status >= 300 {
		g.metrics.incAlertFailed()
		slog.Error("webhook_failed", "status", status)
	} else if status >= 200 {
		g.metrics.incAlertSent()
	}
}

func recvAlert(prioCh, outCh chan alert) (alert, bool, bool) {
	if prioCh != nil {
		select {
		case a, ok := <-prioCh:
			return a, ok, true
		default:
		}
	}
	select {
	case a, ok := <-prioCh:
		return a, ok, true
	case a, ok := <-outCh:
		return a, ok, false
	}
}

const (
	webhookSigHeader  = "X-DecoyMesh-Signature"
	maxForensicLen    = 128
	minSigningSecret  = 32
	defaultSigMaxSkew = 5 * time.Minute
)

// validateWebhookURL enforces http/https schemes with a non-empty host when WEBHOOK_URL is set.
func validateWebhookURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("WEBHOOK_URL must be a valid http:// or https:// URL")
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("WEBHOOK_URL must not contain credentials or fragments")
	}
	return nil
}

// sendWebhookWithRetry posts a signed alert payload with up to 2 short retries on 5xx/network errors.
func sendWebhookWithRetry(client *http.Client, targetURL string, body, secret []byte) (int, error) {
	backoffs := []time.Duration{0, 100 * time.Millisecond, 250 * time.Millisecond}
	var evBuf [8]byte
	_, _ = rand.Read(evBuf[:])
	eventID := hex.EncodeToString(evBuf[:])
	var lastStatus int
	var lastErr error
	for _, wait := range backoffs {
		if wait > 0 {
			time.Sleep(wait)
		}
		req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-DecoyMesh-Event-ID", eventID)
		if len(secret) > 0 {
			req.Header.Set(webhookSigHeader, signWebhookPayload(secret, body, time.Now()))
		}
		res, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
		res.Body.Close()
		lastStatus, lastErr = res.StatusCode, nil
		if res.StatusCode < 500 {
			return res.StatusCode, nil
		}
	}
	return lastStatus, lastErr
}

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
			if tsStr != "" {
				return false
			}
			tsStr = strings.TrimPrefix(p, "t=")
		} else if strings.HasPrefix(p, "v1=") {
			if v1Hex != "" {
				return false
			}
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
	nowSec := now.UTC().Unix()
	maxSkewSec := int64(maxSkew / time.Second)
	if ts < nowSec-maxSkewSec || ts > nowSec+maxSkewSec {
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
