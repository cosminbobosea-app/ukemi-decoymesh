package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	maxCausalSessions, maxCausalRecordsPerSession, maxCausalFieldsPerRecord = 256, 8, 8
	maxCausalKeyLen, maxCausalValLen, maxCausalBodyBytes                    = 32, 64, 4 << 10
	causalSessionTTL                                                        = 15 * time.Minute
)

type causalRecord struct {
	ID     string            `json:"id"`
	Rev    int               `json:"rev"`
	Fields map[string]string `json:"fields"`
}
type causalSession struct {
	rev      int
	seq      uint64
	lastSeen time.Time
	records  []causalRecord
}
type causalStore struct {
	mu       sync.Mutex
	seq      uint64
	sessions map[string]*causalSession
}

func newCausalStore() *causalStore { return &causalStore{sessions: make(map[string]*causalSession)} }
func (cs *causalStore) evictLocked(now time.Time) {
	for id, s := range cs.sessions {
		if now.Sub(s.lastSeen) > causalSessionTTL {
			delete(cs.sessions, id)
		}
	}
	for len(cs.sessions) > maxCausalSessions {
		oldID, oldSeq := "", uint64(0)
		for id, s := range cs.sessions {
			if oldID == "" || s.seq < oldSeq {
				oldID, oldSeq = id, s.seq
			}
		}
		delete(cs.sessions, oldID)
	}
}
func (cs *causalStore) touchLocked(cid string, now time.Time, create bool) *causalSession {
	cs.evictLocked(now)
	s, ok := cs.sessions[cid]
	if !ok {
		if !create {
			return nil
		}
		s = &causalSession{}
		cs.sessions[cid] = s
	}
	cs.seq++
	s.seq, s.lastSeen = cs.seq, now
	cs.evictLocked(now)
	return s
}
func (cs *causalStore) snapshot(cid string, now time.Time) (int, []causalRecord) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if s := cs.touchLocked(cid, now, false); s != nil {
		return s.rev, append([]causalRecord(nil), s.records...)
	}
	return 0, nil
}
func (cs *causalStore) bumpRev(cid string, now time.Time) int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	s := cs.touchLocked(cid, now, true)
	s.rev++
	return s.rev
}
func (cs *causalStore) mutate(cid, id string, fields map[string]string, now time.Time, mode string) (causalRecord, int, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	s := cs.touchLocked(cid, now, mode != http.MethodDelete)
	if s == nil {
		return causalRecord{}, 0, false
	}
	idx := -1
	for i := range s.records {
		if s.records[i].ID == id {
			idx = i
			break
		}
	}
	if mode == http.MethodDelete {
		if idx < 0 {
			return causalRecord{}, s.rev, false
		}
		s.rev++
		s.records = append(s.records[:idx], s.records[idx+1:]...)
		return causalRecord{}, s.rev, true
	}
	if idx >= 0 && mode == http.MethodPost {
		return causalRecord{}, s.rev, false
	}
	s.rev++
	rec := causalRecord{ID: id, Rev: s.rev, Fields: fields}
	if idx >= 0 {
		s.records[idx] = rec
	} else {
		if len(s.records) >= maxCausalRecordsPerSession {
			s.records = s.records[1:]
		}
		s.records = append(s.records, rec)
	}
	return rec, s.rev, true
}
func setCausalHeaders(w http.ResponseWriter, cid string, rev int) {
	sum := sha256.Sum256([]byte(cid + ":" + strconv.Itoa(rev)))
	w.Header().Set("ETag", fmt.Sprintf(`"v%d-%s"`, rev, hex.EncodeToString(sum[:4])))
	w.Header().Set("X-State-Revision", strconv.Itoa(rev))
}
func parseCausalPayload(w http.ResponseWriter, r *http.Request) (string, map[string]string, int, string) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCausalBodyBytes))
	var raw map[string]any
	if dec.Decode(&raw) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return "", nil, http.StatusBadRequest, "invalid_json"
	}
	fields, bodyID := make(map[string]string), ""
	for k, rv := range raw {
		sk, sv := sanitizeCausalID(k), ""
		switch v := rv.(type) {
		case string, float64, bool:
			sv = sanitizeForensicField(fmt.Sprint(v), maxCausalValLen)
		}
		if sk == "" || sv == "" {
			continue
		}
		if sk == "id" {
			bodyID = sanitizeCausalID(sv)
		} else if len(fields) < maxCausalFieldsPerRecord {
			fields[sk] = sv
		}
	}
	if len(fields) == 0 && bodyID == "" {
		return "", nil, http.StatusUnprocessableEntity, "validation_failed"
	}
	return bodyID, fields, 0, ""
}
func injectSessionState(base []byte, rev int, recs []causalRecord) []byte {
	t := bytes.TrimSpace(base)
	if len(t) < 2 || t[len(t)-1] != '}' {
		return base
	}
	if recs == nil {
		recs = []causalRecord{}
	}
	for {
		rb, _ := json.Marshal(recs)
		out := append(append(append(bytes.Clone(t[:len(t)-1]), `,"session_state":{"rev":`...), fmt.Sprintf(`%d,"records":%s}`, rev, rb)...), '}', '\n')
		if len(out) <= maxLabyrinthBytes {
			return out
		}
		if len(recs) == 0 {
			return base
		}
		recs = recs[1:]
	}
}

func (l *labyrinth) serveCausalReplay(w http.ResponseWriter, r *http.Request, prefix, cid string, now time.Time) {
	id := pathRecordID(r.URL.Path)
	if r.Method == http.MethodDelete {
		if id == "" {
			id = sanitizeCausalID(r.URL.Query().Get("id"))
		}
		_, rev, ok := l.causal.mutate(cid, id, nil, now, r.Method)
		setCausalHeaders(w, cid, rev)
		st, body := http.StatusOK, map[string]any{"deleted": true, "id": id, "rev": rev}
		if !ok {
			st, body = http.StatusNotFound, map[string]any{"error": "not_found", "rev": rev}
		}
		writeJSON(w, st, body)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {
		l.handleCausalRead(w, r, prefix, cid, now)
		return
	}
	bodyID, fields, errCode, errMsg := parseCausalPayload(w, r)
	if errCode != 0 {
		rev, _ := l.causal.snapshot(cid, now)
		setCausalHeaders(w, cid, rev)
		writeJSON(w, errCode, map[string]any{"error": errMsg, "rev": rev})
		return
	}
	if id == "" {
		if id = bodyID; id == "" {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%v", cid, fields)))
			id = "rec-" + hex.EncodeToString(sum[:4])
		}
	}
	rec, rev, ok := l.causal.mutate(cid, id, fields, now, r.Method)
	setCausalHeaders(w, cid, rev)
	if r.Method == http.MethodPost && !ok {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "conflict", "id": id, "rev": rev})
		return
	}
	links, _ := buildLinks(l.codec, prefix, cid, 1, nodeSeed(cid, 1, r.URL.Path), now, l.vocab)
	status, label := http.StatusOK, "updated"
	if r.Method == http.MethodPost {
		status, label = http.StatusCreated, "created"
		w.Header().Set("Location", causalLocation(prefix, r.URL.Path, id))
	}
	writeJSON(w, status, map[string]any{"status": label, "id": id, "rev": rev, "record": rec, "links": links})
}
func (l *labyrinth) handleCausalRead(w http.ResponseWriter, r *http.Request, prefix, cid string, now time.Time) {
	rev, recs := l.causal.snapshot(cid, now)
	setCausalHeaders(w, cid, rev)
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodHead {
		return
	}
	if raw, has := extractCursorWithParams(r.URL.Query(), l.vocab.cursorParams); has && rev > 0 {
		if d, ok := l.codec.open(raw, cid, now); ok && d < clampDepthCap(l.depthCap) && shouldRedirectCausal(cid, rev, d, r.URL.Path) {
			if links, ok := buildLinks(l.codec, prefix, cid, d+1, nodeSeed(cid, d+1, r.URL.Path), now, l.vocab); ok && len(links) > 0 {
				w.Header().Set("Location", links[0])
				writeJSON(w, http.StatusSeeOther, map[string]any{"status": "redirect", "rev": rev, "location": links[0]})
				return
			}
		}
	}
	base := l.respond(prefix, r.URL.Path, cid, r.URL.Query(), now)
	if rev > 0 && !bytes.Equal(base, devnullBody) {
		merged := injectSessionState(base, rev, recs)
		if extra := len(merged) - len(base); extra > 0 && !l.budget.consume(extra, now) {
			l.metrics.incLabyrinthBudgetExhausted()
			merged = base
		} else if extra > 0 {
			l.metrics.incLabyrinthBytes(extra)
		}
		base = merged
	}
	_, _ = w.Write(base)
}
