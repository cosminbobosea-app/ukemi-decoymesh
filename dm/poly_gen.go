package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
)

type polyKV struct {
	key string
	val any
}

var (
	polyNextKeys = []string{"next_urls", "links", "continuation", "cursors", "endpoints"}
	polyListKeys = []string{"items", "records", "entries", "nodes", "results"}
	polyMetaKeys = []string{"meta", "context", "envelope", "info", "page_info"}
)

func randIntn(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randShuffle[T any](s []T) {
	for i := len(s) - 1; i > 0; i-- {
		j := randIntn(i + 1)
		s[i], s[j] = s[j], s[i]
	}
}

func writeOrderedValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case []polyKV:
		fields := make([]polyKV, len(x))
		copy(fields, x)
		randShuffle(fields)
		buf.WriteByte('{')
		for i, kv := range fields {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(kv.key)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeOrderedValue(buf, kv.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeOrderedValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(b)
		return nil
	}
}

func buildPolyRecord(v labyrinthVocab, depth uint8) []polyKV {
	svc := v.services[randIntn(len(v.services))]
	reg := v.regions[randIntn(len(v.regions))]
	own := v.owners[randIntn(len(v.owners))]
	var rbuf [8]byte
	_, _ = rand.Read(rbuf[:])
	lat := float64(binary.BigEndian.Uint16(rbuf[:2])%9000)/100.0 + 1.25
	var nullable any
	if rbuf[2]%3 == 0 {
		nullable = nil
	} else {
		nullable = fmt.Sprintf("zone-%d", rbuf[3]%12)
	}
	nested := []polyKV{
		{key: "tier", val: "internal"},
		{key: "healthy", val: rbuf[4]%2 == 0},
		{key: "weight", val: int(rbuf[5]%100) + 1},
		{key: "affinity", val: nullable},
	}
	return []polyKV{
		{key: "id", val: fmt.Sprintf("%s-%02d-%s", v.recordPrefix, depth, randHex(4))},
		{key: "service", val: svc},
		{key: "region", val: reg},
		{key: "owner", val: own},
		{key: "latency_ms", val: lat},
		{key: "revision", val: "r-" + randHex(6)},
		{key: "digest", val: randHex(12)},
		{key: "endpoint", val: fmt.Sprintf("https://%s.%s.%s/v1/state/%s", svc, reg, v.internalDomain, randHex(3))},
		{key: "attributes", val: nested},
	}
}

// marshalPolymorphicPage builds a non-deterministic JSON response using crypto/rand
// Fisher-Yates key/array shuffling while preserving valid AES-256-GCM continuation links.
func marshalPolymorphicPage(v labyrinthVocab, path string, depth uint8, links []string) ([]byte, bool) {
	shuffledLinks := make([]string, len(links))
	copy(shuffledLinks, links)
	randShuffle(shuffledLinks)

	listKey := polyListKeys[randIntn(len(polyListKeys))]
	nextKey := polyNextKeys[randIntn(len(polyNextKeys))]
	metaKey := polyMetaKeys[randIntn(len(polyMetaKeys))]
	target := minLabyrinthBytes + 2048 + randIntn(maxLabyrinthBytes-minLabyrinthBytes-6144)

	build := func(records []any) ([]byte, bool) {
		meta := []polyKV{
			{key: "request_id", val: "req_" + randHex(6)},
			{key: "step", val: int(depth)},
			{key: "path", val: path},
			{key: "has_more", val: true},
		}
		root := []polyKV{
			{key: listKey, val: records},
			{key: nextKey, val: shuffledLinks},
			{key: metaKey, val: meta},
		}
		var buf bytes.Buffer
		if err := writeOrderedValue(&buf, root); err != nil {
			return nil, false
		}
		buf.WriteByte('\n')
		return buf.Bytes(), true
	}

	records := make([]any, 0, 24)
	for i := 0; i < 16; i++ {
		records = append(records, buildPolyRecord(v, depth))
	}
	out, ok := build(records)
	if !ok {
		return nil, false
	}
	for len(out) < target && len(records) < maxLabyrinthItems {
		for j := 0; j < 3 && len(records) < maxLabyrinthItems; j++ {
			records = append(records, buildPolyRecord(v, depth))
		}
		if out, ok = build(records); !ok {
			return nil, false
		}
	}
	for len(out) > maxLabyrinthBytes && len(records) > 1 {
		records = records[:len(records)-1]
		if out, ok = build(records); !ok {
			return nil, false
		}
	}
	if len(out) < minLabyrinthBytes || len(out) > maxLabyrinthBytes {
		return nil, false
	}
	return out, true
}
