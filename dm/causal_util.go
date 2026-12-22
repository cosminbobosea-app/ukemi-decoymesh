package main

import (
	"fmt"
	"strings"
)

func causalLocation(prefix, reqPath, id string) string {
	clean := normalizePolicyPath(reqPath)
	if strings.HasSuffix(clean, "/"+id) {
		return clean
	}
	if strings.HasPrefix(clean, prefix+"/") {
		return clean + "/" + id
	}
	return prefix + "/v1/records/" + id
}

func shouldRedirectCausal(cid string, rev int, depth uint8, path string) bool {
	if rev <= 0 {
		return false
	}
	return nodeSeed(cid, depth, fmt.Sprintf("%s#%d", path, rev))[0]%4 == 0
}

func pathRecordID(path string) string {
	if i := strings.LastIndex(path, "/records/"); i >= 0 {
		seg := path[i+len("/records/"):]
		if j := strings.IndexByte(seg, '/'); j >= 0 {
			seg = seg[:j]
		}
		return sanitizeCausalID(seg)
	}
	if i := strings.Index(path, "/v1/"); i >= 0 {
		parts := strings.Split(strings.Trim(path[i+4:], "/"), "/")
		if len(parts) == 2 && parts[0] != "catalog" && parts[0] != "inventory" && parts[0] != "registry" && parts[0] != "config" && parts[0] != "services" {
			return sanitizeCausalID(parts[1])
		}
	}
	return ""
}
