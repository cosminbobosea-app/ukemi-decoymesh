## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Linked Issue

<!-- Reference any related issue (e.g., Fixes #1, Closes #2) or write "N/A". -->

## Verification Checklist

- [ ] `gofmt -l .` in `dm/` returns no unformatted files
- [ ] `go vet ./...` in `dm/` passes with zero warnings
- [ ] `go test -race -v -count=1 ./...` in `dm/` passes
- [ ] `go build -o dm . && bash e2e.sh && rm -f dm` in `dm/` passes
- [ ] `dm/go.mod` has `0` `require` lines and `dm/go.sum` does not exist
- [ ] No secrets (`DECOY_SECRET`, `EDGE_KEY`, `WEBHOOK_URL`) or compiled binaries/artifacts are committed
- [ ] Change stays strictly within defensive scope and preserves fail-open proxy safety
