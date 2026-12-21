# Stage 1: build a static Go binary with zero external dependencies
FROM golang:1.22-alpine AS builder
ARG VERSION=dev

RUN apk add --no-cache ca-certificates

WORKDIR /src
COPY go.mod ./
COPY *.go ./

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/dm .

# Stage 2: minimal non-root distroless runtime image (no shell)
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/dm /dm

USER 65532:65532

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["/dm", "-healthcheck"]

ENTRYPOINT ["/dm"]
