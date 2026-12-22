# Optional `/internal/decide` Proxy Integration Snippets

These copy-paste snippets show how to gate a **single critical route `X`** (for example `/api/v1/export`) against `POST /internal/decide` **without** routing normal application traffic through DecoyMesh. Always set `CONTROL_KEY` (separate from `EDGE_KEY`) and `BLOCKLIST_IGNORE_CIDRS` before enabling in production.

> **Important:** `POST /internal/decide` accepts a JSON body (`{"ip","method","path","headers"}`). Proxy subrequest helpers (`auth_request` / `forward_auth`) are typically best suited to a tiny app middleware or internal adapter endpoint that converts request headers into the `POST /internal/decide` JSON call and maps `ALLOW -> 200`, `STEP_UP -> 401/403`, `DENY -> 403`.

## 1. Nginx (`auth_request`, fail-open)

```nginx
location = /api/v1/export {
    auth_request /_decoy_decide;
    error_page 500 502 503 504 = @export_app;   # fail open if decision adapter is down
    proxy_pass http://app;
}

location = /_decoy_decide {
    internal;
    proxy_pass http://127.0.0.1:8089/decide-adapter;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Control-Key "${CONTROL_KEY}";
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_connect_timeout 100ms;
    proxy_read_timeout 200ms;
}

location @export_app {
    proxy_pass http://app;
}
```

## 2. Caddy (`forward_auth`)

```caddyfile
@critical path /api/v1/export
handle @critical {
    forward_auth 127.0.0.1:8089 {
        uri /decide-adapter
        header_up X-Control-Key {$CONTROL_KEY}
        header_up X-Original-URI {uri}
        header_up X-Original-Method {method}
        header_up X-Real-IP {remote_host}
    }
    reverse_proxy {$APP_ADDR}
}
```

## 3. Traefik v3 (`forwardAuth` Middleware)

```yaml
http:
  middlewares:
    decoy-decide:
      forwardAuth:
        address: "http://127.0.0.1:8089/decide-adapter"
        trustForwardHeader: true
        authRequestHeaders:
          - X-Real-IP
          - X-Original-Method
          - X-Original-URI
```

Direct application middleware calling `http://127.0.0.1:8080/internal/decide` with `X-Control-Key` avoids the adapter hop and achieves `< 1 ms` loopback verdict latency.
