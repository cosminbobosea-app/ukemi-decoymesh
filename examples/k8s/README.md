# Kubernetes Sidecar Deployment Example

This directory provides a hardened multi-container Pod example (`deployment-sidecar.yaml`) that runs **Ukemi - DecoyMesh** alongside an application container on loopback (`127.0.0.1:8080`).

## Security Posture

- Runs the distroless non-root image (`ghcr.io/cosminbobosea-app/ukemi-decoymesh:v1.9.0`, UID `65532`).
- Enforces `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, and `automountServiceAccountToken: false`.
- Mounts `lures.json` read-only from a `ConfigMap` (`defaultMode: 0440`) and injects secrets exclusively via Kubernetes `Secret` references.
- Uses `exec` probes invoking `["/dm", "-healthcheck"]` for `livenessProbe` and `readinessProbe` so kubelet can verify `/healthz` while `LISTEN_ADDR` stays strictly bound to pod loopback (`127.0.0.1:8080`, never routed externally).

## Quick Start

1. Generate strong unique secrets (at least 32 characters each) and create the `Secret` out-of-band:

```bash
kubectl create secret generic decoymesh-secrets \
  --from-literal=DECOY_SECRET="$(openssl rand -hex 32)" \
  --from-literal=EDGE_KEY="$(openssl rand -hex 32)" \
  --from-literal=WEBHOOK_URL="https://your-siem.example/hooks/decoymesh"
```

2. Replace `ghcr.io/your-org/your-app:1.0.0` in `deployment-sidecar.yaml` with your application image, then apply:

```bash
kubectl apply -f examples/k8s/deployment-sidecar.yaml
```

3. Verify both containers become Ready:

```bash
kubectl rollout status deployment/app-with-decoymesh
```

## Edge Proxy / Ingress Routing

Keep `decoymesh` bound to loopback (`127.0.0.1:8080`) when an in-pod edge proxy (Nginx, Caddy, or Traefik) forwards only explicit decoy paths (`/.env`, `/.git/config`, and `/mesh-<8-hex>/`) with `X-Edge-Key` and `X-Real-IP`.

If you route from a cluster-level Ingress controller (such as Traefik or Ingress-NGINX) to a dedicated `decoymesh` `Service` instead of pod loopback:

1. Change `LISTEN_ADDR` to `0.0.0.0:8080` and restrict access with a Kubernetes `NetworkPolicy` allowing ingress only from the Ingress controller namespace and egress only to your `WEBHOOK_URL` destination.
2. Generate exact decoy routing rules with `./dm -nginx`, `./dm -caddy`, or `./dm -traefik` (validate with `-shadow` first before enforcing).
3. Never expose `/healthz` through any external Ingress or proxy route.
