# Pattern-Guard Helm chart

Puts the Pattern-Guard gateway in front of an application in Kubernetes: your Ingress
sends traffic to the gateway's Service, the gateway forwards to your application's
Service (`upstream` in `config`).

```bash
# no image is published yet: build and push your own
docker build -t registry.example.com/pattern-guard-gateway:0.3.0 .
kubectl create secret generic pattern-guard-admin --from-literal=token=$(openssl rand -hex 24)
helm install pattern-guard deploy/helm/pattern-guard \
  --set image.repository=registry.example.com/pattern-guard-gateway \
  --set adminToken.existingSecret=pattern-guard-admin \
  --set-file config=my-gateway.toml
```

- `config` is the whole `gateway.toml` (see `values.yaml` for a starting point and
  `config/gateway.toml.example` for every key). Keep `listen` and `admin_listen` on
  `0.0.0.0`; narrow `client_ip.trusted_proxies` to your ingress controller's pods.
- A changed `config` restarts the pods (a checksum annotation).
- The pod runs as UID 10001 with a read-only root filesystem and no capabilities; the
  decision log is on an `emptyDir`, the learned state too unless `persistence.enabled`.
- The console: `kubectl port-forward svc/pattern-guard-admin 9901` and
  `http://127.0.0.1:9901/`.
- Optional: `networkPolicy.enabled` (the admin port only from Prometheus or other
  peers you list), `serviceMonitor.enabled` (prometheus-operator).
- More than one replica: `service.sessionAffinity: ClientIP` and the same
  `challenge.secret` everywhere (see docs/DEPLOYMENT.md, several instances).
