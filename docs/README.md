# Tinta Protocol — Documentation

Operational runbooks for deploying, operating, and maintaining Tinta Protocol.

## Operational runbooks

| Document | Purpose |
| :--- | :--- |
| [`INCIDENT_RESPONSE_PLAYBOOK.md`](./INCIDENT_RESPONSE_PLAYBOOK.md) | Production incident response: `aegis-sentinel` alerts & incident bundles, read-only invariant/anomaly monitoring, emergency pause via `GuardianTimelock` (`OP_GOV_PAUSE_NOW` / `OP_GOV_INSTANT_PAUSE`), offline Guardian quorum cosigning with `aegis-cli`, quarantine reconciliation, and timelocked resume. |
| [`UPGRADE_AND_MIGRATION_RUNBOOK.md`](./UPGRADE_AND_MIGRATION_RUNBOOK.md) | Zero-`SETCODE` immutable `IsolatedPool` V1→V2 upgrades via `ProtocolRegistry` + `GuardianTimelock`: Sunset/wind-down mode, off-chain servicing during coexistence, 2-step Web App migration assistant, and V1 retirement via `OP_REG_SET_STATUS(DEPRECATED)`. |
| [`AIR_GAPPED_KEY_CEREMONY_GUIDE.md`](./AIR_GAPPED_KEY_CEREMONY_GUIDE.md) | End-to-end air-gapped key generation, public attestation, deployment manifest assembly, stateful signing/verification, and rotation for Oracle `3-of-5` and Guardian `2-of-3` / `3-of-5` quorums using `aegis-cli`. |
| [`ADNL_HILL_CLIMB_LEDGER.md`](./ADNL_HILL_CLIMB_LEDGER.md) | Append-only Wave 6A direct ADNL LiteClient optimization ledger: frozen benchmark harness, golden/adversarial guardrails, 12 experiments (9 KEEP / 3 REVERT), post-audit canonical inline-body BOC fix, and final ~−44.6% `total_us` result. |
| [`INDEXER_HILL_CLIMB_LEDGER.md`](./INDEXER_HILL_CLIMB_LEDGER.md) | Append-only Wave 4A `aegis-indexer` / `aegis-ohlcv` hot-path optimization ledger: frozen benchmark harness, golden digests/counters, 10 experiments (9 KEEP / 1 REVERT), and final −32.3% `total_us` / −70.2% Stage A HTTP result. |
| [`CORE_HOTPATH_HILL_CLIMB_LEDGER.md`](./CORE_HOTPATH_HILL_CLIMB_LEDGER.md) | Append-only Campaign #2 `aegis-core` hot-path optimization ledger: frozen benchmark harness, golden digests/counters, 8 experiments (6 KEEP / 2 REVERT), and final −46.1% `total_us` / −96.1% stack JSON / −92.2% BOC slice result. |
| [`DECODER_HILL_CLIMB_LEDGER.md`](./DECODER_HILL_CLIMB_LEDGER.md) | Append-only Campaign #3 `aegis-ohlcv` decoder hot-path optimization ledger: frozen benchmark harness, golden digests/counters, 5 experiments (4 KEEP / 1 REVERT), and final −71.54% `total_us` / −76.15% V1 / −72.58% V2 result. |
| [`OVERNIGHT_REPORT_2026-12-29.md`](./OVERNIGHT_REPORT_2026-12-29.md) | Autonomous overnight report for 2026-12-29: 14 local commits on `main`, final verified test inventory (**1,602 passing**, **805 services-rs**, **+12 ignored**), closed security/parity/hardening waves, three hill-climbing campaigns, morning human-review backlog, and protected-zone integrity statement. |

## Deployment / Caddy / VPS

- **Domain:** set `AEGIS_DOMAIN` in `infra/.env` (template placeholder `aegis-api.example.com` in `infra/.env.example`; the same placeholder is also the default in `services/deploy/` and `services-rs` CORS defaults). Caddy uses it as the site address for automatic HTTPS and certificate management; the indexer's compose defaults derive `CORS_ORIGIN`/`CORS_ORIGINS` from it when left blank.
- **Caddyfile mount:** `infra/docker-compose.yml` runs the digest-pinned `caddy:2.10.2-alpine` image as non-root `65534:65534` with a read-only rootfs, `cap_drop: ALL`, tmpfs `/tmp`, and mounts `services/deploy/caddy-pq-tls.Caddyfile` read-only at `/etc/caddy/Caddyfile`. Caddy listens on unprivileged `8080`/`8443` (HTTP/HTTPS plus UDP `8443` for HTTP/3), mapped to host `80`/`443`; TMA static assets are mounted read-only from `services/dist/tma` at `/srv/tma`.
- **Hybrid PQ TLS 1.3:** the Caddyfile pins `protocols tls1.3` and `curves x25519mlkem768 x25519`, preferring the hybrid **X25519MLKEM768** group with classical X25519 fallback for clients that do not support it. The `X-PQ-KEM: X25519MLKEM768` response header is a capability advertisement only; per-connection PQ protection is not asserted. An nginx alternative lives in `services/deploy/nginx-pq-tls.conf`.
- **Exposed routes and `/metrics`:** Caddy proxies only `/api/v1/*`, `/health`, `/livez`, and legacy `/markets`, `/positions/*`, `/alerts` to the indexer and serves TMA assets. `/metrics` is explicitly blocked externally with `403` and scraped locally at `127.0.0.1:8080/metrics`.
- **Proxy trust defaults:** bare-metal `aegis-indexer` reads blank/unset `TRUST_PROXY` as `false` (fail-closed when directly exposed), while `infra/docker-compose.yml` resolves `${TRUST_PROXY:-true}` because the indexer is published only on the internal compose network behind Caddy. `TRUST_CLOUDFLARE_HEADER` defaults to `false` in both; enable it only when the origin is strictly firewalled to Cloudflare IP ranges. Caddy strips client-supplied `CF-Connecting-IP` by default (`header_up -CF-Connecting-IP`). `TRUSTED_PROXY_HOPS` defaults to `1`.
- **Bind host defaults:** `infra/.env.example` leaves `HOST=` blank, so bare-metal `aegis-indexer` binds `127.0.0.1` while `infra/docker-compose.yml` resolves `${HOST:-0.0.0.0}` inside containers.
- **Docker build context & release gate:** root `.dockerignore` excludes VCS metadata, secrets, caches, docs, and prebuilt output while preserving required `COPY` inputs; `infra/Dockerfile.services` sets `AEGIS_RELEASE_CHECK=1` for the strict release-manifest gate (local `npm run build` skips that gate unless `AEGIS_RELEASE_CHECK=1` is set).

## Related

- [`../README.md`](../README.md) — Repository overview, architecture, structure, and verification commands.
