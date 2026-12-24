# Tinta Protocol — Documentation

Operational runbooks for deploying, operating, and maintaining Tinta Protocol.

## Operational runbooks

| Document | Purpose |
| :--- | :--- |
| [`INCIDENT_RESPONSE_PLAYBOOK.md`](./INCIDENT_RESPONSE_PLAYBOOK.md) | Production incident response: `aegis-sentinel` alerts & incident bundles, read-only invariant/anomaly monitoring, emergency pause via `GuardianTimelock` (`OP_GOV_PAUSE_NOW` / `OP_GOV_INSTANT_PAUSE`), offline Guardian quorum cosigning with `aegis-cli`, quarantine reconciliation, and timelocked resume. |
| [`UPGRADE_AND_MIGRATION_RUNBOOK.md`](./UPGRADE_AND_MIGRATION_RUNBOOK.md) | Zero-`SETCODE` immutable `IsolatedPool` V1→V2 upgrades via `ProtocolRegistry` + `GuardianTimelock`: Sunset/wind-down mode, off-chain servicing during coexistence, 2-step Web App migration assistant, and V1 retirement via `OP_REG_SET_STATUS(DEPRECATED)`. |
| [`AIR_GAPPED_KEY_CEREMONY_GUIDE.md`](./AIR_GAPPED_KEY_CEREMONY_GUIDE.md) | End-to-end air-gapped key generation, public attestation, deployment manifest assembly, stateful signing/verification, and rotation for Oracle `3-of-5` and Guardian `2-of-3` / `3-of-5` quorums using `aegis-cli`. |

## Related

- [`../README.md`](../README.md) — Repository overview, architecture, structure, and verification commands.
