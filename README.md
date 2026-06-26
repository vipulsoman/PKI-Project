# PKI & Secrets Management Lab

A self-built, Docker-based lab demonstrating hands-on PKI, HSM-backed key protection, and Vault secrets management — built to close a specific gap between my existing security architecture experience and infrastructure-level cryptographic operations.

## What this demonstrates

| Requirement | Where it's proven |
|---|---|
| HSM key generation/protection | Root CA private key generated and held inside SoftHSM2 via PKCS#11 — never written to disk as a file (Phase 1) |
| Certificate generation / PKI infrastructure | Two-tier CA hierarchy: offline root → Vault-chained intermediate, full chain validated end to end (Phases 1–2) |
| Service identity / mTLS | Mutual TLS between containerized services using Vault-issued certs, with a **negative test proving enforcement**, not just presence (Phase 3) |
| Re-key operations | Live Vault re-key ceremony — 5→7 unseal shares, threshold 3→4 — with old shares confirmed cryptographically dead and new shares confirmed functional (Phase 4) |
| Operations at scale | Concurrent issuance load test that found a real throughput/latency inversion, informing a documented production recommendation (Phase 5) |

## Architecture

```mermaid
flowchart TD
    A[Offline Root CA<br/>key in SoftHSM2 via PKCS#11] -->|signs intermediate CSR once| B[Vault Intermediate CA<br/>pki_int secrets engine]
    B -->|issues short-lived leaf certs| C[mTLS Demo Service<br/>nginx, client-cert required]
    B -->|issues leaf certs at scale| D[Bulk Issuance Harness<br/>Python, scoped token]
    E[5→7 Shamir Unseal Shares] -.unseal/rekey.-> B
```

## Build phases and key findings

**Phase 1 — Offline Root CA (SoftHSM2 / PKCS#11).** Generated an EC P-384 root key directly inside a SoftHSM2 token using `step` + `step-kms-plugin` — the private key never existed as a file. Self-signed the root, then used it to sign a throwaway intermediate, proving the root→intermediate ceremony end to end.

**Phase 2 — Vault as the real issuing CA.** Deployed Vault in genuine production mode (file storage, real Shamir-split unseal keys — not dev mode). Generated Vault's intermediate CSR, signed it with the offline root (`--path-len 0`, 3-year validity vs. the root's 10-year), imported the signed chain back, and issued a live leaf certificate proving the full chain: HSM root → Vault intermediate → short-lived leaf.

**Phase 3 — Enforced mTLS.** Stood up an nginx service requiring client certificates and a throwaway test client, both using Vault-issued certs. Proved two things, not one: a valid client cert is **accepted** (full handshake, correct CN echoed back), and a connection **without** one is explicitly rejected (`400 No required SSL certificate was sent`) — the rejection is the more important artifact, since it's what separates genuine mTLS from decorative HTTPS.

**Phase 4 — Re-key ceremony.** Rekeyed Vault's unseal shares from 5/threshold-3 to 7/threshold-4 — a deliberate policy change, not a like-for-like refresh. Verified the ceremony actually worked by sealing Vault, confirming an **old** key no longer counted toward unsealing, then unsealing successfully with 4 of the **new** keys. This maps directly to two real-world scenarios: growing a team of key-holders, or a key-holder leaving the company (rekey is the actual remediation, since it invalidates all old shares at once).

**Phase 5 — Bulk issuance / scale test.** Built a concurrent Python harness (standard library only) using a least-privilege scoped token (not root) to issue certificates and measure throughput + latency percentiles.

| Concurrency | Issued | Throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|
| 10 | 500/500 | 105.9 certs/sec | 80ms | 211ms | 295ms |
| 50 | 500/500 | 82.3 certs/sec | 430ms | 1834ms | 2016ms |

5x the concurrency produced **lower** throughput and 8.7x worse p95 latency — a serialized-write-path signature from Vault's `file` storage backend, not a gradual degradation. This is direct empirical evidence for migrating to Raft (Integrated Storage) for genuine production scale, rather than just an assertion that "Raft is better."

## What is Achieved

- Built a two-tier PKI (offline root + Vault-chained intermediate) with the root key generated and held inside an HSM via PKCS#11 (SoftHSM2), eliminating private-key-on-disk exposure entirely.
- Implemented and verified mutual TLS between containerized services using Vault-issued short-lived certificates, including a negative test proving active certificate enforcement.
- Executed and verified a live Vault re-key ceremony (5→7 unseal shares, threshold 3→4) with zero downtime, confirming retired shares were cryptographically dead and new shares functional.
- Load-tested certificate issuance via a custom concurrent harness, identifying a throughput/latency inversion at higher concurrency (105.9→82.3 certs/sec, p95 211ms→1.8s) caused by the storage backend — producing a documented, evidence-based recommendation to migrate to Raft for production.

## Honest gaps (see `docs/threat-model.md` for the full breakdown)

- Single-instance Vault, no HA — production needs multiple nodes + Raft
- SoftHSM2 is a *software* HSM — a real hardware/cloud HSM trial is flagged as a future (paid) step, not done here
- Root token was reused across most ceremony steps rather than split into narrower per-operation admin policies
- No Vault audit logging enabled in this lab
- Unseal keys were printed in plaintext to the terminal once at init/rekey — production would use `-pgp-keys` to encrypt each share to its holder

## Repo structure

```
pki-secrets-lab/
├── README.md                       (this file)
├── docker-compose.yml
├── pki/Dockerfile
├── vault/config/vault.hcl
├── nginx/mtls.conf
├── scripts/issue_bulk.py
├── docs/
│   ├── threat-model.md
│   └── ADRs.md
└── PKI-Secrets-Lab-Build-Guide.md  (full step-by-step walkthrough, including every issue hit and fixed)
```
