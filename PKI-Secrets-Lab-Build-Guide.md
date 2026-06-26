# PKI & Secrets Management Lab — Build Guide (Track 1)

**Environment:** Standalone project, Docker-first, Mac M1 (32GB), free/OSS only.
**Goal:** Hands-on, documentable proof of HSM-backed key generation, multi-tier PKI, certificate lifecycle automation, and re-key operations at scale.

> 💰 **Cost check:** Everything in this guide — step CLI, step-kms-plugin, SoftHSM2, OpenSC, HashiCorp Vault (OSS) — is free and open-source, running entirely in Docker on your own Mac. Nothing here requires a purchase. If a later phase ever needs something paid (e.g. a real cloud HSM trial), I'll flag it explicitly before you'd need to act on it — treat anything without that flag as free.

---

## Theory Primer — read this first if PKI/secrets management is new to you

**1. Public-key crypto, in short.** Every identity here is a *keypair*: a private key (never shared, never leaves its owner) and a public key (shared freely). A *certificate* is just a public key plus identity info ("this key belongs to X"), with someone's signature vouching for that claim.

**2. What a Certificate Authority (CA) actually does.** A CA "vouches" by signing certificates with its own private key. If you trust a CA's public key (its root certificate), you automatically trust everything it has signed — that's the whole trust model.

**3. Why two tiers (root + intermediate).** Think of the root as a master key that opens every door in a building. You don't carry it around daily — you use it once, rarely, to cut a smaller keyring (the intermediate) that handles day-to-day access. If the intermediate keyring is lost, you revoke just that and cut a new one; the master key was never exposed. If you used the master key for everyday tasks instead, *any* compromise means rebuilding trust from zero for everyone. That's why the root in this lab gets used once to sign an intermediate, then goes offline.

**4. HSM and PKCS#11.** An HSM (Hardware Security Module) is a physical safe for private keys: the key is generated *inside* it and can never be extracted as a file — software can ask it to sign things, but can't ask it to hand over the key. PKCS#11 is the standard "vocabulary" software uses to talk to any HSM, regardless of vendor. **SoftHSM2** is a software-only implementation of that same vocabulary — no hardware, but the commands and concepts transfer directly to a real HSM later (CloudHSM, YubiHSM, etc.) since they all speak PKCS#11.

**5. Certificate lifecycle.** *Issuance* (mint a cert), *expiry* (a built-in self-destruct date), *renewal* (mint a fresh one before the old one dies), *revocation* (kill a cert early if its key leaks, via CRL/OCSP — the two mechanisms the rest of the world uses to check "was this revoked early?").

**6. Where Vault fits (Phase 2).** "Secrets management" means not hardcoding passwords/keys into config files. Vault's specialty is *dynamic secrets* — instead of one static password everyone shares, it mints a brand-new, short-lived credential per request. Applied to certificates: instead of you manually generating and copy-pasting certs, Vault's PKI engine auto-issues short-lived ones on demand.

**7. Seal/unseal and re-key (Phase 4).** Vault encrypts everything at rest with one master key. That master key is split into pieces (Shamir's Secret Sharing) so no single person can unlock Vault alone — a threshold of pieces (e.g. 3 of 5) must come together. *Re-key* means replacing that master key and reissuing fresh pieces — like rekeying a safe's combination after someone with access leaves. This is the literal "re-key operations" the job description is asking about.

---

## Architecture

```
Offline Root CA
   key generated INSIDE SoftHSM2 via PKCS#11   <- your HSM exposure
   signs ONLY the intermediate's CSR, then goes offline
        |
        v
Intermediate / Issuing CA (Vault PKI secrets engine, Phase 2)
   CA key signed by the offline root (chained, not self-signed)
   issues short-lived leaf certs, handles renewal automatically
        |
        v
Demo workloads (throwaway test services — purely to prove mTLS works)
```

Everything runs in Docker, in its own isolated network on your Mac — nothing here depends on or touches any other project.

---

## Phase Checklist

- [x] **Phase 0** — Architecture + theory (this doc)
- [x] **Phase 1** — Offline Root CA with SoftHSM2 (PKCS#11) — root + intermediate signed, restore drill deferred
- [x] **Phase 2** — Vault PKI Secrets Engine — intermediate signed by HSM root, role + leaf cert issuance proven end to end
- [x] **Phase 3** — mTLS for standalone demo services — positive + negative enforcement both proven
- [x] **Phase 4** — Re-key ceremony — 5/3 → 7/4, old keys confirmed dead, new keys confirmed functional
- [x] **Phase 5** — Bulk issuance / scale test — found a real throughput/latency inversion at higher concurrency (file backend bottleneck)
- [x] **Phase 6** — Threat model + ADRs + portfolio writeup — README, threat model, and 7 grounded ADRs produced

---

## Phase 1 — Offline Root CA with SoftHSM2

**Why this is lighter than it sounds:** you do NOT need to compile `step-ca` from source or use any HSM-specific Docker image for this phase. Generating keys inside SoftHSM2 and signing the root→intermediate chain is done entirely with the regular `step` CLI plus a small companion tool called `step-kms-plugin` (built specifically to let `step` talk to PKCS#11 devices). Compiling `step-ca` itself only becomes necessary later, if you want a long-running server actively signing with an HSM-backed key — flagged as optional, not needed here.

### 1.1 Project layout

```
pki-lab/
├── docker-compose.yml
└── pki/
    └── Dockerfile
```

### 1.2 `pki/Dockerfile`

```dockerfile
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
        softhsm2 libsofthsm2 opensc curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/install

# step CLI (precompiled, arm64 — native on Apple Silicon, no emulation)
# Check https://github.com/smallstep/cli/releases for a newer tag if you like
RUN curl -LO https://github.com/smallstep/cli/releases/download/v0.30.6/step_linux_0.30.6_arm64.tar.gz \
    && tar -xzf step_linux_0.30.6_arm64.tar.gz \
    && find . -type f -name step -exec cp {} /usr/local/bin/step \; \
    && chmod +x /usr/local/bin/step

# step-kms-plugin (precompiled, arm64, PKCS#11-aware)
# Check https://github.com/smallstep/step-kms-plugin/releases for a newer tag if you like
RUN mkdir -p /root/.step/plugins \
    && curl -LO https://github.com/smallstep/step-kms-plugin/releases/download/v0.17.0/step-kms-plugin_0.17.0_linux_arm64.tar.gz \
    && tar -xzf step-kms-plugin_0.17.0_linux_arm64.tar.gz \
    && find . -type f -name step-kms-plugin -exec cp {} /root/.step/plugins/step-kms-plugin \; \
    && chmod +x /root/.step/plugins/step-kms-plugin

WORKDIR /root
CMD ["sleep", "infinity"]
```

### 1.3 `docker-compose.yml`

```yaml
services:
  pki:
    build: ./pki
    container_name: lab-pki
    volumes:
      - softhsm-tokens:/var/lib/softhsm/tokens
      - step-data:/root/.step
    stdin_open: true
    tty: true

volumes:
  softhsm-tokens:
  step-data:
```

### 1.4 Build and get a shell inside

```bash
cd pki-lab
docker compose up -d --build
docker compose exec pki bash
```

Everything below runs **inside** that container shell.

### 1.5 Confirm the SoftHSM2 module path (don't assume it — verify)

The actual PKCS#11 module (`.so` file) ships in the `libsofthsm2` package, not `softhsm2` itself (which is just the `softhsm2-util` CLI tool) — a Debian packaging quirk worth knowing about generally:

```bash
dpkg -L libsofthsm2 | grep '\.so$'
```

Note the path it prints — you'll use it as `SOFTHSM_MODULE` below. (Paths can differ slightly by architecture, which is exactly why we check instead of hardcoding.)

### 1.6 Initialize the token — this is your "HSM"

```bash
export SOFTHSM_MODULE=<paste the path from 1.5>

softhsm2-util --init-token --free --token root-ca-token \
  --label root-ca-token \
  --so-pin <choose-a-SO-pin> \
  --pin <choose-a-user-pin>

softhsm2-util --show-slots   # confirm it shows up
```

Write both PINs into a password manager now — never into this repo or any file in this project.

### 1.7 Generate the ROOT key *inside* the token

```bash
export PKCS_URI="pkcs11:module-path=$SOFTHSM_MODULE;token=root-ca-token?pin-value=<your-user-pin>"

step kms create --kty EC --crv P-384 --kms "$PKCS_URI" "pkcs11:id=0001;object=root-ca"
```

The private key now exists only inside the SoftHSM2 token — it was never written to disk as a file. That's the core thing this step proves.

### 1.8 Self-sign the root certificate

```bash
step certificate create --profile root-ca \
  --kms "$PKCS_URI" --key "pkcs11:id=0001;object=root-ca" \
  "Prayog Lab Root CA" root_ca.crt
```

### 1.9 Generate the intermediate key and sign it with the root (the actual ceremony)

```bash
step kms create --kty EC --crv P-384 --kms "$PKCS_URI" "pkcs11:id=0002;object=intermediate-ca"

step certificate create --profile intermediate-ca \
  --kms "$PKCS_URI" --ca-kms "$PKCS_URI" \
  --ca root_ca.crt --ca-key "pkcs11:id=0001;object=root-ca" \
  --key "pkcs11:id=0002;object=intermediate-ca" \
  "Prayog Lab Intermediate CA" intermediate_ca.crt
```

This intermediate is a throwaway, just to prove the root→intermediate signing flow works end-to-end. Phase 2 replaces it with Vault's real issuing CA, signed the same way.

### 1.10 Take the root "offline"

```bash
exit   # back to your Mac terminal
docker compose stop pki
docker run --rm -v pki-lab_softhsm-tokens:/tokens -v $(pwd):/backup debian:bookworm-slim \
  tar -czf /backup/root-token-backup.tar.gz -C /tokens .
```

Move `root-token-backup.tar.gz` to actual cold storage (a USB drive, encrypted, disconnected) and treat the live container as "root, offline" from here on — only restart it when you deliberately need the root key again (e.g. to sign a replacement intermediate).

### 1.11 What to capture for the portfolio repo

- `root-ca-key-ceremony.md` — who/what/when generated the key, PIN-handling policy (never the PIN values themselves)
- The architecture diagram above, cleaned up
- `step certificate inspect root_ca.crt` and `step certificate inspect intermediate_ca.crt` output, showing the chain
- A short writeup: why SoftHSM2 over a cloud HSM for the lab — cost/access tradeoff — and what would change if you swapped in AWS CloudHSM or a YubiHSM2 later (same PKCS#11 interface, different module path)

---

## Phase 2 — Vault PKI Secrets Engine

**What this phase proves:** Vault becomes the real issuing CA — short-lived, auto-issued, never manually copy-pasted certs — chained under the offline HSM-backed root from Phase 1. Runs in genuine production mode (file storage, real Shamir unseal shares) so Phase 4's re-key ceremony has something real to operate on.

### 2.1 Add Vault to the project

```
pki-lab/
├── docker-compose.yml
├── pki/
│   └── Dockerfile
└── vault/
    └── config/
        └── vault.hcl
```

`vault/config/vault.hcl`:

```hcl
ui = true
disable_mlock = true

storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = "true"
}

api_addr = "http://127.0.0.1:8200"
```

(`tls_disable` and `disable_mlock` are lab-only shortcuts — flagging this explicitly: a real deployment terminates TLS in front of Vault and uses `mlock`. Worth a line in your ADR on what you'd change for production. The storage path is `/vault/file`, not the more obvious `/vault/data` — the official Vault Docker entrypoint only auto-fixes ownership on `/vault/config`, `/vault/logs`, and `/vault/file` for the non-root `vault` user it runs as; `/vault/data` isn't on that list and will fail with a permission error.)

Add to `docker-compose.yml`:

```yaml
  vault:
    image: hashicorp/vault:latest
    container_name: lab-vault
    ports:
      - "8200:8200"
    environment:
      VAULT_ADDR: "http://127.0.0.1:8200"
    volumes:
      - vault-file:/vault/file
      - ./vault/config:/vault/config
    command: ["server"]
```

And add `vault-file:` under the top-level `volumes:` section alongside the existing `softhsm-tokens:` and `step-data:`. (No need to pass `-config=...` explicitly — the image's entrypoint already does `-config=/vault/config`, pointing at the directory we're mounting `vault.hcl` into. Setting `VAULT_ADDR` at the container level means it's available in every shell automatically — interactive *and* one-off `docker compose exec ... sh -c "..."` calls, which otherwise start with a clean environment and don't see anything you `export`ed in a previous session.)

> 📝 **If you've already got this container running** without the `environment:` block: you don't need to restart it right now — just prefix any one-off command with `VAULT_ADDR=http://127.0.0.1:8200` inline (e.g. `sh -c "VAULT_ADDR=http://127.0.0.1:8200 vault write ..."`). The compose edit just saves you from repeating that prefix in every future session, including Phase 4's re-key ceremony.

### 2.2 Start it and initialize (the real unseal-key ceremony)

```bash
docker compose up -d vault
docker compose exec vault sh
```

Inside the container:

```bash
export VAULT_ADDR="http://127.0.0.1:8200"

vault operator init -key-shares=5 -key-threshold=3
```

This prints **5 unseal keys and 1 root token** — this is the literal Shamir's Secret Sharing split from the theory primer. Save all 6 values in a password manager now; Vault never shows them again. In a real team, each of the 5 keys would go to a different person; here, just keep them distinct and don't treat them as one blob.

```bash
vault operator unseal <key-1>
vault operator unseal <key-2>
vault operator unseal <key-3>
vault status   # should show "Sealed: false"

vault login <root-token>
```

Paste back the `vault status` output (not the actual keys/token) once unsealed — that confirms Phase 2 is live before we touch the PKI engine itself.

### 2.3 Enable and tune the intermediate PKI engine

```bash
vault secrets enable -path=pki_int pki
vault secrets tune -max-lease-ttl=26280h pki_int   # 3 years — shorter than the root's 10
```

That TTL choice directly addresses the validity-length point flagged back in Phase 1: the intermediate should expire well before the root.

### 2.4 Generate the intermediate CSR

```bash
vault write -field=csr pki_int/intermediate/generate/internal \
  common_name="Vipul Lab Vault Intermediate CA" \
  issuer_name="vault-intermediate-2026" \
  > /vault/file/pki_intermediate.csr
exit
```

(Using Vault's `-field` flag rather than piping through `jq` — the official Vault Docker image is minimal and doesn't ship `jq` by default.)

### 2.5 Get the CSR signed by the offline root (the `pki` container from Phase 1)

From your Mac host, not inside any container:

```bash
docker compose cp vault:/vault/file/pki_intermediate.csr ./pki_intermediate.csr
docker compose cp ./pki_intermediate.csr pki:/root/pki_intermediate.csr
docker compose exec pki bash
```

Inside the `pki` container (this brings the root key back online for exactly this one signing operation):

```bash
export SOFTHSM_MODULE=/usr/lib/softhsm/libsofthsm2.so
export PKCS_URI="pkcs11:module-path=$SOFTHSM_MODULE;token=root-ca-token?pin-value=<your-pin>"

step certificate sign \
  --kms "$PKCS_URI" \
  --profile intermediate-ca \
  --path-len 0 \
  --not-after 26280h \
  pki_intermediate.csr root_ca.crt "pkcs11:id=0001;object=root-ca" \
  > vault_intermediate_signed.crt

# Bundle it with the root so Vault gets the full chain
cat vault_intermediate_signed.crt root_ca.crt > vault_intermediate_chain.pem
exit
```

`--path-len 0` matters: it tells anyone validating the chain that this intermediate cannot itself sign further intermediates — only leaf certs. That's a deliberate constraint worth a line in your ADR (least-privilege applied to the CA hierarchy itself, not just to users).

### 2.6 Import the signed chain back into Vault

```bash
docker compose cp pki:/root/vault_intermediate_chain.pem ./vault_intermediate_chain.pem
docker compose cp ./vault_intermediate_chain.pem vault:/vault/file/vault_intermediate_chain.pem
docker compose exec vault sh -c \
  "VAULT_ADDR=http://127.0.0.1:8200 vault write pki_int/intermediate/set-signed certificate=@/vault/file/vault_intermediate_chain.pem"
```

If that succeeds, Vault's `pki_int` mount is now a real, HSM-rooted issuing CA. Confirm with:

```bash
docker compose exec vault sh -c "VAULT_ADDR=http://127.0.0.1:8200 vault read pki_int/cert/ca_chain"
```

### 2.7 Configure URLs and create an issuance role

```bash
docker compose exec vault sh -c '
export VAULT_ADDR=http://127.0.0.1:8200
vault write pki_int/config/urls \
  issuing_certificates="http://127.0.0.1:8200/v1/pki_int/ca" \
  crl_distribution_points="http://127.0.0.1:8200/v1/pki_int/crl"

vault write pki_int/roles/demo-services \
  allowed_domains="lab.internal" \
  allow_subdomains=true \
  max_ttl="24h"
'
```

That `max_ttl="24h"` is the dynamic-secrets idea from the theory primer made concrete: every cert this role issues self-destructs in a day, no manual rotation required.

### 2.8 Issue your first Vault-signed leaf certificate (proof it all works)

```bash
docker compose exec vault sh -c \
  'VAULT_ADDR=http://127.0.0.1:8200 vault write pki_int/issue/demo-services common_name="test.lab.internal" ttl="1h"'
```

You should get back a fresh private key + certificate + full chain, generated on demand, expiring in an hour. That's Phase 2, end to end: HSM root → Vault intermediate → short-lived leaf.

### 2.9 What to capture for the portfolio repo

- The 5 unseal keys' *existence* (not their values) and the threshold chosen, with rationale
- `vault read pki_int/cert/ca_chain` output, showing the chain back to your HSM root
- A short writeup on why `--path-len 0` and the 3-year intermediate TTL were chosen
- Note in your ADR: this lab uses `tls_disable=true` for Vault's listener — flag explicitly that production would never do this

## Phase 3 — mTLS for Standalone Demo Services

**What this phase proves:** both sides of a connection authenticating via Vault-issued certs — not just "HTTPS works," but the server actively rejecting a connection that doesn't present a valid client certificate signed by our chain.

**Theory — mTLS vs regular TLS.** Normal HTTPS is one-directional trust: the client checks the server's cert, the server doesn't check anything about the client. mTLS adds the other direction — the server demands and validates a client certificate too. This is the actual mechanism behind "service identity" in Zero Trust: a connection is trusted because it presented a cert *your* CA issued, not because of which network it came from.

### 3.1 Install `jq` in the Vault container (one-time, this session)

The official Vault image is Alpine-based; `jq` isn't preinstalled but `apk` is:

```bash
docker compose exec vault sh -c "apk add --no-cache jq"
```

(This doesn't persist if the container is recreated — re-run it if needed later. Not worth baking into the image for a one-off lab task.)

### 3.2 Issue and extract the server certificate

One issuance call, then `jq` pulls multiple fields out of the same response — issuing twice would generate two different keys:

```bash
docker compose exec vault sh -c '
export VAULT_ADDR=http://127.0.0.1:8200
vault write -format=json pki_int/issue/demo-services \
  common_name="mtls-demo.lab.internal" ttl="24h" > /vault/file/server-issue.json

jq -r ".data.certificate"  /vault/file/server-issue.json > /vault/file/server.crt
jq -r ".data.private_key"  /vault/file/server-issue.json > /vault/file/server.key
jq -r ".data.issuing_ca"   /vault/file/server-issue.json > /vault/file/server-issuing-ca.crt
jq -r ".data.ca_chain[]"   /vault/file/server-issue.json > /vault/file/ca-chain.pem
cat /vault/file/server.crt /vault/file/server-issuing-ca.crt > /vault/file/server-fullchain.pem
'
```

`server-fullchain.pem` (leaf + intermediate) is what nginx presents to clients. `ca-chain.pem` (intermediate + root) is the trust bundle nginx uses to validate incoming *client* certs.

### 3.3 Issue and extract the client certificate

```bash
docker compose exec vault sh -c '
export VAULT_ADDR=http://127.0.0.1:8200
vault write -format=json pki_int/issue/demo-services \
  common_name="client1.lab.internal" ttl="24h" > /vault/file/client-issue.json

jq -r ".data.certificate" /vault/file/client-issue.json > /vault/file/client.crt
jq -r ".data.private_key" /vault/file/client-issue.json > /vault/file/client.key
'
```

### 3.4 Pull everything out to your Mac

```bash
mkdir -p certs
docker compose cp vault:/vault/file/server-fullchain.pem ./certs/server-fullchain.pem
docker compose cp vault:/vault/file/server.key            ./certs/server.key
docker compose cp vault:/vault/file/ca-chain.pem           ./certs/ca-chain.pem
docker compose cp vault:/vault/file/client.crt             ./certs/client.crt
docker compose cp vault:/vault/file/client.key             ./certs/client.key
```

### 3.5 nginx config requiring client certs

`nginx/mtls.conf`:

```nginx
server {
    listen 8443 ssl;
    server_name mtls-demo.lab.internal;

    ssl_certificate     /certs/server-fullchain.pem;
    ssl_certificate_key /certs/server.key;

    ssl_client_certificate /certs/ca-chain.pem;
    ssl_verify_client on;

    location / {
        return 200 "mTLS handshake succeeded, client CN: $ssl_client_s_dn\n";
        add_header Content-Type text/plain;
    }
}
```

`ssl_verify_client on` is the actual enforcement — without it nginx would accept any HTTPS connection regardless of client cert.

### 3.6 Add nginx + a throwaway test client to `docker-compose.yml`

```yaml
  mtls-demo:
    image: nginx:alpine
    container_name: lab-mtls-demo
    ports:
      - "8443:8443"
    volumes:
      - ./certs:/certs:ro
      - ./nginx/mtls.conf:/etc/nginx/conf.d/mtls.conf:ro
    networks:
      default:
        aliases:
          - mtls-demo.lab.internal

  client-test:
    image: curlimages/curl:latest
    container_name: lab-client-test
    volumes:
      - ./certs:/certs:ro
    entrypoint: ["sleep", "infinity"]
```

```bash
docker compose up -d mtls-demo client-test
```

Compose gives every service DNS resolution by name on its default network, but the cert's CN is `mtls-demo.lab.internal`, not the bare service name `mtls-demo` — without the `aliases:` entry above, curl's hostname check fails even though the actual cryptographic handshake succeeds. The alias makes Docker's internal DNS resolve the cert's real name to the right container.

### 3.7 Positive test — connection WITH a client cert

```bash
docker compose exec client-test curl -v \
  --cacert /certs/ca-chain.pem \
  --cert /certs/client.crt --key /certs/client.key \
  https://mtls-demo.lab.internal:8443/
```

Expect `mTLS handshake succeeded, client CN: ...` back, plus a clean TLS handshake in the verbose output.

### 3.8 Negative test — connection WITHOUT a client cert (proves enforcement)

```bash
docker compose exec client-test curl -v \
  --cacert /certs/ca-chain.pem \
  https://mtls-demo.lab.internal:8443/
```

This should **fail** — nginx should reject the handshake (something like "alert handshake failure" or "No required SSL certificate was sent"). If this one succeeds, `ssl_verify_client` isn't actually enforcing anything and the demo doesn't prove what it claims to.

### 3.9 What to capture for the portfolio repo

- Both the success output (3.7) and the rejection output (3.8) side by side — the rejection is the more important artifact, since it's the proof this isn't just "HTTPS with extra steps"
- `nginx/mtls.conf` and the relevant `docker-compose.yml` services
- A short note on what's reused from Phase 2 (the `demo-services` role) vs. what a real deployment would split into separate roles (e.g. distinct roles/TTLs for server vs. client identities, rather than one role for both)

## Phase 4 — Re-key Ceremony

**What this phase proves:** the literal "re-key operations" phrase from the job description — replacing Vault's master encryption key and the Shamir shares protecting it, while Vault keeps running with zero downtime.

**Theory — what re-key actually changes (and what it doesn't).** Re-key replaces the master key and reissues a fresh set of Shamir shares — it does *not* touch any of your PKI data (root/intermediate keys, issued certs are all untouched). Two real-world scenarios this maps to: (1) growing the team of key-holders and raising the threshold for stronger quorum, or (2) a key-holder leaving the company — since rekey invalidates *all* old shares at once, it's the actual remediation when you can't be sure which specific share to revoke. Worth knowing for an interview: Vault also has a separate `vault operator rotate` command that rotates the underlying *data encryption* key (versioned, keeps old versions readable) — that's a different operation from rekeying the unseal shares, and conflating the two in an interview is a common tell that someone's repeating a buzzword rather than understanding the mechanism.

We'll rekey from your current 5 shares / threshold 3 up to **7 shares / threshold 4** — not just a like-for-like swap, to show the ceremony can deliberately change the security policy, not only refresh it.

### 4.1 Get an interactive shell (needed for hidden key prompts)

```bash
docker compose exec vault sh
export VAULT_ADDR=http://127.0.0.1:8200
```

### 4.2 Initialize the rekey operation

```bash
vault operator rekey -init -key-shares=7 -key-threshold=4
```

This prints a `Nonce` — copy it, you'll need it for every step below.

### 4.3 Submit your 3 current unseal keys against that nonce

Run this **three times** (your current threshold), once per old key:

```bash
vault operator rekey -nonce=<nonce-from-4.2>
```

Each run prompts `Key (will be hidden):` — paste one of your 5 original unseal keys from Phase 2, hit enter. Do this for 3 distinct keys.

After the 3rd one, Vault will print **7 new unseal keys** — this is the one and only time it shows them. Save all 7 to your password manager now, the same way you handled the originals.

### 4.4 Confirm the new configuration took effect

```bash
vault status
```

`Total Shares` should now read `7` and `Threshold` should read `4`.

### 4.5 Prove it — old keys are dead, new keys work

This is the step most people skip, and exactly the step worth not skipping (same principle as the restore drill we discussed back in Phase 1): don't just trust the success message, test it.

```bash
vault operator seal
vault operator unseal <one-of-your-OLD-keys>
```

That should **fail** or simply not count toward progress — confirming the old shares are genuinely retired, not still secretly valid.

```bash
vault operator unseal <new-key-1>
vault operator unseal <new-key-2>
vault operator unseal <new-key-3>
vault operator unseal <new-key-4>
vault status
```

Four of the new keys should bring it back to `Sealed: false`. That's the rekey ceremony fully proven — old shares retired, new shares functional, zero data lost in between.

### 4.6 What to capture for the portfolio repo

- The before/after share counts (5/3 → 7/4) and the rationale (policy change, not just refresh)
- The fact that an old key was tested and failed post-rekey — this is the artifact that distinguishes "I ran the command" from "I verified the security property it's supposed to provide"
- A short note distinguishing `operator rekey` (Shamir shares + master key) from `operator rotate` (versioned data-encryption key) — good interview-prep material on its own

## Phase 5 — Bulk Issuance / Scale Test

**What this phase proves:** automated, concurrent certificate issuance with real throughput/latency measurement and a least-privilege token doing the work — not just "I issued one cert manually."

**Theory — what "at scale" should actually mean here.** Three things separate this from a glorified for-loop: (1) **throughput** under genuine concurrency, not sequential one-at-a-time calls; (2) **latency percentiles** — p50/p95/p99, not just an average, since the tail (p95/p99) is what represents your worst-case user experience and is what actually pages someone in production; (3) **least privilege** — the automation issuing certs should use a narrowly-scoped token, not the root token, even in a lab. One honest caveat worth keeping in your ADR: Vault's `file` storage backend (what we're running) isn't built for high write concurrency — production deployments use Integrated Storage (Raft) or Consul. If latency climbs sharply as you increase concurrency, that's the backend showing its limits, not a bug — and noticing that *is* the scale evidence.

### 5.1 Create a scoped token for the bulk-issuance script (least privilege)

```bash
docker compose exec vault sh
export VAULT_ADDR=http://127.0.0.1:8200

vault policy write demo-issuer - <<EOF
path "pki_int/issue/demo-services" {
  capabilities = ["create", "update"]
}
EOF

vault token create -policy=demo-issuer -ttl=1h -field=token
```

That last command prints **only** the raw token string (no table noise) — copy it, then `exit` back to your Mac. This token can do exactly one thing: issue certs from the `demo-services` role. It can't read other secrets, can't manage policies, can't touch the unseal/rekey machinery — a deliberate contrast with the root token we've used everywhere else so far.

### 5.2 The bulk-issuance script

`scripts/issue_bulk.py` (standard library only, no extra dependencies to install):

```python
import os, json, time, urllib.request, urllib.error, concurrent.futures

VAULT_ADDR = os.environ.get("VAULT_ADDR", "http://vault:8200")
VAULT_TOKEN = os.environ["VAULT_TOKEN"]
ROLE = "demo-services"
COUNT = int(os.environ.get("CERT_COUNT", "500"))
CONCURRENCY = int(os.environ.get("CONCURRENCY", "10"))


def issue_one(i):
    url = f"{VAULT_ADDR}/v1/pki_int/issue/{ROLE}"
    payload = json.dumps({"common_name": f"bulk-{i}.lab.internal", "ttl": "1h"}).encode()
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"X-Vault-Token": VAULT_TOKEN, "Content-Type": "application/json"},
    )
    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read())
            serial = body["data"]["serial_number"]
            return (i, True, time.time() - start, serial, None)
    except urllib.error.HTTPError as e:
        return (i, False, time.time() - start, None, f"HTTP {e.code}: {e.read().decode()[:200]}")
    except Exception as e:
        return (i, False, time.time() - start, None, str(e))


def main():
    results = []
    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
        for r in pool.map(issue_one, range(COUNT)):
            results.append(r)
    total_time = time.time() - t0

    successes = [r for r in results if r[1]]
    failures = [r for r in results if not r[1]]
    latencies = sorted(r[2] for r in successes)

    print(f"Issued: {len(successes)}/{COUNT} succeeded, {len(failures)} failed")
    if total_time > 0 and successes:
        print(f"Total wall time: {total_time:.2f}s -> {len(successes) / total_time:.1f} certs/sec")
    if latencies:
        p50 = latencies[len(latencies) // 2]
        p95 = latencies[int(len(latencies) * 0.95)]
        p99 = latencies[min(int(len(latencies) * 0.99), len(latencies) - 1)]
        print(f"Latency: p50={p50*1000:.0f}ms  p95={p95*1000:.0f}ms  p99={p99*1000:.0f}ms")

    if failures:
        print("\nSample failures:")
        for r in failures[:5]:
            print(f"  #{r[0]}: {r[4]}")


if __name__ == "__main__":
    main()
```

### 5.3 Add a throwaway Python container to run it

```yaml
  scale-test:
    image: python:3.12-alpine
    container_name: lab-scale-test
    volumes:
      - ./scripts:/scripts:ro
    environment:
      VAULT_ADDR: "http://vault:8200"
    entrypoint: ["sleep", "infinity"]
```

```bash
docker compose up -d scale-test
```

(Using the Compose service name `vault` for `VAULT_ADDR` here, not `127.0.0.1` — `scale-test` is a separate container, so it has to reach Vault over the Docker network rather than localhost.)

### 5.4 Run it — baseline at modest concurrency

```bash
docker compose exec -e VAULT_TOKEN=<your-scoped-token-from-5.1> -e CERT_COUNT=500 -e CONCURRENCY=10 \
  scale-test python /scripts/issue_bulk.py
```

Passing the token via `-e` on the `exec` call (rather than baking it into the compose file or the script) keeps it out of anything that'd end up version-controlled.

### 5.5 Re-run at higher concurrency — the actual comparison that matters

```bash
docker compose exec -e VAULT_TOKEN=<your-scoped-token-from-5.1> -e CERT_COUNT=500 -e CONCURRENCY=50 \
  scale-test python /scripts/issue_bulk.py
```

The interesting artifact isn't either run alone — it's the **comparison**: did throughput scale roughly linearly with concurrency, or did p95/p99 latency blow out disproportionately? That's the file-backend ceiling mentioned in the theory section showing up empirically, which is a far stronger thing to say in an interview than "I ran 500 certs."

### 5.6 What to capture for the portfolio repo

- Both runs' output side by side (concurrency=10 vs. concurrency=50)
- The scoped policy (`demo-issuer`) and a line on why bulk automation shouldn't use root tokens
- A short writeup: what you observed about throughput vs. latency as concurrency increased, and what storage backend change you'd make for genuine production scale (Raft/Integrated Storage)

**Actual results captured this session:**

| Concurrency | Issued | Throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|
| 10 | 500/500 | 105.9 certs/sec | 80ms | 211ms | 295ms |
| 50 | 500/500 | 82.3 certs/sec | 430ms | 1834ms | 2016ms |

**The finding:** 5x the concurrency produced *lower* throughput and an 8.7x increase in p95 latency — a clear serialized-write-path signature, not a gradual degradation. This is direct empirical evidence for why the `file` storage backend doesn't fit genuine production scale, and exactly the kind of finding that's worth more in an interview than the raw "500 certs issued" number alone: it shows you characterized the system's behavior under load rather than just running it once and declaring success.

## Phase 6 — Threat Model + ADRs + Portfolio Writeup

**Done.** Three documents now exist alongside this guide:

- `README.md` — the portfolio entry point: architecture diagram, phase-by-phase summary with real captured results, resume bullets, honest gaps
- `docs/threat-model.md` — STRIDE analysis grounded in this lab's actual components and decisions
- `docs/ADRs.md` — seven ADRs, each tied to a real decision made during the build (not hypothetical examples)
- `.gitignore` — excludes certs, keys, tokens, and unseal material before this ever touches version control

Track 1 is complete: HSM-backed root → Vault-chained intermediate → enforced mTLS → verified re-key ceremony → empirically-grounded scale findings → documented threat model and ADRs.

---

## ADR Template (copy per decision)

```
# ADR-00X: <decision title>

## Status
Proposed / Accepted / Superseded

## Context
What problem are we solving, what constraints exist (home lab, no budget for hardware HSM, etc.)

## Decision
What we chose

## Alternatives considered
What else was on the table, and why it lost

## Consequences
What this makes easier/harder later
```
