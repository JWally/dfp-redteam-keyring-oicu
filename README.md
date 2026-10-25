# Keyring / OICU `lite.js` — client payload tamper drill-down

Authorized red-team on the **user's own stack** (`dev-jw.keyring.example`,
`ms-argus-*` repos). Public SDK + dev domain only; **no customer/prod traffic
touched.**

## What we proved

The Keyring/OAK `lite.js` + `script-tag.js` client fingerprinting library:

- Payload = `base64(JSON)` → **ECDH / HKDF / AES-GCM** → client **ECDSA
  signature** over the ciphertext → multipart POST to `/fp-web`. A plaintext
  `/v1/tracker` copy also exists in dev.
- **The payload can be read in cleartext and modified before it reaches the
  server** by hooking `SubtleCrypto.prototype.encrypt` + `fetch` — the lie
  detector does **not** watch those APIs.
- **New `device_id`** can be minted by randomizing `browserFingerPrint` — the
  server accepts a fresh device identity from a repeat visitor.

## Scripts (`scripts/`)
- `lite-mitm-sniff.mjs` — read the cleartext payload via the encrypt hook
- `lite-mitm-tamper.mjs` — flip `incognito→false`, `webdriver→false` and reship
- `lite-mitm-identity.mjs` — mint a new `device_id` by randomizing
  `browserFingerPrint`
- `oicu-exposure-poc.mjs` — combined exposure PoC against the dev domain

## Report
- `OICU_LIBRARY_MITM_2026_10_25.md` — full findings, wire format, hook
  locations, and the tamper/identity proofs.

## Honest boundary
This proves the client-side payload is spoofable and that a new identity can be
presented, **not** that a specific risk verdict can be forged. Defense lives
server-side (device-history correlation, server-issued state, network-layer
consistency checks).

Requires `node` + `playwright` (+ chromium).
