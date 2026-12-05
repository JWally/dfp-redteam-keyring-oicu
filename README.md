# Keyring OICU (development) — the dev build that ships a plaintext mirror of its own encrypted payload

We took apart the `dev-jw` build of the Keyring OICU `lite.js` + `script-tag.js` client fingerprinting library and found that the entire "encrypted" payload is readable in cleartext and rewritable before it's sealed — because the library signs the ciphertext, not the plaintext, and the client owns the signing key. The sharpest surprise: the dev build also POSTs a second, **unencrypted** copy of the same fingerprint to `/v1/tracker`, so you don't even need the crypto hook to see what's being sent. The server accepted a flipped `private_browsing_mode` on the same `device_id` and minted a brand-new `device_id` from a 16-byte random blob masquerading as a `browserFingerPrint`, with `lie_count` staying at 0 the whole time.

## At a Glance

| | |
|---|---|
| **Status — Read** | 🟢 Full cleartext captured via `SubtleCrypto.prototype.encrypt` hook |
| **Status — Tamper** | 🟢 `incognito.isPrivate`, `webdriver` (all 3 worker realms), `anomalies` flipped; server stored the rewrite |
| **Status — Mint** | 🟢 New `device_id` minted from a `btoa(16 random bytes)` blob posing as `browserFingerPrint` |
| **Status — Verdict** | 🟡 Dev server stored the flipped values; no merchant risk verdict observed |
| **Proof model** | ECDH P-256 → HKDF-SHA256 → AES-GCM → ECDSA over ciphertext, **plus** plaintext `/v1/tracker` mirror in dev |
| **Reviewed grade** | — (no numeric grade recorded) |
| **Scope** | `<oicu-dev-host>` dev domain only; no customer/prod traffic touched |
| **Atlas** | [dfp-redteam-index](https://github.com/JWally/dfp-redteam-index) · [dossier](https://github.com/JWally/dfp-redteam-index/blob/main/dossiers/03-ecommerce-fraud-and-risk.md) · [API shapes](https://github.com/JWally/dfp-redteam-index/blob/main/guides/INTEGRATION_AND_API_SHAPES.md) · [quirks](https://github.com/JWally/dfp-redteam-index/blob/main/guides/QUIRKS_AND_NOVELTIES.md) · [proof models](https://github.com/JWally/dfp-redteam-index/blob/main/guides/PROOF_MODELS_AND_CRYPTO.md) |

## How It Works & Integrates

Target: `https://<oicu-dev-host>/o/lite.js` + `script-tag.js` (`dev-jw` build). The wire format is the same envelope family as Keyring Oak:

```
payload  = formatFingerPrintToClientData(fingerprint)
b64      = base64(JSON.stringify(payload))
sealed   = ECDH(P-256) -> HKDF-SHA256 -> AES-GCM( b64 )
sig      = ECDSA(P-256, clientPrivateKey, sealed.ciphertext)
POST https://<oicu-sealed-collector>/fp-web   (multipart)
  ciphertext, iv, salt, publicEncryptionKey, cipherTextSignature
  header: data-order-session-id: payload.sessionId
```

The encryption is sealed to a **static `SERVER_PUBLIC_KEY`** baked into the bundle. The ECDSA signature is made with the client's own persistent `getCryptoId()` key, stored in IndexedDB `<keyring-idb>`, and the server verifies the signature against the `browserCryptoFingerPrint.publicKey` that the client itself put in the payload.

Two hosts, two trust levels. The sealed envelope goes to `<oicu-sealed-collector>/fp-web`. And, in the `dev-jw` build only, a second **plaintext** copy goes to a different host entirely:

```
POST https://<oicu-plaintext-mirror>/v1/tracker
  body: JSON.stringify(fingerprint)      # no encryption, no signature
```

**What the server API exposes vs. withholds.** The dev server exposes the derived identity fields back to the client — `device_id`, `fuzzy_browser_id`, `private_browsing_mode`, `lie_count` — which is exactly what let us observe the tamper taking hold. What it withholds: any server-side reconciliation between `browserFingerPrint` and the raw `hashes`, and any merchant risk verdict. The payload layer is fully visible; the decision layer stayed opaque.

## How We Took It Apart

The harness is a localhost MITM page — `http://127.0.0.1:8793`, a secure context — that loads the real first-party `https://<oicu-dev-host>/o/lite.js` cross-origin and hooks `SubtleCrypto.prototype.{encrypt,sign}`. No in-page init script on the live origin; the bundle is pulled live and instrumented at the realm boundary. That's why the hook survives the cross-origin load.

The chokepoint is `SubtleCrypto.prototype.encrypt`. The `base64` step is unwrapped by `o$1` before `encrypt` is called, so the bytes handed to `encrypt` are the raw JSON. The sniff harness stashes the real `sign` alongside `encrypt` — which is how we confirm the signature is over ciphertext, not plaintext:

```js
const realSign = SC.sign; SC.sign = function (...a) { captureSig(a); return realSign.apply(this, a); };
SC.encrypt = function (algo, key, data) {
  if (algo.name === 'AES-GCM') {
    capture(new TextDecoder().decode(new Uint8Array(data)));
  }
  return realEncrypt.call(this, algo, key, data);
};
```

Captured top-level keys:

```
sessionId, browserFingerPrint, browserCryptoFingerPrint.publicKey,
hashes{intl,gpu,offlineAudioContext,canvas2d,clientRects,css,cssMedia,
       screen,svg,timezone,webrtc,windowFeatures,workletAudioData,navigator},
webrtc.ipAddresses, navigator{userAgent,platform,webdriver,...},
performanceData, workers{main,web,shared}.navigator{...webdriver...},
incognito.isPrivate, timezone, cssMediaComputed, screen,
cookieMonster, anomalies{data,totalLies}
```

No `anomalies` were raised by the hook. The library's lie detector inspects a fixed prototype list (`Function`, `CanvasRenderingContext2D`, `Navigator`, `Permissions`, `Worker`, …) and **does not include `SubtleCrypto` or `fetch`**. The cleartext read is invisible to it. The raw tracker copy independently confirmed the same object as JSON.

**What broke:** the payload integrity assumption and the server's trust in client-asserted identity. **What stayed opaque:** the merchant's risk verdict and any server-side reconciliation between `browserFingerPrint` and `hashes`.

## Signals, Tells & Live Behavior

Same dev build, same browser profile, three runs.

**Incognito tamper** — `webdriver→false` across all three worker realms, `incognito.isPrivate→false`, `anomalies` wiped wholesale:

| Session | `device_id` | `fuzzy_browser_id` | `private_browsing_mode` | `lie_count` |
|---|---|---|---|---|
| clean `mitm-sniff-…` | `a345c10a-…` | `NfpTZ9Cx4zzg789MjBB+jNpvDw8=` | `PRIVATE_BROWSING_MODE_ENABLED` | 0 |
| tampered `mitm-tamper-…` | `a345c10a-…` | `NfpTZ9Cx4zzg789MjBB+jNpvDw8=` | **`PRIVATE_BROWSING_MODE_DISABLED`** | 0 |

`POST /fp-web` → **200**. The device did not change; the headless/incognito flags did. The tamper harness rewrites every worker realm the library serializes — `main`, `web`, **and** `shared` — not just the main thread:

```
set('navigator.webdriver', false);
set('workers.main.navigator.webdriver', false);
set('workers.web.navigator.webdriver', false);
set('workers.shared.navigator.webdriver', false);
set('incognito.isPrivate', false);
set('anomalies', { data: {}, totalLies: 0 });   // whole object replaced, not just totalLies
```

The raw tracker copy confirms the flips landed:

```
data.workers.main.navigator.webdriver   = False
data.workers.web.navigator.webdriver    = False
data.workers.shared.navigator.webdriver = False
data.incognito.isPrivate                = False
data.anomalies                          = { data: {}, totalLies: 0 }
```

The library serializes all three worker navigators precisely so it can catch this. The dev build doesn't.

**Identity rotation** — `browserFingerPrint` and every `hashes[k].hash` randomized. The "randomized fingerprint" is `btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))))` — a 16-byte random base64 blob, not a fingerprint-shaped value:

| Session | `device_id` | `fuzzy_browser_id` | `private_browsing_mode` |
|---|---|---|---|
| clean | `a345c10a-…` | `NfpTZ9Cx4zzg789MjBB+jNpvDw8=` | `ENABLED` |
| identity-tampered | **`2ef17150-acdf-481b-9851-218b4aea868e`** | **`IXdW0k7t65KV5aiuOyAasQ==`** | `DISABLED` |
| raw tracker | — | **`FR5Yqzl9Z1GFtgO8yEaJCQ==`** | — |

The server took the client's new `browserFingerPrint` as the `fuzzy_browser_id` and minted a new `device_id` — from a value that isn't even fingerprint-shaped. It did **not** recompute the fuzzy hash from the raw `hashes` and reject the mismatch. "New device" is a client assertion: clearing IndexedDB / rotating the crypto key and randomizing this field gives a fresh device identity per run, which defeats device-history and device-keyed velocity/rate limits.

## Quirks & Novelties

- **The plaintext mirror.** The `dev-jw` build ships a second, unencrypted `POST /v1/tracker` carrying `JSON.stringify(fingerprint)` — no encryption, no signature, on a different host from the sealed channel. A `fetch` hook rewrites it so both channels agree in spirit. This is the single most useful thing in the build for a red-teamer and the single most alarming thing for a builder.
- **Signature over ciphertext, not plaintext.** The client owns both the plaintext and the signing key. Rewriting before `encrypt` means the library signs the rewrite; the server's ECDSA check passes trivially. The signature proves *"the same client that sent this payload signed it"* — not *"this payload came from the fingerprint the browser actually observed."*
- **Client-computed identity is an authority — even when it isn't fingerprint-shaped.** `browserFingerPrint → fuzzy_browser_id → new device_id`, with no server-side recomputation from `hashes`. A 16-byte random blob is accepted as a fingerprint.
- **Fixed lie-detector prototype list.** `SubtleCrypto`, `fetch`, `XMLHttpRequest`, `TextEncoder`, and `JSON.stringify` are all absent from the watchlist — the exact APIs you need to tamper are the ones it doesn't watch.
- **Client-reported `private_browsing_mode` / `lie_count`.** Flipping `incognito.isPrivate` changes the stored value; nothing cross-checks. The `anomalies` object can be replaced wholesale with `{ data: {}, totalLies: 0 }`, wiping any per-prototype `data` entries the detector may have populated.
- **Persistent ECDSA key in IndexedDB `<keyring-idb>`.** A reasonable client-side continuity anchor — and the one piece of the design worth keeping.

## Strengths, Weaknesses & Builder Takeaway

**Copy:**
- The persistent client ECDSA key as a continuity anchor.
- The sound envelope shape inherited from Oak (ECDH → HKDF → AES-GCM).

**Avoid:**
- Shipping a server-verifiable signature over ciphertext rather than over a server-issued plaintext nonce.
- Making client-computed hashes an identity authority — recompute `fuzzy_browser_id` server-side from `hashes` and reject mismatches, including non-fingerprint-shaped values.
- Leaving `fetch` / `SubtleCrypto` / `XMLHttpRequest` / `TextEncoder` off the anomaly watchlist.
- Shipping a plaintext mirror channel in any build that reaches a real environment.

**Honest boundary.** This proves the client-side payload is spoofable and that a new identity can be presented, **not** that a specific risk verdict can be forged. Defense lives server-side (device-history correlation, server-issued state, network-layer consistency checks). A naive Playwright run still looks like Playwright at the network layer — HTTP `User-Agent`, `sec-ch-ua`, TLS/JA3/JA4, TCP/H2 probes, IP/ASN, WebRTC are all untouched. The finding is that the library's own payload integrity and the server's client-asserted identity are bypassable, so the payload layer cannot be the thing that stops a bot. The `anomalies.totalLies = 0` result is on a **dev** build; the live Oak build does flag scope mismatches on headless runs. The evidence set here is the four PoC scripts, not the `lite.js` bundle itself — no bundled third-party defense, WASM, WebGPU/EME/AudioWorklet probes, or biometric traps appear in the scripts, but absence in the harness is not proof of absence in the bundle.

## Demo, Artifacts & Files

**Scripts (`scripts/`):**
- `lite-mitm-sniff.mjs` — read the cleartext payload via the encrypt hook (also stashes `SC.sign`)
- `lite-mitm-tamper.mjs` — flip `incognito→false`, `webdriver→false` across `main`/`web`/`shared` workers, wipe `anomalies`, and reship
- `lite-mitm-identity.mjs` — mint a new `device_id` by setting `browserFingerPrint` to `btoa(16 random bytes)`
- `oicu-exposure-poc.mjs` — combined exposure PoC against the dev domain

**Repro commands:**

```
node bots/lite-mitm-sniff.mjs
node bots/lite-mitm-tamper.mjs
node bots/lite-mitm-identity.mjs --identity
```

**Artifacts:**
- `bots/results/lite-mitm-sniff-1792932107003.json`
- `bots/results/lite-mitm-tamper-1792932160453.json`
- `bots/results/lite-mitm-tamper-1792932216136.json`

**Writeups:**
- `OICU_LIBRARY_MITM_2026_10_25.md` — full findings, wire format, hook locations, and the tamper/identity proofs.

Requires `node` + `playwright` (+ chromium).

---

*Authorized red-team on the user's own stack (`<oicu-dev-host>`, `ms-argus-*` repos). Public SDK + dev domain only; no customer/prod traffic touched. Part of the [dfp-redteam-index](https://github.com/JWally/dfp-redteam-index) collection — see the [ecommerce fraud & risk dossier](https://github.com/JWally/dfp-redteam-index/blob/main/dossiers/03-ecommerce-fraud-and-risk.md) for the cross-vendor comparison.*
