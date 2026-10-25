# OICU / lite.js — payload tampering assessment

**Date:** 2026-10-25
**Target:** `https://dev-jw.keyring.example/o/lite.js` + `script-tag.js` (`dev-jw` build)
**Question:** can a controlled client tamper with the fingerprint that reaches the
server, and avoid the library's/server's tamper checks?
**Answer:** **Yes at the library layer.** The encrypted payload is fully
attacker-controlled before it is sealed. The library then encrypts *and signs*
the attacker's modified bytes, so the wire format is internally valid. The
server accepted a flipped `private_browsing_mode` on the same `device_id`, and a
randomized `browserFingerPrint` produced a brand-new `device_id`.

Caveat up front: this does **not** erase independent network/header signals
(HTTP `User-Agent`, `sec-ch-ua`, TLS/JA3/JA4, TCP/H2 probes, IP/ASN, WebRTC).
A naive Playwright run still looks like Playwright at those layers. The finding
is that **the library's own payload integrity and the server's client-asserted
identity are bypassable**, so the payload layer cannot be the thing that stops a
bot.

---

## 1. What the library actually sends

From `/o/lite.js` (`send()`):

```
payload  = formatFingerPrintToClientData(fingerprint)
b64      = base64(JSON.stringify(payload))
sealed   = ECDH(P-256) -> HKDF-SHA256 -> AES-GCM( b64 )
sig      = ECDSA(P-256, clientPrivateKey, sealed.ciphertext)
POST /fp-web   (multipart)
  ciphertext, iv, salt, publicEncryptionKey, cipherTextSignature
  header: data-order-session-id: payload.sessionId
```

and, in the `dev-jw` build only, a second **plaintext** copy:

```
POST https://api-<stage>.keyring.example/v1/tracker
  body: JSON.stringify(fingerprint)      # no encryption, no signature
```

The encrypted copy is sealed to a **static** `SERVER_PUBLIC_KEY` baked into the
bundle. The signature is over the **ciphertext**, made with the client's own
persistent ECDSA key (`getCryptoId()`, stored in IndexedDB `keyring-db`).
The server verifies the signature against the `browserCryptoFingerPrint.publicKey`
that the client itself put in the payload.

That means the signature proves *"the same client that sent this payload signed
it"* — not *"this payload came from the fingerprint the browser actually
observed."* A client that can rewrite the plaintext before `se()` is called gets
a valid signature over its rewritten ciphertext for free.

---

## 2. Attack: read the cleartext

`SubtleCrypto.prototype.encrypt` is called with the JSON bytes (the `base64`
step is unwrapped by `o$1` before `encrypt`). Hooking it in every realm with a
Playwright init script captures the full payload:

```js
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

No `anomalies` were raised by the hook: the library's lie detector inspects a
fixed prototype list (`Function`, `CanvasRenderingContext2D`, `Navigator`,
`Permissions`, `Worker`, …) and **does not include `SubtleCrypto` or `fetch`**.
So the cleartext read is invisible to it.

Repro: `node bots/lite-mitm-sniff.mjs`
Artifact: `bots/results/lite-mitm-sniff-1792932107003.json`

---

## 3. Attack: modify the payload, let the library re-sign it

The same `encrypt` hook rewrites the JSON before calling the real `encrypt`:

```js
const obj = JSON.parse(text);
obj.incognito.isPrivate = false;
obj.workers.main.navigator.webdriver = false;
obj.anomalies = { data: {}, totalLies: 0 };
return realEncrypt.call(this, algo, key,
                        new TextEncoder().encode(JSON.stringify(obj)));
```

The library then runs `se()` on the modified bytes and `we()` signs the
resulting ciphertext. The server receives a valid ciphertext + valid signature.

### Observed, same build, same browser profile

| Session | `device_id` | `fuzzy_browser_id` | `private_browsing_mode` | `lie_count` |
|---|---|---|---|---|
| clean `mitm-sniff-…` | `a345c10a-…` | `NfpTZ9Cx4zzg789MjBB+jNpvDw8=` | `PRIVATE_BROWSING_MODE_ENABLED` | 0 |
| tampered `mitm-tamper-…` | `a345c10a-…` | `NfpTZ9Cx4zzg789MjBB+jNpvDw8=` | **`PRIVATE_BROWSING_MODE_DISABLED`** | 0 |

`POST /fp-web` → **200**. The raw tracker copy confirms the other flips:

```
data.workers.main.navigator.webdriver = False
data.incognito.isPrivate             = False
data.anomalies.totalLies             = 0
```

The device did not change, the headless/incognito flags did. Nothing rejected
the rewrite.

Repro: `node bots/lite-mitm-tamper.mjs`
Artifacts: `bots/results/lite-mitm-tamper-1792932160453.json`

---

## 4. Attack: rotate the device identity

Randomize `browserFingerPrint` and the per-signal `hashes` in the same
`encrypt` hook (the tracker body is rewritten in a `fetch` hook so both channels
agree in spirit; each call gets an independent random value):

```js
obj.browserFingerPrint = randomBase64(16);
for (const k of Object.keys(obj.hashes || {})) obj.hashes[k].hash = randomBase64(16);
```

Result (`POST /fp-web` → 200, `POST /v1/tracker` → 200):

| Session | `device_id` | `fuzzy_browser_id` | `private_browsing_mode` |
|---|---|---|---|
| clean | `a345c10a-…` | `NfpTZ9Cx4zzg789MjBB+jNpvDw8=` | `ENABLED` |
| identity-tampered | **`2ef17150-acdf-481b-9851-218b4aea868e`** | **`IXdW0k7t65KV5aiuOyAasQ==`** | `DISABLED` |
| raw tracker | — | **`FR5Yqzl9Z1GFtgO8yEaJCQ==`** | — |

The server took the client's new `browserFingerPrint` as the `fuzzy_browser_id`
and minted a new `device_id`. It did **not** recompute the fuzzy hash from the
raw `hashes` and reject the mismatch. So "new device" is a client assertion:
clearing IndexedDB / rotating the crypto key and randomizing this field gives a
fresh device identity per run, which defeats device-history and device-keyed
velocity/rate limits.

Repro: `node bots/lite-mitm-identity.mjs --identity`
Artifact: `bots/results/lite-mitm-tamper-1792932216136.json`

---

## 5. Why it isn't caught

1. **The signature is over the ciphertext, not over server-chosen plaintext.**
   The client owns both the plaintext and the signing key. Rewriting before
   `encrypt` means the library signs the rewrite; the server's ECDSA check passes
   trivially.
2. **The server trusts client-computed identity fields.** `browserFingerPrint`
   became the `fuzzy_browser_id`, and a new `device_id` followed it, with no
   recomputation from `hashes`.
3. **The lie detector has a fixed prototype list** (`lite.pretty.js` `M()` /
   the `r(() => …)` calls). `SubtleCrypto`, `fetch`, `XMLHttpRequest`,
   `TextEncoder` and `JSON.stringify` are not on it. A patch to the crypto or
   fetch chokepoint leaves `anomalies.totalLies = 0`.
4. **`private_browsing_mode` / `lie_count` are client-reported.** Flipping
   `incognito.isPrivate` changes the stored `private_browsing_mode`; nothing
   cross-checks it server-side.
5. **The plaintext tracker path** (`/v1/tracker`) is an unencrypted, unsigned
   copy of the raw fingerprint in the `dev-jw` build. It is trivially malleable
   with a `fetch` hook, and it is a second place to get the same answer wrong.

---

## 6. What still catches this (independent of the library payload)

These are the layers the payload rewrite does **not** touch, and they are where
a real evasion has to be coherent:

- HTTP `User-Agent` / `sec-ch-ua` / `sec-ch-ua-platform` — the clean run still
  says `HeadlessChrome/148` and `"Linux"` in the request headers even when the
  payload says what you want.
- TLS/JA3/JA4 and HTTP/2 fingerprint (`ms-argus-sigint` edge/H2 probe).
- TCP probe (RTT / MSS / PMTU / proxy-vpn score), IP/ASN, geo.
- WebRTC candidate IPs (the payload itself has `webrtc.ipAddresses`).
- Worker timing / module-import / SW lifecycle signals.
- Any real-Chrome-only API surface (audio, GPU, fonts, `chrome.*`, etc.).

So: **payload tamper = yes, undetected at the payload/integrity layer.** It does
not by itself make a headless Playwright run look human. Pair it with a coherent
browser/proxy profile (the existing Camoufox/Patchright work) for end-to-end.

---

## 7. `script-tag.js` and config surfaces

The loader adds two unvalidated trust inputs on top of the above:

- `data-posturl` — read and appended to the lite URL as `postUrl`; `send()` uses
  `postUrl || SERVER_URL` with no allowlist. Anyone who can set the attribute
  (tag manager, CMS field, HTML injection, extension) can redirect the ciphertext.
- `data-oak-host` — read and used as the base for `/o/lite.js` and
  `/o/loader.js`; only a `://` prefix check, no allowlist. Setting it to an
  attacker origin loads attacker JavaScript into the merchant page.
- The CDN regex `/(?:^|\/)(cdn-scripts\.keyring\.com)(?=\/|$)/i` is **not an
  allowlist**: anything that does not match falls back to `url.origin`, so a
  copy of the tag served from any origin bootstraps its loader/lite from that
  same origin.
- `GET_NEW_ENCRYPTED_PAYLOAD_URL()` also honors `localStorage.SERVER_URL`
  (logs `SERVER URL MANUALLY SET` 20×). Any page script can redirect the
  encrypted POST; it cannot decrypt it without the static server private key,
  but it can suppress/drop the real submission (fail-open risk).

What is good here: the `postMessage` listener checks
`event.origin === window.location.origin` and verifies the source is one of the
`iframe.oak-hidden` frames. That part is sound.

---

## 8. Recommendations

**Make the signature meaningful (server-side, not client-side):**

1. Server issues a **single-use nonce**; require it inside the sealed plaintext
   and bind the MAC/signature to `(nonce, session, payload)`. A re-signed
   rewrite then fails because the attacker cannot get the server to accept a
   nonce it did not issue for that exact payload.
2. Add a **server-side MAC over the plaintext** with a key the client never
   holds (or a server-side HMAC over the canonical fields), and fail closed on
   mismatch/missing.
3. **Recompute** `browserFingerPrint` / `fuzzy` / `stable` from the raw
   `hashes` + fields server-side; never accept the client's top-level hash as
   the device identity without cross-checking the signals it claims to summarize.
4. For high-value verdicts, require a **hardware-backed attestation**
   (WebAuthn/passkey or Apple PAT) bound to the payload — the self-minted
   P-256 key is continuity evidence, not a root.

**Harden the client (defense in depth, not the boundary):**

5. Add `SubtleCrypto`, `fetch`, `XMLHttpRequest`, `sendBeacon`, `TextEncoder`,
   `JSON.stringify`, and `URLSearchParams` to the pristine/lie checks. Treat a
   hit as tamper, not as a signal.
6. Remove the plaintext `/v1/tracker` copy in non-prod, or encrypt+sign it with
   the same envelope. Do not ship a plaintext fingerprint path.
7. Allowlist `data-posturl` (the expected ingest origin) and `data-oak-host`
   (the expected first-party proxy / CDN) in `script-tag.js`; reject anything
   else. Add SRI to the tag where the host supports it.
8. Stop honoring `localStorage.SERVER_URL` for the ingest target (or make it a
   build-time/dev-only override behind an explicit flag).

**Treat the current results as expected** given the architecture: any signal
whose computation and trust both live in the client JS realm is evidence, not
proof. The payload rewrite above is the concrete demonstration.

---

## 9. Repro files

| File | What it does |
|---|---|
| `bots/lite-mitm-sniff.mjs` | Serves a secure-context page on `127.0.0.1`, loads the real `/o/lite.js`, hooks `SubtleCrypto.encrypt/sign` + `fetch`, dumps cleartext. |
| `bots/lite-mitm-tamper.mjs` | Same, but rewrites `incognito.isPrivate`, worker `webdriver`, `anomalies` before encryption and in the `/v1/tracker` body; library re-signs. |
| `bots/lite-mitm-identity.mjs` | Same, plus randomizes `browserFingerPrint`/`hashes` to mint a new `device_id`. |
| `bots/oicu-exposure-poc.mjs` | Separate site-level issue: unauthenticated session enumeration + profile reads + clickjacking/session fixation. |
| `bots/results/lite-mitm-*.json` | Captured payloads, tamper diffs, `fp-web`/`tracker` responses. |

---

## 10. Secondary (site-level) findings, briefly

Not the library, but found on the same target and worth fixing:

- **Critical:** `GET https://api-dev-jw.keyring.example/v1/sessions` is unauthenticated
  and lists every session id; `POST /v1/grpc` (and `/demo/oak/<id>.json`) then
  returns the full profile (IP, device_id, UA, timezone, private-browsing flag,
  headers). `Access-Control-Allow-Origin: *` / reflected origin. Any web page
  can enumerate and read the lot. 38 sessions at time of test.
- **High:** the SPA accepts `?session-id=` from the URL and can be framed
  (no `X-Frame-Options`/`frame-ancestors`), so a malicious page can frame the
  site with a chosen id, harvest one click to start profiling, then read that
  victim's profile cross-origin. Verified end-to-end.
- **High:** `/v1/checkout`, `/v1/grpc` and the `/v1/sessions` preflight reflect
  arbitrary `Origin` **with `Access-Control-Allow-Credentials: true`**.
- **Medium:** no CSP/HSTS/nosniff/Referrer-Policy; the HTML ships a static
  `nonce="abc123"` that would defeat a future nonce-based CSP.
- **Medium:** the "first-party relay" still loads/beacons to
  `cdn-scripts.keyring.example`, `imgs.keyring.example`, `*.metrix.example`; the
  session id is in the `pageURL` param and the `Referer`.

PoC: `node bots/oicu-exposure-poc.mjs --fixation`
