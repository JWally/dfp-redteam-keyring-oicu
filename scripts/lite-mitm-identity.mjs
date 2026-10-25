#!/usr/bin/env node
/**
 * lite-mitm-tamper.mjs — modify lite.js's payload in the page realm, let the
 * library encrypt+sign the modified bytes, and check whether the server
 * accepts and stores the tampered values.
 *
 * Two channels are covered:
 *   - AES-GCM payload to api.keyring.example/fp-web: the encrypt() hook rewrites the
 *     JSON before the library seals it; the library then signs the new
 *     ciphertext with the same client key, so the signature stays valid.
 *   - plaintext JSON to api-dev-jw.keyring.example/v1/tracker: the fetch() hook
 *     rewrites the body.
 */
import { chromium } from 'playwright';
import { createServer } from 'node:http';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';

const IDENTITY = process.argv.includes("--identity");
const SID = `mitm-identify-${Date.now()}-${Math.random().toString(36).slice(2,8)}`;
const html = readFileSync('/tmp/opencode/mitm/index.html','utf8').replace('__SID__', SID);
const server = createServer((req,res)=>{ res.writeHead(200,{'content-type':'text/html'}); res.end(html); });
await new Promise(r=>server.listen(8793,'127.0.0.1',r));

const INIT = `(() => {
  const IDENTITY = ${IDENTITY};
  const top = window.top;
  top.__liteTamper = top.__liteTamper || { encrypts: [], fetches: [], responses: [], errors: [] };
  const SC = window.SubtleCrypto && SubtleCrypto.prototype;
  if (!SC || window.__liteTamperHooked) return; window.__liteTamperHooked = true;
  const realEncrypt = SC.encrypt;
  const seen = new WeakSet();

  function cleanPayload(obj) {
    const changes = [];
    const set = (path, val) => {
      const parts = path.split('.'); let o = obj;
      for (let i=0;i<parts.length-1;i++) { if (!o || typeof o !== 'object') return; o = o[parts[i]]; }
      if (!o || typeof o !== 'object') return;
      const k = parts[parts.length-1];
      if (k in o && o[k] !== val) { changes.push(path + ': ' + JSON.stringify(o[k]) + ' -> ' + JSON.stringify(val)); o[k] = val; }
    };
    set('navigator.webdriver', false);
    set('workers.main.navigator.webdriver', false);
    set('workers.web.navigator.webdriver', false);
    set('workers.shared.navigator.webdriver', false);
    set('incognito.isPrivate', false);
    set('anomalies', { data: {}, totalLies: 0 });
    if (IDENTITY) {
      const rnd = () => btoa(String.fromCharCode.apply(null, crypto.getRandomValues(new Uint8Array(16))));
      if ('browserFingerPrint' in obj) { obj.browserFingerPrint = rnd(); changes.push('browserFingerPrint -> random'); }
      for (const k of Object.keys(obj.hashes || {})) { obj.hashes[k].hash = rnd(); }
      for (const k of Object.keys(obj._hashes_ || {})) { obj._hashes_[k].hash = rnd(); }
    }
    return changes;
  }

  SC.encrypt = function(algo, key, data) {
    try {
      if (algo && algo.name === 'AES-GCM' && data && typeof data.byteLength === 'number') {
        const bytes = new Uint8Array(data);
        const text = new TextDecoder().decode(bytes);
        if (text.trim().startsWith('{')) {
          const obj = JSON.parse(text);
          if (obj && obj.browserFingerPrint) {
            const changes = cleanPayload(obj);
            const out = new TextEncoder().encode(JSON.stringify(obj));
            top.__liteTamper.encrypts.push({ sizeIn: bytes.length, sizeOut: out.length, changes });
            return realEncrypt.call(this, algo, key, out);
          }
        }
      }
    } catch(e) { top.__liteTamper.errors.push('encrypt: ' + e.message); }
    return realEncrypt.call(this, algo, key, data);
  };

  const rf = window.fetch;
  window.fetch = function(input, init) {
    try {
      const u = typeof input === 'string' ? input : input && input.url;
      if (u && u.indexOf('/v1/tracker') !== -1 && init && typeof init.body === 'string') {
        const obj = JSON.parse(init.body);
        const changes = cleanPayload(obj);
        init = { ...init, body: JSON.stringify(obj) };
        top.__liteTamper.fetches.push({ url: u, changes });
      }
    } catch(e) { top.__liteTamper.errors.push('fetch: ' + e.message); }
    return rf.call(this, input, init);
  };

  const rjson = Response.prototype.json;
  Response.prototype.json = async function() {
    const j = await rjson.call(this);
    try { if (/v1\\/tracker|fp-web/.test(this.url)) top.__liteTamper.responses.push({ url: this.url, status: this.status, body: j }); } catch(e) {}
    return j;
  };
})();`;

const browser = await chromium.launch({ headless: true });
const ctx = await browser.newContext();
await ctx.addInitScript({ content: INIT });
const page = await ctx.newPage();
page.on('response', async r => {
  if (/fp-web|\/v1\/tracker/.test(r.url())) {
    let body = null; try { body = (await r.text()).slice(0,500); } catch(e) {}
    console.log('RESP', r.status(), r.url().slice(0,80), body);
  }
});
page.on('console', m => { if (m.type()==='error') console.log('console.error:', m.text().slice(0,200)); });
await page.goto('http://127.0.0.1:8793/?sessionId='+encodeURIComponent(SID), { waitUntil:'load' });
await page.waitForTimeout(20000);
const cap = await page.evaluate(() => window.__liteTamper).catch(()=>null);
mkdirSync('/home/justin/Dev/ms-argus-attack-bots/bots/results',{recursive:true});
const out = `/home/justin/Dev/ms-argus-attack-bots/bots/results/lite-mitm-tamper-${Date.now()}.json`;
writeFileSync(out, JSON.stringify({sid:SID, cap}, null, 2));
console.log('SID', SID);
console.log('encrypts', JSON.stringify(cap?.encrypts));
console.log('fetches', JSON.stringify(cap?.fetches));
console.log('errors', JSON.stringify(cap?.errors));
console.log('wrote', out);
await browser.close(); server.close();
