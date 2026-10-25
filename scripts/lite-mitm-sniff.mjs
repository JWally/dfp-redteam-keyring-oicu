#!/usr/bin/env node
/**
 * lite-mitm-sniff.mjs — capture the cleartext JSON that dev-jw's /o/lite.js
 * encrypts, before it is sealed to the server's ECDH key.
 *
 * Serves a page on http://127.0.0.1 (a secure context) that loads the real
 * first-party lite.js from https://dev-jw.keyring.example/o/lite.js. Hooks
 * SubtleCrypto.prototype.encrypt in the page realm. No modification.
 */
import { chromium } from 'playwright';
import { createServer } from 'node:http';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';

const SID = `mitm-sniff-${Date.now()}-${Math.random().toString(36).slice(2,8)}`;
const html = readFileSync('/tmp/opencode/mitm/index.html','utf8').replace('__SID__', SID);
const server = createServer((req,res)=>{ res.writeHead(200,{'content-type':'text/html'}); res.end(html); });
await new Promise(r=>server.listen(8792,'127.0.0.1',r));

const INIT = `(() => {
  const SC = window.SubtleCrypto && SubtleCrypto.prototype;
  const top = window.top;
  top.__liteMitm = top.__liteMitm || { encrypts: [], signs: [], fetches: [] };
  if (!SC || window.__liteHooked) return; window.__liteHooked = true;
  const realEncrypt = SC.encrypt, realSign = SC.sign;
  SC.encrypt = function(algo, key, data) {
    try {
      if (algo && algo.name === 'AES-GCM' && data && typeof data.byteLength === 'number') {
        const bytes = new Uint8Array(data);
        let txt = ''; try { txt = new TextDecoder().decode(bytes); } catch(e) {}
        top.__liteMitm.encrypts.push({ ts: Date.now(), size: bytes.length, text: txt, b64: btoa(String.fromCharCode(...bytes)) });
      }
    } catch(e) { top.__liteMitm.encrypts.push({err:String(e)}); }
    return realEncrypt.call(this, algo, key, data);
  };
  SC.sign = function(algo, key, data) {
    try {
      const bytes = new Uint8Array(data);
      top.__liteMitm.signs.push({ ts: Date.now(), size: bytes.length, b64: btoa(String.fromCharCode(...bytes)) });
    } catch(e) {}
    return realSign.call(this, algo, key, data);
  };
  const rf = window.fetch;
  window.fetch = function(input, init) {
    try {
      const u = typeof input === 'string' ? input : input && input.url;
      if (u && /fp-web|\\/v1\\/tracker/.test(u)) {
        let body = null;
        if (init && init.body && typeof init.body.entries === 'function') {
          body = {}; for (const [k,v] of init.body.entries()) body[k] = v instanceof Blob ? ('Blob(' + v.size + ')') : String(v);
        }
        top.__liteMitm.fetches.push({ ts: Date.now(), url: u, method: init && init.method, headers: init && init.headers, body });
      }
    } catch(e) {}
    return rf.call(this, input, init);
  };
})();`;

const browser = await chromium.launch({ headless: true });
const ctx = await browser.newContext();
await ctx.addInitScript({ content: INIT });
const page = await ctx.newPage();
page.on('console', m => { if (m.type()==='error') console.log('console.error:', m.text().slice(0,200)); });
page.on('response', r => { if (/fp-web|\/v1\/tracker/.test(r.url())) console.log('RESP', r.status(), r.url().slice(0,100)); });
await page.goto('http://127.0.0.1:8792/?sessionId='+encodeURIComponent(SID), { waitUntil:'load' });
await page.waitForTimeout(20000);
const cap = await page.evaluate(() => window.__liteMitm).catch(()=>null);
mkdirSync('/home/justin/Dev/ms-argus-attack-bots/bots/results',{recursive:true});
const out = `/home/justin/Dev/ms-argus-attack-bots/bots/results/lite-mitm-sniff-${Date.now()}.json`;
writeFileSync(out, JSON.stringify({sid:SID, cap}, null, 2));
console.log('SID', SID);
console.log('encrypts', cap?.encrypts?.length, 'signs', cap?.signs?.length, 'fetches', cap?.fetches?.length);
for (const e of cap?.encrypts || []) {
  console.log('--- encrypt', e.size, 'bytes');
  try { const j = JSON.parse(e.text); console.log('keys:', Object.keys(j).join(', ')); console.log(JSON.stringify(j,null,1).slice(0,2500)); }
  catch(err) { console.log('not JSON:', (e.text||'').slice(0,200)); }
}
console.log('wrote', out);
await browser.close(); server.close();
