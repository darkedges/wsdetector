/*
 * Loads the real extension into a throwaway headless Chrome over the DevTools
 * pipe and checks each demo page. The temporary copy is granted the demo hosts
 * up front, because a permission prompt cannot be clicked headlessly.
 *
 *   node test/e2e.js            (set CHROME_PATH if Chrome is elsewhere)
 */
'use strict';
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { start } = require('./serve.js');

const ROOT = path.join(__dirname, '..');
const PORT = 8765;
const CHROME = process.env.CHROME_PATH || {
  win32: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  darwin: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
}[process.platform] || 'google-chrome';
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function connect(child) {
  const waiting = new Map();
  let buffer = '';
  let id = 0;
  child.stdio[4].setEncoding('utf8').on('data', (chunk) => {
    const parts = (buffer + chunk).split('\0');
    buffer = parts.pop();
    for (const message of parts.map((p) => JSON.parse(p))) {
      const request = waiting.get(message.id);
      if (!request) continue;
      waiting.delete(message.id);
      if (message.error) request.reject(new Error(message.error.message));
      else request.resolve(message.result);
    }
  });
  return (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    waiting.set(++id, { resolve, reject });
    child.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
  });
}

async function main() {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'wsd-e2e-'));
  const extension = path.join(temp, 'extension');
  fs.mkdirSync(extension);
  for (const file of fs.readdirSync(ROOT).filter((f) => /\.(js|json|html|css)$/.test(f))) {
    fs.copyFileSync(path.join(ROOT, file), path.join(extension, file));
  }
  const manifest = JSON.parse(fs.readFileSync(path.join(extension, 'manifest.json')));
  manifest.host_permissions = ['http://localhost/*', 'http://127.0.0.1/*'];
  fs.writeFileSync(path.join(extension, 'manifest.json'), JSON.stringify(manifest));

  const servers = await start(PORT);
  const chrome = spawn(CHROME, [
    '--headless=new', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging',
    `--user-data-dir=${path.join(temp, 'profile')}`, '--no-first-run',
    '--window-size=1280,900', 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });

  try {
    const send = connect(chrome);
    const { id } = await send('Extensions.loadUnpacked', { path: extension });
    await sleep(1500);

    async function open(url) {
      const { targetId } = await send('Target.createTarget', { url });
      const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
      const evaluate = async (expression) => {
        const out = await send('Runtime.evaluate',
          { expression, awaitPromise: true, returnByValue: true }, sessionId);
        if (out.exceptionDetails) {
          throw new Error(out.exceptionDetails.exception?.description || out.exceptionDetails.text);
        }
        return out.result.value;
      };
      return { targetId, sessionId, evaluate };
    }

    const ext = await open(`chrome-extension://${id}/options.html`);
    await sleep(500);

    const tabFor = (page) => ext.evaluate(
      `chrome.tabs.query({}).then(t => t.find(x => x.url && x.url.endsWith('/${page}')).id)`);
    const report = (tabId) => ext.evaluate(
      `chrome.tabs.sendMessage(${tabId}, {type:'getReport'}).then(r => r.report)`);

    async function visit(page) {
      const view = await open(`http://localhost:${PORT}/${page}`);
      await send('Target.activateTarget', { targetId: view.targetId });
      await sleep(2000);
      const tabId = await tabFor(page);
      const result = await report(tabId);
      console.log(`${page}: score ${result.score} (${result.level}), ` +
        result.events.map((e) => `${e.selector} [${e.reasons.map((r) => r.code).join(' ')}]`).join('; '));
      return { view, tabId, result };
    }

    const attack = await visit('attack.html');
    assert.strictEqual(attack.result.level, 'high');
    const codes = attack.result.events[0].reasons.map((r) => r.code);
    for (const code of ['COVERS_SENSITIVE_FIELD', 'ORIGINAL_FIELD_HIDDEN', 'LOOKALIKE_INPUTS', 'FOLLOWS_SCRIPT']) {
      assert.ok(codes.includes(code), 'missing ' + code);
    }
    assert.match(JSON.stringify(attack.result.events[0].sources), /127\.0\.0\.1:8765\/overlay\.js/);
    assert.doesNotMatch(JSON.stringify(attack.result), /abc123/, 'query string leaked into report');

    const badge = await ext.evaluate(`chrome.action.getBadgeText({tabId: ${attack.tabId}})`);
    assert.strictEqual(badge, '!!');
    const drawn = await ext.evaluate(
      `chrome.tabs.sendMessage(${attack.tabId}, {type:'highlight', on:true}).then(r => r.drawn)`);
    assert.strictEqual(drawn, 1);

    const popup = await open(`chrome-extension://${id}/popup.html?tab=${attack.tabId}`);
    let status = '';
    const opened = Date.now();
    while (Date.now() - opened < 10000 && status !== 'Likely rogue overlay') {
      await sleep(200);
      status = await popup.evaluate(`document.getElementById('status')?.textContent`);
    }
    console.log(`popup: "${status}" after ${Date.now() - opened} ms`);
    assert.strictEqual(status, 'Likely rogue overlay');
    // The test copy is pre-granted, so check the pattern the button would request.
    assert.strictEqual(await popup.evaluate('webOrigin()'), 'http://localhost/*');
    // Capture what the button writes instead of touching the real clipboard.
    const copied = await popup.evaluate(`(async () => {
      let text = '';
      navigator.clipboard.writeText = async (value) => { text = value; };
      document.getElementById('copy').click();
      return text;
    })()`);
    assert.match(copied, new RegExp('detector v' + manifest.version.replace(/\\./g, '\\.')));
    assert.match(copied, /attack\.html · score 100 \(high\)[\s\S]*COVERS_SENSITIVE_FIELD[\s\S]*overlay\.js/);
    if (process.env.SCREENSHOT) {
      await send('Emulation.setDeviceMetricsOverride',
        { width: 380, height: 640, deviceScaleFactor: 1, mobile: false }, popup.sessionId);
      const { data } = await send('Page.captureScreenshot', {}, popup.sessionId);
      fs.writeFileSync(process.env.SCREENSHOT, Buffer.from(data, 'base64'));
    }

    assert.strictEqual((await visit('cookie.html')).result.level, 'low');
    assert.strictEqual((await visit('tooltip.html')).result.level, 'low');

    const modal = await visit('modal.html');
    assert.strictEqual(modal.result.level, 'suspicious');
    await ext.evaluate(`chrome.storage.local.set({allowSelectors: ['#signin']})`);
    await sleep(300);
    const allowed = await report(modal.tabId);
    assert.strictEqual(allowed.score, 0);
    assert.ok(allowed.events.every((e) => e.suppressed));

    await ext.evaluate(`chrome.storage.local.set({allowSelectors: []})`);
    for (const variant of ['frame', 'shadow', 'latestyle']) {
      const { result } = await visit(`attack.html?variant=${variant}`);
      assert.strictEqual(result.level, 'high', variant);
    }

    const login = await visit('login.html');
    assert.strictEqual(login.result.level, 'high');
    assert.match(JSON.stringify(login.result.events[0].reasons), /username/);

    const hosted = await visit('hosted.html');
    assert.deepStrictEqual(hosted.result.events, [], 'ordinary hosted checkout was flagged');

    assert.strictEqual((await visit('drawer.html')).result.level, 'low');

    assert.deepStrictEqual((await visit('spinner.html')).result.events, [], 'brief spinner was flagged');
    const stuck = await visit('spinner.html?stay');
    await sleep(5000);
    assert.strictEqual((await report(stuck.tabId)).level, 'suspicious', 'lasting cover was missed');
    await stuck.view.evaluate(`document.querySelector('.loading-mask').remove()`);
    await sleep(500);
    const cleared = await report(stuck.tabId);
    assert.strictEqual(cleared.score, 0, 'departed mask still counted');
    assert.ok(cleared.events[0].suppressed, 'departed mask should stay in the log');

    assert.deepStrictEqual((await visit('spinner.html?swap')).result.events, [], 're-render was flagged');
    const reused = await visit('spinner.html?reuse');
    await sleep(6000);
    assert.deepStrictEqual((await report(reused.tabId)).events, [], 'reused mask was flagged');

    assert.deepStrictEqual((await visit('header.html')).result.events, [], 'header or carousel was flagged');

    assert.deepStrictEqual((await visit('steps.html')).result.events, [], 'step change was flagged');

    assert.deepStrictEqual((await visit('badge.html')).result.events, [], 'corner badge was flagged');

    // Scan now: no detector at page load, injected afterwards.
    await ext.evaluate('chrome.scripting.unregisterContentScripts()');
    const late = await open(`http://localhost:${PORT}/attack.html?late`);
    await sleep(2000);
    const lateTab = await tabFor('attack.html?late');
    await ext.evaluate(`chrome.scripting.executeScript(
      {target: {tabId: ${lateTab}}, files: ['scoring.js', 'content.js']}).then(() => true)`);
    await sleep(500);
    const scanned = await report(lateTab);
    console.log(`scan now: score ${scanned.score} (${scanned.level}), ${scanned.mode}`);
    assert.notStrictEqual(scanned.level, 'low');

    console.log('All end-to-end checks passed.');
  } finally {
    const exited = new Promise((resolve) => chrome.once('exit', resolve));
    chrome.kill();
    await exited;
    servers.forEach((s) => s.close());
    fs.rmSync(temp, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
