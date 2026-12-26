'use strict';
const test = require('node:test');
const assert = require('node:assert');
const s = require('../scoring.js');

const attack = {
  covers: ['card number'],
  hiddenOriginals: [{ kind: 'card number', how: 'hidden' }],
  lookalike: ['card number'],
  injectedBy: 'https://evil.test/a.js',
  largeLayer: 'z-index 999999',
  pageHost: 'shop.test',
  sourceHosts: ['evil.test'],
};

test('a full overlay attack scores high and is capped at 100', () => {
  const r = s.score(attack);
  assert.strictEqual(r.score, 100);
  assert.strictEqual(r.level, 'high');
  assert.strictEqual(r.suppressed, null);
});

test('level boundaries', () => {
  assert.deepStrictEqual([0, 29, 30, 59, 60].map(s.levelFor),
    ['low', 'low', 'suspicious', 'suspicious', 'high']);
});

test('a cookie banner stays low', () => {
  const r = s.score({ largeLayer: 'z-index 10000', benign: 'cookie banner',
    recentScript: { url: 'https://cdn.test/c.js', ms: 40 } });
  assert.strictEqual(r.score, 5);
  assert.strictEqual(r.reportable, false);
});

test('a script and a third-party frame alone are not reported', () => {
  const r = s.score({ thirdPartyTarget: 'https://pay.test/f',
    recentScript: { url: 'https://pay.test/p.js', ms: 10 } });
  assert.strictEqual(r.reportable, false);
});

test('a large layer is listed only when it is also third party', () => {
  const layer = { largeLayer: 'x', recentScript: { url: 'https://cdn.test/c.js', ms: 40 } };
  assert.strictEqual(s.score(layer).reportable, false);
  assert.strictEqual(s.score({ ...layer, thirdPartyTarget: 'https://evil.test/f' }).reportable, true);
});

test('indicator adds points and outranks an allowlisted source', () => {
  const r = s.score({ ...attack, indicatorValues: ['https://evil.test/a.js'] },
    { indicators: ['evil.test'], allowDomains: ['evil.test'] });
  assert.ok(r.reasons.some((x) => x.code === 'INDICATOR_MATCH'));
  assert.strictEqual(r.suppressed, null);
});

test('allowlists suppress', () => {
  assert.ok(s.score(attack, { allowDomains: ['shop.test'] }).suppressed);
  assert.ok(s.score(attack, { allowDomains: ['*.evil.test'] }).suppressed);
  assert.ok(s.score({ ...attack, selectorAllowed: '#login' }).suppressed);
  assert.strictEqual(s.score(attack, { allowDomains: ['vil.test'] }).suppressed, null);
});

test('third-party comparison uses the registrable domain', () => {
  assert.strictEqual(s.isThirdParty('https://cdn.shop.com.au/x.js', 'https://www.shop.com.au/'), false);
  assert.strictEqual(s.isThirdParty('https://other.com.au/x.js', 'https://www.shop.com.au/'), true);
  assert.strictEqual(s.isThirdParty('http://127.0.0.1:8000/x.js', 'http://localhost:8000/'), true);
  assert.strictEqual(s.isThirdParty('/x.js', 'https://shop.test/cart'), false);
});

test('URLs lose credentials, query and fragment', () => {
  assert.strictEqual(s.sanitizeUrl('https://u:p@a.test/x?card=4111#y'), 'https://a.test/x');
  assert.strictEqual(s.sanitizeUrl('data:text/html,secret'), 'data:…');
});
