import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyze, inspectHost, hasUserInfo, editDistance, segments, hostnameOf } from '../src/analyze.js';

test('edit distance', () => {
  assert.equal(editDistance('paypal', 'paypa1'), 1);
  assert.equal(editDistance('amazon', 'amazon'), 0);
  assert.equal(editDistance('kitten', 'sitting'), 3);
});

test('parcel-fee scam is rated high', () => {
  const r = analyze(
    'DHL: Your parcel could not be delivered. Pay the 1.99 EUR customs fee within 24 hours: http://dhl-paket.top/track',
  );
  assert.equal(r.level, 'high');
  for (const c of ['authority', 'payment', 'urgency', 'link']) {
    assert.ok(r.categories.includes(c), `expected category ${c}`);
  }
});

test('German bank phishing is detected', () => {
  const r = analyze(
    'Sparkasse Sicherheitsabteilung: Ihr Konto wurde gesperrt. Bitte bestätigen Sie umgehend Ihre Zugangsdaten und TAN.',
  );
  assert.equal(r.level, 'high');
  assert.ok(r.categories.includes('credentials'));
  assert.ok(r.categories.includes('threat'));
  assert.ok(r.categories.includes('urgency'));
});

test('"Hi Mum" family scam is detected', () => {
  const r = analyze("Hi Mum, my phone is broken, this is my new number. Please don't tell Dad, it's urgent.");
  assert.ok(r.categories.includes('secrecy'));
  assert.ok(r.categories.includes('urgency'));
  assert.notEqual(r.level, 'low');
});

test('ordinary message stays low', () => {
  const r = analyze('Hi, the seminar on Thursday moves to room US-C 109. See you there!');
  assert.equal(r.level, 'low');
  assert.equal(r.signals.length, 0);
});

test('"fine" in everyday speech is not a threat', () => {
  const r = analyze("I'm fine, thanks! The weather is fine too.");
  assert.ok(!r.categories.includes('threat'));
});

test('score counts each category once', () => {
  const once = analyze('urgent');
  const many = analyze('urgent urgent urgent immediately');
  assert.equal(once.score, many.score);
});

test('disabled categories are ignored', () => {
  const r = analyze('Send me your password immediately', { disabledCategories: ['credentials'] });
  assert.ok(!r.categories.includes('credentials'));
  assert.ok(r.categories.includes('urgency'));
});

test('look-alike and deceptive hosts', () => {
  assert.match(inspectHost('paypa1.com').join(' '), /similar to "paypal\.com"/);
  assert.match(inspectHost('paypal.com.secure-login.net').join(' '), /belongs to "secure-login\.net"/);
  assert.match(inspectHost('192.168.10.4').join(' '), /IP address/);
  assert.match(inspectHost('xn--pypal-4ve.com').join(' '), /punycode/);
  assert.match(inspectHost('bit.ly').join(' '), /shortener/);
});

test('official and unrelated hosts produce no link signal', () => {
  assert.deepEqual(inspectHost('www.paypal.com'), []);
  assert.deepEqual(inspectHost('uni-siegen.de'), []);
  assert.deepEqual(inspectHost('shipping-update.com'), []);
});

test('"@" trick hides the real destination', () => {
  const r = analyze('Bitte bestätigen: https://www.sparkasse.de@login-check.example/konto');
  assert.ok(r.categories.includes('link'));
  assert.ok(r.signals.some((s) => /really opens "login-check\.example"/.test(s.reason)));
  assert.equal(hasUserInfo('https://www.sparkasse.de/konto'), false);
  assert.equal(hasUserInfo('www.sparkasse.de@evil.example'), true);
});

test('hostname parsing accepts bare www links', () => {
  assert.equal(hostnameOf('www.Example.org/path'), 'www.example.org');
  assert.equal(hostnameOf('https://dhl.de/x'), 'dhl.de');
});

test('segments cover the full text and merge overlaps', () => {
  const text = 'urgent: send your password';
  const { signals } = analyze(text);
  const segs = segments(text, signals);
  assert.equal(segs.map((s) => s.text).join(''), text);
  assert.ok(segs.some((s) => s.categories.includes('credentials')));
});
