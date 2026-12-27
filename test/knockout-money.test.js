// node --test test/knockout-money.test.js
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { moneyFor, suggestedSplit } = require('../lib/knockout-money');
const cfg = o => ({ format: 'double', prize_pool: 0, payouts: [], ...o });
const per = (entry_fee, type, amount, o) => cfg({ money_in: { mode: 'per_player', entry_fee, total: 0 }, green_fee: { type, amount }, split: 'auto', ...o });
const pays = m => m.payouts.map(p => [p.place, p.place_to, p.amount]);

test('old events (no money keys): typed pot and $ rows, unchanged', () => {
  const m = moneyFor(cfg({ prize_pool: 100, payouts: [{ place: 1, place_to: 1, amount: 60 }, { place: 3, place_to: 4, amount: 5 }] }), 9);
  assert.deepEqual([m.taken, m.green, m.pot, m.paid], [null, 0, 100, 70]);
  assert.deepEqual(pays(m), [[1, 1, 60], [3, 4, 5]]);
});
test('the three green fees', () => {
  const g = (t, a) => { const m = moneyFor(per(25, t, a), 12); return [m.taken, m.green, m.pot]; };
  assert.deepEqual(g('per_player', 10), [300, 120, 180]);
  assert.deepEqual(g('percent', 20), [300, 60, 240]);
  assert.deepEqual(g('flat', 50), [300, 50, 250]);
});
test('total taken (mixed entry fees)', () => {
  const m = moneyFor(cfg({ money_in: { mode: 'total', entry_fee: 0, total: 265 }, green_fee: { type: 'per_player', amount: 5 }, split: 'auto' }), 11);
  assert.deepEqual([m.taken, m.green, m.pot], [265, 55, 210]);
  assert.deepEqual(pays(m), [[1, 1, 105], [2, 2, 63], [3, 3, 42]]);
});
test('green fee bigger than the take: pot 0, flagged', () => {
  const m = moneyFor(per(5, 'flat', 100), 8);
  assert.deepEqual([m.pot, m.paid, m.short], [0, 0, true]);
});
test('suggested split: adds up to 100, falls place by place, for every field size', () => {
  for (const third of [false, true]) for (let n = 2; n <= 200; n++) {
    const r = suggestedSplit(n, third);
    assert.equal(Math.round(r.reduce((s, x) => s + x.pct * (x.place_to - x.place + 1), 0) * 100) / 100, 100, `n=${n}`);
    for (let i = 1; i < r.length; i++) { assert.ok(r[i].pct < r[i - 1].pct, `n=${n}`); assert.equal(r[i].place, r[i - 1].place_to + 1); }
    assert.ok(r[r.length - 1].place_to <= n, `n=${n}`);
  }
  assert.deepEqual(suggestedSplit(1), []);
});
test('percent splits pay out exactly the pot, whole dollars below 1st', () => {
  for (const format of ['double', 'single']) for (let n = 2; n <= 80; n++) for (const fee of [5, 7.5, 20, 33]) for (const [t, a] of [['per_player', 2], ['percent', 13], ['flat', 9]]) {
    const m = moneyFor(per(fee, t, a, { format }), n);
    assert.equal(m.paid, m.pot, `n=${n} fee=${fee} ${t}`);
    m.payouts.slice(1).forEach(p => assert.ok(Number.isInteger(p.amount)));
    for (let i = 1; i < m.payouts.length; i++) assert.ok(m.payouts[i].amount <= m.payouts[i - 1].amount);
  }
});
test('own percentages', () => {
  const m = moneyFor(per(20, 'flat', 0, { split: 'percent', payouts: [{ place: 1, place_to: 1, pct: 60 }, { place: 2, place_to: 2, pct: 25 }] }), 9);
  assert.deepEqual(pays(m), [[1, 1, 108], [2, 2, 45]]);
  assert.equal(m.paid, 153);
});
