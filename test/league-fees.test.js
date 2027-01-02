// node --test test/league-fees.test.js
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFees, buildCharges, playerAccount, behind, seasonTotals, nightRow } = require('../lib/league-fees');

// The hall's own numbers: $10 green + $15 prize a night, $10 admin on night 1.
const fees = { enabled: true, green_fee_cents: 1000, prize_cents: 1500, admin_fee_cents: 1000, pro_bono_player_ids: [3] };
const nights = [1, 2, 3].map(n => ({ id: n * 10, night_number: n, night_date: `2027-02-0${n}` }));
// Teams 1, 2, 3. Team 3 has a bye on night 1, team 2 on night 2, team 1 on night 3.
const m = (n, h, a) => ({ league_night_id: n * 10, home_team_id: h, away_team_id: a, is_bye: a === null });
const matchups = [m(1, 1, 2), m(1, 3, null), m(2, 1, 3), m(2, 2, null), m(3, 2, 3), m(3, 1, null)];
const s = (player_id, team_id, from_date = null, to_date = null) => ({ player_id, team_id, from_date, to_date });
const pay = (amount_cents, league_night_id = null, more = {}) => ({ entry_type: 'payment', amount_cents, league_night_id, voided_at: null, ...more });
const charge = (stints, f = fees) => buildCharges(f, nights, matchups, stints);
const short = list => list.map(c => `${c.kind[0]}${c.night_number}:${c.amount}`).join(' ');

test('night 1 is $35, later nights $25, byes are free', () => {
  assert.equal(short(charge([s(1, 1)]).get(1)), 'a1:1000 n1:2500 n2:2500');
});
test('a team with a bye on night 1 pays the admin fee on its first night of play', () => {
  const c = charge([s(2, 3)]).get(2);
  assert.equal(short(c), 'a2:1000 n2:2500 n3:2500');
  assert.equal(nightRow(c, [], 20, '2027-02-02').quick_cents, 3500); // so the Paid button includes it
  assert.equal(playerAccount(c, [], '2027-02-01').balance_cents, 0);  // and nothing is owed for the bye
  assert.equal(short(charge([s(2, 3, '2027-02-02')]).get(2)), 'n2:2500 n3:2500'); // joined after night 1: none
});
test('pro bono pays nothing and the hall puts in the prize portion', () => {
  const c = charge([s(3, 1)]).get(3);
  assert.equal(short(c), 'n1:0 n2:0');
  assert.deepEqual(c.map(x => x.hall_prize), [1500, 1500]);
});
test('joining, leaving and changing places: one person is billed for the spot each night', () => {
  const c = charge([s(1, 1, null, '2027-02-02'), s(4, 1, '2027-02-02'), s(5, 1, null, '2027-02-02'), s(5, 3, '2027-02-02')]);
  assert.equal(short(c.get(1)), 'a1:1000 n1:2500');
  assert.equal(short(c.get(4)), 'n2:2500');                 // joined after night 1: no admin fee
  assert.equal(short(c.get(5)), 'a1:1000 n1:2500 n2:2500 n3:2500'); // moved team 1 -> 3
  // listed on both teams the same night: still one charge
  assert.equal(short(charge([s(6, 1), s(6, 3)]).get(6)), 'a1:1000 n1:2500 n2:2500 n3:2500');
});
test('balance: due to date, refunds, voids and money paid ahead', () => {
  const c = charge([s(1, 1)]).get(1);
  assert.equal(playerAccount(c, [], '2027-01-31').balance_cents, 0);
  assert.equal(playerAccount(c, [], '2027-02-01').balance_cents, 3500);
  const e = [pay(3500), pay(2500), pay(9900, null, { voided_at: 'x' }), { ...pay(500), entry_type: 'refund' }];
  const a = playerAccount(c, e, '2027-02-01');
  assert.deepEqual([a.paid_cents, a.balance_cents, a.season_cents, a.season_left_cents, a.paid_through], [5500, -2000, 6000, 500, 1]);
});
test('a payment settles admin first, then the oldest night, split green : prize', () => {
  const c = charge([s(1, 1)]).get(1);
  const a = playerAccount(c, [pay(2000)], '2027-02-01');
  assert.deepEqual([a.collected, a.paid_through], [{ green: 400, prize: 600, admin: 1000 }, null]);
  assert.deepEqual(playerAccount(c, [pay(7000)], '2027-02-01').extra_cents, 1000);
});
test('season totals add up', () => {
  const st = [s(1, 1), s(2, 3), s(3, 1)], c = charge(st);
  const acc = new Map([...c].map(([p, l]) => [p, playerAccount(l, p === 1 ? [pay(3500)] : [], '2027-02-02')]));
  const t = seasonTotals(c, acc);
  assert.deepEqual([t.to_collect_cents, t.collected_cents, t.owing_cents], [12000, 3500, 2500 + 3500]);
  assert.deepEqual(t.prize, { season_cents: 9000, collected_cents: 1500, hall_cents: 3000 });
  assert.equal(t.green.season_cents + t.admin.season_cents + t.prize.season_cents - t.prize.hall_cents, t.to_collect_cents);
});
test('the one-tap amount: what is left of tonight, never more than they owe', () => {
  const c = charge([s(1, 1)]).get(1);
  const q = (e, n, d) => { const r = nightRow(c, e, n, d); return [r.quick_cents, r.balance_cents, r.status]; };
  assert.deepEqual(q([], 10, '2027-02-01'), [3500, 3500, 'owing']);
  assert.deepEqual(q([pay(1000, 10)], 10, '2027-02-01'), [2500, 2500, 'partial']);
  assert.deepEqual(q([], 20, '2027-02-02'), [2500, 6000, 'owing']);              // owes last week too
  assert.deepEqual(q([pay(2500, 20)], 20, '2027-02-02'), [0, 3500, 'partial']);   // tonight done, last week still owed
  assert.deepEqual(q([pay(5000, 10)], 20, '2027-02-02'), [1000, 1000, 'owing']);  // paid part of tonight last week
  assert.deepEqual(q([pay(6000, 10)], 10, '2027-02-01'), [0, -2500, 'ahead']);
});
test('paid past the whole season shows below zero', () => {
  const c = charge([s(1, 1)]).get(1); // $60 for the season
  assert.equal(nightRow(c, [pay(6500)], 10, '2027-02-01').season_left_cents, -500);
});
test('behind: nights before today only, oldest settled first', () => {
  const c = charge([s(1, 1)]).get(1); // $35 on Feb 1, $25 on Feb 2
  const b = (e, d) => { const r = behind(c, e, d); return [r.behind_cents, r.weeks_behind, r.behind_since]; };
  assert.deepEqual(b([], '2027-02-01'), [0, 0, null]);                         // tonight isn't late yet
  assert.deepEqual(b([], '2027-02-02'), [3500, 1, '2027-02-01']);              // admin + fee on one night is one week
  assert.deepEqual(b([], '2027-03-01'), [6000, 2, '2027-02-01']);
  assert.deepEqual(b([pay(4000)], '2027-03-01'), [2000, 1, '2027-02-02']);     // part paid still counts
  assert.deepEqual(b([pay(9000)], '2027-03-01'), [0, 0, null]);
  assert.deepEqual(b([pay(3500), { ...pay(500), entry_type: 'refund' }], '2027-02-02'), [500, 1, '2027-02-01']);
  assert.deepEqual(behind(charge([s(3, 1)]).get(3), [], '2027-03-01').weeks_behind, 0); // pro bono
});
test('settings: junk reads as off and zero', () => {
  assert.deepEqual(readFees({ fees: { enabled: 'yes', green_fee_cents: -5, prize_cents: 1.5, pro_bono_player_ids: [1, 1, 'x'] } }),
    { enabled: false, green_fee_cents: 0, prize_cents: 0, admin_fee_cents: 0, pro_bono_player_ids: [1] });
  assert.equal(readFees(null).enabled, false);
});
