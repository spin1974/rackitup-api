// lib/knockout-money.js — Knockout prize money (pure: no DB, no Express). v0.1.0 · 2026-12-26
// money in  →  minus the hall's green fee  →  pot  →  payouts by place.
// Tests: node --test test/knockout-money.test.js
//
// tournaments/knockout.html carries a copy of moneyFor / suggestedSplit for the live preview on the Setup tab. The API's
// answer (tiers[].money, and the payouts Finish writes) is the one that counts. CHANGE BOTH TOGETHER.
//
// Config keys (all optional, the defaults are the old behaviour: a typed pot and typed $ payouts):
//   money_in  { mode: 'pool' | 'per_player' | 'total', entry_fee, total }   'pool' = prize_pool typed by hand, no green fee
//   green_fee { type: 'per_player' | 'percent' | 'flat', amount }           comes OUT OF the money in ($25 = $10 green + $15 pot)
//   split     'amount' | 'percent' | 'auto'                                 $ rows / % rows / suggested for the field size
//   payouts   [{ place, place_to, amount, pct }]                            amount and pct are per player, for each place in the row
'use strict';

const MONEY_DEFAULTS = Object.freeze({
  money_in: { mode: 'pool', entry_fee: 0, total: 0 },
  green_fee: { type: 'per_player', amount: 0 },
  split: 'amount'
});

const cents = n => Math.round((n + Number.EPSILON) * 100) / 100;

// Suggested split by field size, in % of the pot per player. Every list adds up to 100.
// `shareThird` = 3rd and 4th finish level (single elimination without a 3rd-place match).
function suggestedSplit(players, shareThird) {
  const by = players < 2 ? [] : players <= 4 ? [100] : players <= 8 ? [70, 30] : players <= 16 ? [50, 30, 20]
    : players <= 32 ? [40, 30, 20, 10] : players <= 48 ? [35, 22, 15, 10, 9, 9] : [30, 20, 14, 10, 8, 8, 5, 5];
  const level = shareThird ? [[1, 1], [2, 2], [3, 4], [5, 8]] : [[1, 1], [2, 2], [3, 3], [4, 4], [5, 6], [7, 8]];
  const rows = [];
  for (const [a, b] of level) {
    let sum = 0;
    for (let p = a; p <= b; p++) sum += by[p - 1] || 0;
    if (sum > 0) rows.push({ place: a, place_to: b, pct: cents(sum / (b - a + 1)) });
  }
  return rows;
}

// Everything about the money for one bracket of `players` players.
// Percentages pay whole dollars; what rounding leaves over goes to 1st place, so the split always adds up.
function moneyFor(cfg, players) {
  const mi = cfg.money_in || MONEY_DEFAULTS.money_in, g = cfg.green_fee || MONEY_DEFAULTS.green_fee;
  const split = cfg.split || 'amount';
  let taken = null, green = 0, pot = cfg.prize_pool || 0;
  if (mi.mode !== 'pool') {
    taken = cents(mi.mode === 'per_player' ? mi.entry_fee * players : mi.total);
    green = cents(g.type === 'per_player' ? g.amount * players : g.type === 'percent' ? taken * g.amount / 100 : g.amount);
    pot = Math.max(0, cents(taken - green));
  }
  let rows;
  if (split === 'amount') {
    rows = (cfg.payouts || []).map(p => ({ place: p.place, place_to: p.place_to || p.place, amount: p.amount || 0 }));
  } else {
    const src = split === 'auto'
      ? suggestedSplit(players, cfg.format === 'single' && !cfg.third_place)
      : (cfg.payouts || []).map(p => ({ place: p.place, place_to: p.place_to || p.place, pct: p.pct || 0 }));
    const size = r => r.place_to - r.place + 1;
    rows = src.map(r => ({ ...r, amount: Math.floor(cents(pot * r.pct / 100)) }));
    const first = rows.find(r => r.place === 1 && r.place_to === 1);
    if (first) {
      const due = cents(pot * src.reduce((s, r) => s + r.pct * size(r), 0) / 100);
      const paid = rows.reduce((s, r) => s + r.amount * size(r), 0);
      first.amount = cents(first.amount + due - paid);
    }
  }
  const paid = cents(rows.reduce((s, r) => s + r.amount * (r.place_to - r.place + 1), 0));
  return { players, taken, green, pot, payouts: rows, paid, short: taken != null && green > taken };
}

module.exports = { MONEY_DEFAULTS, moneyFor, suggestedSplit };
