// lib/knockout-bracket.js — Knockout (single / double elimination) bracket engine.
// v0.1.0 · buildStamp 2026-11-29
//
// PURE: no database, no Express. The API loads a tier's match rows, turns them into the `state`
// shape below, calls these functions, and writes back the matches listed in the returned `changed`
// array. Keeping the bracket rules here means they can be tested for every field size without a DB
// (see test/knockout-bracket.test.js) — the lesson from Round Robin's odd/bye path, which sat
// unexercised for three months.
//
// ── Shape ───────────────────────────────────────────────────────────────────────
// state = { format: 'single'|'double', trueDouble, thirdPlace, size, rounds, matches: { [code]: match } }
// match = {
//   code      'W1-3' | 'L2-1' | 'F1' | 'F2' | 'P1'
//   bracket   'W' winners side · 'L' one-loss side · 'F' final ('if' match = F2) · 'P' 3rd-place (single only)
//   round, position
//   slots     [slot, slot]   slot = { player_id: int|null, bye: bool, from: {code, outcome:'winner'|'loser'}|null }
//   winner_to {code, slot}|null     loser_to {code, slot}|null
//   status    'pending' (waiting for players) | 'ready' | 'playing' | 'done' | 'void' (F2 not needed)
//   is_bye    true when the engine settled it because a slot can never be filled
//   winner_slot 0|1|null, winner_id, loser_id, games [g0, g1]|null
// }
// A bye is a slot that will never hold a player. Byes only start in winners round 1 (seeds beyond the
// field size); the engine passes them along — a W1 bye "loser" becomes a bye slot on the one-loss side.
//
// ── Draw ────────────────────────────────────────────────────────────────────────
// `entrants` is the player ids in draw order: index 0 = draw position 1. The API shuffles them
// (randomDrawOrder) — who plays whom is always random. Positions are placed with the standard seed
// layout, so the empty spots (byes) are spread evenly and two byes never meet in round 1.
'use strict';

const crypto = require('crypto');

const nextPow2 = n => { let s = 1; while (s < n) s *= 2; return s; };
const log2 = n => Math.round(Math.log2(n));

// Standard seed layout: seedOrder(8) = [1,8,4,5,2,7,3,6] → round-1 pairs 1v8, 4v5, 2v7, 3v6.
function seedOrder(size) {
  let order = [1];
  while (order.length < size) {
    const m = order.length * 2 + 1;
    const next = [];
    for (const s of order) next.push(s, m - s);
    order = next;
  }
  return order;
}

// Fisher–Yates with a crypto RNG (server side). `rng(n)` → int in [0, n) can be injected for tests.
function randomDrawOrder(ids, rng = n => crypto.randomInt(n)) {
  const a = ids.slice();
  for (let i = a.length - 1; i > 0; i--) {
    const j = rng(i + 1);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

const emptySlot = () => ({ player_id: null, bye: false, from: null });

function newMatch(code, bracket, round, position) {
  return {
    code, bracket, round, position,
    slots: [emptySlot(), emptySlot()],
    winner_to: null, loser_to: null,
    status: 'pending', is_bye: false,
    winner_slot: null, winner_id: null, loser_id: null, games: null
  };
}

function link(matches, fromCode, outcome, toCode, toSlot) {
  matches[fromCode][outcome === 'winner' ? 'winner_to' : 'loser_to'] = { code: toCode, slot: toSlot };
  matches[toCode].slots[toSlot].from = { code: fromCode, outcome };
}

// Order in which the losers of winners round m+1 drop into one-loss round 2m.
// A fixed "reverse, then swap halves" pattern fails: the two moves cancel out on the second drop
// (found by the 12-player test — a drop-in could meet the player they had just beaten). Instead we
// look at which winners-side matches could have sent a player to each one-loss spot, and pick the
// drop order that keeps a drop-in away from anyone they could have beaten — most recent round first.
const DROP_CANDIDATES = [
  (i, c) => c + 1 - i,                            // reversed
  (i, c) => ((i - 1 + c / 2) % c) + 1,            // halves swapped
  (i, c) => c + 1 - (((i - 1 + c / 2) % c) + 1),  // halves swapped, then reversed
  (i) => i                                        // straight
];

// W matches (as {round, position}) in the subtree under W{r}-{j}, rounds < r.
function wSubtree(r, j) {
  const out = [];
  for (let q = 1; q < r; q++) {
    const span = 2 ** (r - q);
    for (let p = (j - 1) * span + 1; p <= j * span; p++) out.push(`W${q}-${p}`);
  }
  return out;
}

// Winners-side matches whose loser could arrive in this one-loss match (follows the links back).
function lossOrigins(matches, code, memo = {}) {
  if (memo[code]) return memo[code];
  const set = new Set();
  for (const s of matches[code].slots) {
    if (!s.from) continue;
    if (s.from.outcome === 'loser') set.add(s.from.code);
    else for (const c of lossOrigins(matches, s.from.code, memo)) set.add(c);
  }
  memo[code] = set;
  return set;
}

function chooseDropOrder(matches, m, c) {
  if (c === 1) return () => 1;
  let best = null, bestCost = Infinity;
  for (const perm of DROP_CANDIDATES) {
    let cost = 0;
    for (let i = 1; i <= c; i++) {
      const origins = lossOrigins(matches, `L${2 * m - 1}-${i}`);
      for (const w of wSubtree(m + 1, perm(i, c))) {
        if (origins.has(w)) cost += 1000 ** Number(w.slice(1, w.indexOf('-')));   // recent rounds weigh most
      }
    }
    if (cost < bestCost) { bestCost = cost; best = perm; }
  }
  return i => best(i, c);
}

/**
 * Build a full bracket.
 * @param {object} o
 * @param {number[]} o.entrants   player ids in draw order (min 2)
 * @param {'single'|'double'} o.format
 * @param {boolean} [o.trueDouble=true]  double only: the 'if' match (F2) when the one-loss side wins F1
 * @param {boolean} [o.thirdPlace=false] single only: 3rd-place match between the semi-final losers
 */
function buildBracket({ entrants, format, trueDouble = true, thirdPlace = false }) {
  if (!Array.isArray(entrants) || entrants.length < 2) throw new Error('A knockout needs at least 2 players');
  if (new Set(entrants).size !== entrants.length) throw new Error('A player is in the draw twice');
  if (format !== 'single' && format !== 'double') throw new Error('format must be single or double');

  const n = entrants.length;
  const size = nextPow2(n);
  const k = log2(size);                    // winners-side rounds
  const matches = {};

  // Winners side
  for (let r = 1; r <= k; r++) {
    const count = size / 2 ** r;
    for (let i = 1; i <= count; i++) matches[`W${r}-${i}`] = newMatch(`W${r}-${i}`, 'W', r, i);
  }
  const order = seedOrder(size);
  for (let i = 1; i <= size / 2; i++) {
    const m = matches[`W1-${i}`];
    [order[2 * i - 2], order[2 * i - 1]].forEach((seed, s) => {
      if (seed <= n) m.slots[s].player_id = entrants[seed - 1];
      else m.slots[s].bye = true;
    });
  }
  for (let r = 1; r < k; r++) {
    const count = size / 2 ** r;
    for (let i = 1; i <= count; i++) link(matches, `W${r}-${i}`, 'winner', `W${r + 1}-${Math.ceil(i / 2)}`, (i - 1) % 2);
  }

  if (format === 'single') {
    if (thirdPlace && k >= 2) {
      matches.P1 = newMatch('P1', 'P', 1, 1);
      link(matches, `W${k - 1}-1`, 'loser', 'P1', 0);
      link(matches, `W${k - 1}-2`, 'loser', 'P1', 1);
    }
  } else {
    // One-loss side: 2(k-1) rounds. Odd rounds pair survivors; even rounds take winners-side drop-ins.
    matches.F1 = newMatch('F1', 'F', 1, 1);
    if (trueDouble) { matches.F2 = newMatch('F2', 'F', 2, 1); }
    link(matches, `W${k}-1`, 'winner', 'F1', 0);
    if (k === 1) {
      link(matches, 'W1-1', 'loser', 'F1', 1);    // two players: straight to the final
    } else {
      const l1 = size / 4;
      for (let j = 1; j <= l1; j++) {
        matches[`L1-${j}`] = newMatch(`L1-${j}`, 'L', 1, j);
        link(matches, `W1-${2 * j - 1}`, 'loser', `L1-${j}`, 0);
        link(matches, `W1-${2 * j}`, 'loser', `L1-${j}`, 1);
      }
      for (let m = 1; m <= k - 1; m++) {
        const dropRound = 2 * m;
        const c = size / 2 ** (m + 1);
        const dropPosition = chooseDropOrder(matches, m, c);
        for (let i = 1; i <= c; i++) {
          matches[`L${dropRound}-${i}`] = newMatch(`L${dropRound}-${i}`, 'L', dropRound, i);
          link(matches, `L${dropRound - 1}-${i}`, 'winner', `L${dropRound}-${i}`, 0);
        }
        for (let i = 1; i <= c; i++) link(matches, `W${m + 1}-${dropPosition(i)}`, 'loser', `L${dropRound}-${i}`, 1);
        if (m < k - 1) {
          const pairRound = dropRound + 1;
          for (let j = 1; j <= c / 2; j++) {
            matches[`L${pairRound}-${j}`] = newMatch(`L${pairRound}-${j}`, 'L', pairRound, j);
            link(matches, `L${dropRound}-${2 * j - 1}`, 'winner', `L${pairRound}-${j}`, 0);
            link(matches, `L${dropRound}-${2 * j}`, 'winner', `L${pairRound}-${j}`, 1);
          }
        }
      }
      link(matches, `L${2 * (k - 1)}-1`, 'winner', 'F1', 1);
    }
  }

  const state = { format, trueDouble: format === 'double' && !!trueDouble, thirdPlace: format === 'single' && !!thirdPlace && k >= 2, size, rounds: k, matches };
  settle(state, []);
  return state;
}

// Play order: winners round r, then the one-loss rounds that can run alongside it, then finals.
function playOrderKey(m) {
  const b = { W: 0, L: 1, P: 2, F: 3 }[m.bracket];
  const lane = m.bracket === 'W' ? m.round * 2 - 1 : m.bracket === 'L' ? m.round + 1 : 1000 + m.round;
  return lane * 10 + b + m.position / 10000;
}
function orderedMatches(state) {
  return Object.values(state.matches).sort((a, b) => playOrderKey(a) - playOrderKey(b));
}

const slotFilled = s => s.bye || s.player_id != null;

function place(state, target, value, changed) {
  if (!target) return;
  const m = state.matches[target.code];
  const s = m.slots[target.slot];
  s.player_id = value.bye ? null : value.player_id;
  s.bye = !!value.bye;
  mark(changed, m.code);
}

function mark(changed, code) { if (!changed.includes(code)) changed.push(code); }

// Settle byes and statuses until nothing moves. Safe to call any time.
function settle(state, changed) {
  let moved = true;
  while (moved) {
    moved = false;
    for (const m of orderedMatches(state)) {
      if (m.status === 'done' || m.status === 'void' || m.status === 'playing') continue;
      if (m.code === 'F2') continue;                       // only opened by F1's result
      const [a, b] = m.slots;
      if (!slotFilled(a) || !slotFilled(b)) {
        if (m.status !== 'pending') { m.status = 'pending'; mark(changed, m.code); }
        continue;
      }
      if (a.bye || b.bye) {
        const winnerSlot = a.bye ? (b.bye ? null : 1) : 0;
        m.is_bye = true;
        m.status = 'done';
        m.winner_slot = winnerSlot;
        m.winner_id = winnerSlot == null ? null : m.slots[winnerSlot].player_id;
        m.loser_id = null;
        mark(changed, m.code);
        place(state, m.winner_to, winnerSlot == null ? { bye: true } : { player_id: m.winner_id }, changed);
        place(state, m.loser_to, { bye: true }, changed);
        moved = true;
        continue;
      }
      if (m.status !== 'ready') { m.status = 'ready'; mark(changed, m.code); }
    }
  }
  return changed;
}

function getMatch(state, code) {
  const m = state.matches[code];
  if (!m) { const e = new Error(`No match ${code}`); e.status = 404; throw e; }
  return m;
}

/**
 * Record a result. games = [g0, g1] (optional; checked by the API against the races).
 * Returns the codes of every match that changed (to write back).
 */
function applyResult(state, code, winnerSlot, games = null) {
  const m = getMatch(state, code);
  if (m.status !== 'ready' && m.status !== 'playing') {
    const e = new Error(`${code} is not waiting for a result (status ${m.status})`); e.status = 409; throw e;
  }
  if (winnerSlot !== 0 && winnerSlot !== 1) { const e = new Error('winner must be slot 0 or 1'); e.status = 400; throw e; }
  const changed = [code];
  m.status = 'done';
  m.winner_slot = winnerSlot;
  m.winner_id = m.slots[winnerSlot].player_id;
  m.loser_id = m.slots[1 - winnerSlot].player_id;
  m.games = games;

  if (m.code === 'F1' && state.trueDouble) {
    const f2 = state.matches.F2;
    if (winnerSlot === 0) {                  // winners-side player wins: done, no 'if' match
      f2.status = 'void';
    } else {                                 // one-loss side wins: both have one loss → 'if' match
      f2.slots[0] = { player_id: m.slots[0].player_id, bye: false, from: { code: 'F1', outcome: 'loser' } };
      f2.slots[1] = { player_id: m.slots[1].player_id, bye: false, from: { code: 'F1', outcome: 'winner' } };
      f2.status = 'ready';
    }
    mark(changed, 'F2');
  } else {
    place(state, m.winner_to, { player_id: m.winner_id }, changed);
    place(state, m.loser_to, { player_id: m.loser_id }, changed);
  }
  settle(state, changed);
  return changed;
}

// Matches fed (directly) by this one.
function destinations(state, m) {
  const out = [];
  if (m.winner_to) out.push(m.winner_to);
  if (m.loser_to) out.push(m.loser_to);
  if (m.code === 'F1' && state.matches.F2) out.push({ code: 'F2', slot: null });
  return out;
}

/**
 * Real (non-bye) results — or matches in play — that would be wiped if this match's result changed.
 * Empty → the result can just be edited. Not empty → the admin has to confirm a roll back.
 */
function downstreamResults(state, code) {
  const found = [];
  const walk = c => {
    for (const d of destinations(state, state.matches[c])) {
      const dm = state.matches[d.code];
      if (dm.status === 'done' || dm.status === 'playing') {
        if (!dm.is_bye && !found.includes(dm.code)) found.push(dm.code);
        if (dm.status === 'done') walk(dm.code);
      }
    }
  };
  walk(code);
  return found;
}

/**
 * Clear this match's result and everything that came after it. The match goes back to 'ready'.
 * Returns every changed code (cleared matches first, then whatever settle() touched).
 */
function rollback(state, code) {
  const m = getMatch(state, code);
  if (m.status !== 'done' || m.is_bye) { const e = new Error(`${code} has no result to roll back`); e.status = 409; throw e; }
  const changed = [];
  clearResult(state, m, changed);
  settle(state, changed);
  return changed;
}

function clearResult(state, m, changed) {
  for (const d of destinations(state, m)) {
    const dm = state.matches[d.code];
    if (dm.status === 'done') clearResult(state, dm, changed);
    if (d.code === 'F2' && m.code === 'F1') {
      dm.slots = [emptySlot(), emptySlot()];
      dm.status = 'pending';
    } else {
      dm.slots[d.slot].player_id = null;
      dm.slots[d.slot].bye = false;
      if (dm.status === 'playing' || dm.status === 'ready') dm.status = 'pending';
    }
    mark(changed, dm.code);
  }
  m.status = 'ready';
  m.is_bye = false;
  m.winner_slot = null; m.winner_id = null; m.loser_id = null; m.games = null;
  mark(changed, m.code);
}

// Champion once the bracket is decided, else null.
function champion(state) {
  const ms = state.matches;
  if (state.format === 'single') {
    const fin = ms[`W${state.rounds}-1`];
    if (fin.status !== 'done') return null;
    if (ms.P1 && ms.P1.status !== 'done') return null;
    return fin.winner_id;
  }
  const f1 = ms.F1;
  if (f1.status !== 'done') return null;
  if (!state.trueDouble) return f1.winner_id;
  const f2 = ms.F2;
  if (f2.status === 'void') return f1.winner_id;
  return f2.status === 'done' ? f2.winner_id : null;
}

/**
 * Finishing places once the bracket is decided. Shared places the usual pool way (5–6, 7–8, 9–12 …),
 * counted from the real players in each group, so byes don't leave gaps.
 * Returns [{ player_id, place, place_to }] best first.
 */
function finishingPlaces(state) {
  const champ = champion(state);
  if (champ == null) { const e = new Error('The bracket is not finished'); e.status = 409; throw e; }
  const ms = state.matches;
  const groups = [[champ]];
  const losersOf = (codes) => codes.map(c => ms[c]).filter(m => m.status === 'done' && m.loser_id != null).map(m => m.loser_id);
  const codesIn = (bracket, round) => Object.values(ms).filter(m => m.bracket === bracket && m.round === round).map(m => m.code);

  if (state.format === 'single') {
    const k = state.rounds;
    groups.push(losersOf([`W${k}-1`]));
    if (ms.P1) {
      if (ms.P1.winner_id != null) groups.push([ms.P1.winner_id]);
      groups.push(losersOf(['P1']));
    } else if (k >= 2) {
      groups.push(losersOf(codesIn('W', k - 1)));
    }
    for (let r = k - 2; r >= 1; r--) groups.push(losersOf(codesIn('W', r)));
  } else {
    const fin = state.trueDouble && ms.F2.status === 'done' ? ms.F2 : ms.F1;
    groups.push([fin.loser_id]);
    for (let r = 2 * (state.rounds - 1); r >= 1; r--) groups.push(losersOf(codesIn('L', r)));
  }

  const out = [];
  let next = 1;
  for (const g of groups) {
    if (!g.length) continue;
    for (const pid of g) out.push({ player_id: pid, place: next, place_to: next + g.length - 1 });
    next += g.length;
  }
  return out;
}

// ── Races and handicap ──────────────────────────────────────────────────────────
// tierConfig.race = { winners, losers }       e.g. { winners: 8, losers: 6 }
// tierConfig.handicap = { enabled, basis: 'hall_rating'|'tier',
//                         bands: [{ min, max, winners, losers }]       (hall_rating, inclusive)
//                         tiers: { A: {winners, losers}, B: … } }      (tier)
// A player with no rating / no matching band races the base numbers.
function racesForPlayer(tierConfig, player) {
  const base = { winners: tierConfig.race.winners, losers: tierConfig.race.losers };
  const h = tierConfig.handicap;
  if (!h || !h.enabled) return base;
  if (h.basis === 'tier') {
    const t = player.tier && h.tiers && h.tiers[player.tier];
    return t ? { winners: t.winners, losers: t.losers } : base;
  }
  const r = player.hall_rating == null ? null : Number(player.hall_rating);
  if (r == null || Number.isNaN(r)) return base;
  const band = (h.bands || []).find(b => r >= Number(b.min) && r <= Number(b.max));
  return band ? { winners: band.winners, losers: band.losers } : base;
}

// Which race a match uses: one-loss side uses the losers race; everything else (winners side,
// final, 'if' match, 3rd place) uses the winners race.
function raceKeyFor(match) { return match.bracket === 'L' ? 'losers' : 'winners'; }

// Game score check when "Track game scores" is on: the winner reached their race, the loser didn't.
function validateGames(races, winnerSlot, games) {
  if (!Array.isArray(games) || games.length !== 2) return 'Enter both game scores';
  const [g0, g1] = games.map(Number);
  if (![g0, g1].every(g => Number.isInteger(g) && g >= 0)) return 'Game scores must be whole numbers';
  const w = winnerSlot, l = 1 - winnerSlot;
  const gw = [g0, g1][w], gl = [g0, g1][l];
  if (gw !== races[w]) return `The winner races to ${races[w]}, so their score must be ${races[w]}`;
  if (gl >= races[l]) return `The loser races to ${races[l]}, so their score must be under ${races[l]}`;
  return null;
}

module.exports = {
  nextPow2, seedOrder, randomDrawOrder,
  buildBracket, settle, applyResult, downstreamResults, rollback,
  champion, finishingPlaces, orderedMatches,
  racesForPlayer, raceKeyFor, validateGames
};
