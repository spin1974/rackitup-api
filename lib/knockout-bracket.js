// lib/knockout-bracket.js — Knockout (single / double elimination) bracket engine.
// v0.2.0 · buildStamp 2026-12-03
// v0.2.0: byes only when a round has an odd number of players (was: pad to the next power of 2, so 10
//         players had 6 round-1 byes). New bracket builder — see "Bracket shape" below.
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
// A bye is a match with one player and one `bye` slot (a slot that will never hold a player). There is
// at most one per round, only when that round has an odd number of players; settle() passes the player
// straight through. A bye match has no loser, so nothing drops to the one-loss side from it.
//
// ── Draw ────────────────────────────────────────────────────────────────────────
// `entrants` is the player ids in draw order: index 0 = draw position 1. The API shuffles them
// (randomDrawOrder) — who plays whom is always random. Round 1 pairs positions 1v2, 3v4, …; with an
// odd field the last position has the round-1 bye.
'use strict';

const crypto = require('crypto');

const nextPow2 = n => { let s = 1; while (s < n) s *= 2; return s; };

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

// ── Bracket shape (v0.2.0, 2026-12-03) ─────────────────────────────────────────
// Byes only when a round has an odd number of players (Chris, 2026-12-03): 10 players → 5 round-1
// matches, no byes. Each winners-side round pairs everyone still unbeaten; an odd count gives ONE bye,
// fixed in the bracket when it is built (so the whole bracket can be shown from the start; who lands on
// it is random because the draw is). The bye spot alternates bottom / top each round, so the player who
// just had one is never next in line for another.
// One-loss side: each round takes the one-loss survivors plus the players who just dropped from the
// winners side and pairs them all; an odd count gives the bye to a drop-in (rewarding the deeper run,
// like a standard layout). Pairings are chosen to keep players away from someone they have already met
// on the winners side, most recent meeting weighted most (see pairCost).
// A bye is a match with one real side and one `bye` slot; settle() passes the player straight through.

// Small seeded RNG so the same draw always builds the same bracket.
function seeded(seed) {
  let s = (seed >>> 0) || 1;
  return n => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s % n; };
}

// Winners-side matches whose loser could arrive in this match (follows the links back).
function lossOrigins(matches, code, memo) {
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

// Winners-side matches the player who reaches this W match has won on the way (winner links only).
function winsBefore(matches, code, memo) {
  const key = 'w:' + code;
  if (memo[key]) return memo[key];
  const set = new Set();
  for (const s of matches[code].slots) {
    if (s.from && s.from.outcome === 'winner' && matches[s.from.code].bracket === 'W') {
      set.add(s.from.code);
      for (const c of winsBefore(matches, s.from.code, memo)) set.add(c);
    }
  }
  memo[key] = set;
  return set;
}

// For a one-loss-side source: which W matches could its player have LOST, and which could they have WON.
function sourceHistory(matches, src, memo) {
  const lost = src.from.outcome === 'loser' ? new Set([src.from.code]) : lossOrigins(matches, src.from.code, memo);
  const won = new Set();
  for (const o of lost) for (const w of winsBefore(matches, o, memo)) won.add(w);
  return { lost, won };
}

// How bad it is to pair these two one-loss sources: every way one could have beaten the other on the
// winners side, weighted by how recent that meeting was.
function pairCost(matches, a, b, memo) {
  const ha = sourceHistory(matches, a, memo), hb = sourceHistory(matches, b, memo);
  let cost = 0;
  for (const w of ha.won) if (hb.lost.has(w)) cost += 16 ** matches[w].round;
  for (const w of hb.won) if (ha.lost.has(w)) cost += 16 ** matches[w].round;
  return cost;
}

/**
 * Build a full bracket.
 * @param {object} o
 * @param {number[]} o.entrants   player ids in draw order (min 2). Round 1 pairs draw positions 1v2, 3v4, …
 *                                (bye for the last position when the field is odd).
 * @param {'single'|'double'} o.format
 * @param {boolean} [o.trueDouble=true]  double only: the 'if' match (F2) when the one-loss side wins F1
 * @param {boolean} [o.thirdPlace=false] single only: 3rd-place match between the two semi-final losers
 *                                       (only when that round has two real matches)
 */
function buildBracket({ entrants, format, trueDouble = true, thirdPlace = false }) {
  if (!Array.isArray(entrants) || entrants.length < 2) throw new Error('A knockout needs at least 2 players');
  if (new Set(entrants).size !== entrants.length) throw new Error('A player is in the draw twice');
  if (format !== 'single' && format !== 'double') throw new Error('format must be single or double');

  const n = entrants.length;
  const matches = {};
  const memo = {};

  // A source is { player } (round 1) or { from: { code, outcome } } (winner / loser of a match).
  const put = (src, code, slot) => {
    if (src.player != null) matches[code].slots[slot].player_id = src.player;
    else link(matches, src.from.code, src.from.outcome, code, slot);
  };
  // Create one round: real pairs, plus the bye (at the top or the bottom). Returns [{ code, bye }] in order.
  const makeRound = (bracket, round, pairs, byeSrc, byeOnTop) => {
    const out = [];
    let pos = 0;
    const add = (a, b) => {
      pos++;
      const code = `${bracket}${round}-${pos}`;
      matches[code] = newMatch(code, bracket, round, pos);
      put(a, code, 0);
      if (b) put(b, code, 1); else matches[code].slots[1].bye = true;
      out.push({ code, bye: !b });
    };
    if (byeSrc && byeOnTop) add(byeSrc, null);
    for (const [a, b] of pairs) add(a, b);
    if (byeSrc && !byeOnTop) add(byeSrc, null);
    return out;
  };

  // ── Winners side ──
  let field = entrants.map(p => ({ player: p }));
  const realW = [];                         // per winners round: codes of the real matches (they produce losers)
  let k = 0;
  while (field.length > 1) {
    k++;
    const byeOnTop = k % 2 === 0;           // round 1 bye at the bottom, round 2 at the top, …
    let bye = null, rest = field;
    if (field.length % 2) {
      if (byeOnTop) { bye = field[0]; rest = field.slice(1); }
      else { bye = field[field.length - 1]; rest = field.slice(0, -1); }
    }
    const pairs = [];
    for (let i = 0; i < rest.length; i += 2) pairs.push([rest[i], rest[i + 1]]);
    const out = makeRound('W', k, pairs, bye, byeOnTop);
    realW.push(out.filter(o => !o.bye).map(o => o.code));
    field = out.map(o => ({ from: { code: o.code, outcome: 'winner' } }));
  }

  if (format === 'single') {
    if (thirdPlace && k >= 2 && realW[k - 2].length === 2) {
      matches.P1 = newMatch('P1', 'P', 1, 1);
      link(matches, realW[k - 2][0], 'loser', 'P1', 0);
      link(matches, realW[k - 2][1], 'loser', 'P1', 1);
    }
  } else {
    // ── One-loss side ──
    matches.F1 = newMatch('F1', 'F', 1, 1);
    if (trueDouble) matches.F2 = newMatch('F2', 'F', 2, 1);
    link(matches, `W${k}-1`, 'winner', 'F1', 0);

    let lr = 0;
    // One one-loss round from these survivors + drop-ins. Returns the new survivors.
    const lossRound = (S, D) => {
      if (S.length + D.length <= 1) return S.concat(D);
      lr++;
      const rng = seeded(n * 1009 + lr * 31 + D.length);
      let best = null;
      for (let t = 0; t < 48; t++) {
        const s = S.slice(), d = D.slice();
        if (t === 1 || t === 3) d.reverse();
        if (t === 2 || t === 3) s.reverse();
        if (t >= 4) {                                   // seeded shuffles
          for (let i = s.length - 1; i > 0; i--) { const j = rng(i + 1); [s[i], s[j]] = [s[j], s[i]]; }
          for (let i = d.length - 1; i > 0; i--) { const j = rng(i + 1); [d[i], d[j]] = [d[j], d[i]]; }
        }
        let bye = null;
        if ((s.length + d.length) % 2) bye = d.length ? d.pop() : s.pop();
        const pairs = [];
        const cross = Math.min(s.length, d.length);
        for (let i = 0; i < cross; i++) pairs.push([s[i], d[i]]);
        const left = s.slice(cross).concat(d.slice(cross));
        for (let i = 0; i < left.length; i += 2) pairs.push([left[i], left[i + 1]]);
        let cost = 0;
        for (const [a, b] of pairs) cost += pairCost(matches, a, b, memo);
        if (!best || cost < best.cost) best = { cost, pairs, bye };
        if (cost === 0) break;
      }
      const out = makeRound('L', lr, best.pairs, best.bye, false);
      return out.map(o => ({ from: { code: o.code, outcome: 'winner' } }));
    };

    let survivors = [];
    for (let wr = 1; wr <= k; wr++) {
      const drops = realW[wr - 1].map(code => ({ from: { code, outcome: 'loser' } }));
      survivors = lossRound(survivors, drops);
    }
    while (survivors.length > 1) survivors = lossRound(survivors, []);
    put(survivors[0], 'F1', 1);
  }

  const state = {
    format, trueDouble: format === 'double' && !!trueDouble, thirdPlace: !!matches.P1,
    size: n, rounds: k, matches
  };
  settle(state, []);
  return state;
}

// Play order: winners round r, then the one-loss rounds that can run alongside it, then finals.
function playOrderKey(m) {
  const b = { W: 0, L: 1, P: 2, F: 3 }[m.bracket];
  const lane = m.bracket === 'W' ? m.round * 2 - 1 : m.bracket === 'L' ? m.round * 2 : 1000 + m.round;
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
    const maxL = Math.max(0, ...Object.values(ms).filter(m => m.bracket === 'L').map(m => m.round));
    for (let r = maxL; r >= 1; r--) groups.push(losersOf(codesIn('L', r)));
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
  nextPow2, randomDrawOrder,
  buildBracket, settle, applyResult, downstreamResults, rollback,
  champion, finishingPlaces, orderedMatches,
  racesForPlayer, raceKeyFor, validateGames
};
