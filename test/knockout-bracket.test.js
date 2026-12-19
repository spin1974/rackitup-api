// test/knockout-bracket.test.js — run with:  node --test test/knockout-bracket.test.js   (Node 22: `node --test test/` fails — it reads test/ as a file name)
// Plays every field size from 2 to 128, in every format, with random results, and checks the rules.
// 2026-12-19: engine v0.3.0 (standard bracket) — the 'byes only when odd' test became the standard-layout and places tests.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const K = require('../lib/knockout-bracket');

// Small seeded RNG so a failure can be replayed.
function rngFrom(seed) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 2 ** 32; };
}
const ids = n => Array.from({ length: n }, (_, i) => 1000 + i);

// Play the bracket to the end, recording every real result.
function playOut(state, rnd, results = []) {
  for (let guard = 0; guard < 10000; guard++) {
    const ready = K.orderedMatches(state).filter(m => m.status === 'ready');
    if (!ready.length) break;
    const m = ready[Math.floor(rnd() * ready.length)];
    const w = rnd() < 0.5 ? 0 : 1;
    K.applyResult(state, m.code, w);
    results.push({ code: m.code, winner: m.slots[w].player_id, loser: m.slots[1 - w].player_id });
  }
  return results;
}

function checkFinished(state, players, results, label) {
  const champ = K.champion(state);
  assert.ok(champ != null, `${label}: no champion`);
  for (const m of Object.values(state.matches)) {
    assert.ok(['done', 'void'].includes(m.status), `${label}: ${m.code} left ${m.status}`);
  }
  const losses = new Map(players.map(p => [p, 0]));
  const played = new Map(players.map(p => [p, 0]));
  for (const r of results) {
    losses.set(r.loser, losses.get(r.loser) + 1);
    played.set(r.winner, played.get(r.winner) + 1);
    played.set(r.loser, played.get(r.loser) + 1);
  }
  for (const p of players) assert.ok(played.get(p) >= 1, `${label}: player ${p} never played`);

  if (state.format === 'single') {
    const thirdLoser = state.matches.P1 ? state.matches.P1.loser_id : null;   // lost a semi, then the 3rd-place match
    for (const p of players) assert.equal(losses.get(p), p === champ ? 0 : p === thirdLoser ? 2 : 1, `${label}: ${p} losses`);
  } else {
    for (const p of players) {
      const l = losses.get(p);
      if (p === champ) assert.ok(l <= 1, `${label}: champion lost ${l}`);
      else if (!state.trueDouble && l === 1) {
        // Single final: only the winners-side player who loses F1 can go out on one loss.
        assert.equal(state.matches.F1.loser_id, p, `${label}: ${p} out on one loss`);
      } else assert.equal(l, 2, `${label}: ${p} has ${l} losses`);
    }
  }

  const places = K.finishingPlaces(state);
  assert.equal(places.length, players.length, `${label}: places for every player`);
  assert.deepEqual(new Set(places.map(p => p.player_id)), new Set(players));
  assert.equal(places[0].player_id, champ);
  assert.equal(places[0].place, 1);
  // Places are contiguous: each group starts right after the previous one ends.
  let expect = 1;
  for (const p of places) {
    if (p.place !== expect) { assert.equal(p.place, places[places.indexOf(p) - 1].place, `${label}: gap in places`); continue; }
    expect = p.place_to + 1;
    if (p.place_to > p.place) expect = p.place_to + 1;
  }
  assert.equal(Math.max(...places.map(p => p.place_to)), players.length, `${label}: last place = field size`);
}

const formats = [
  { format: 'double', trueDouble: true },
  { format: 'double', trueDouble: false },
  { format: 'single', thirdPlace: false },
  { format: 'single', thirdPlace: true }
];

for (const f of formats) {
  const name = `${f.format}${f.format === 'double' ? (f.trueDouble ? ' (true double)' : ' (single final)') : (f.thirdPlace ? ' + 3rd place' : '')}`;
  test(`${name}: every field size 2–128 plays out correctly`, () => {
    for (let n = 2; n <= 128; n++) {
      for (let trial = 0; trial < 3; trial++) {
        const rnd = rngFrom(n * 97 + trial);
        const players = K.randomDrawOrder(ids(n), x => Math.floor(rnd() * x));
        const state = K.buildBracket({ entrants: players, ...f });
        const results = playOut(state, rnd);
        checkFinished(state, players, results, `${name} n=${n} t=${trial}`);
        // Real matches played
        const real = results.length;
        if (f.format === 'single') assert.equal(real, n - 1 + (state.matches.P1 && state.matches.P1.loser_id != null ? 1 : 0));
        else assert.ok(real === 2 * n - 2 || (f.trueDouble && real === 2 * n - 1), `${name} n=${n}: ${real} matches`);
      }
    }
  });
}

test('standard layout: padded to a power of 2, every bye in round 1, spread out, never bye v bye (v0.3.0)', () => {
  for (const f of formats) {
    for (let n = 2; n <= 256; n++) {
      const s = K.buildBracket({ entrants: ids(n), ...f });
      const size = K.nextPow2(n), k = Math.log2(size);
      const W = r => Object.values(s.matches).filter(m => m.bracket === 'W' && m.round === r);
      assert.equal(s.rounds, k, `n=${n}: rounds`);
      for (let r = 1; r <= k; r++) assert.equal(W(r).length, size >> r, `n=${n}: W${r} matches`);
      const w1 = W(1);
      assert.equal(w1.filter(m => m.slots[1].bye).length, size - n, `n=${n}: round-1 byes`);
      assert.ok(w1.every(m => !m.slots[0].bye), `n=${n}: a bye in slot 1 only — never bye v bye`);
      for (let r = 2; r <= k; r++) assert.ok(W(r).every(m => m.slots.every(sl => !sl.bye)), `n=${n}: bye after round 1`);
      // Every player is in round 1 exactly once.
      const seen = w1.flatMap(m => m.slots.map(sl => sl.player_id)).filter(x => x != null);
      assert.deepEqual(seen.sort(), ids(n).slice().sort(), `n=${n}: round-1 players`);
      // Spread: each half of the bracket has the same number of byes, give or take one.
      if (k >= 2) {
        const half = w1.length / 2;
        const top = w1.slice(0, half).filter(m => m.slots[1].bye).length;
        const bottom = w1.slice(half).filter(m => m.slots[1].bye).length;
        assert.ok(Math.abs(top - bottom) <= 1, `n=${n}: byes ${top} top / ${bottom} bottom`);
      }
      if (f.format === 'double') {
        const L = Object.values(s.matches).filter(m => m.bracket === 'L');
        const lRounds = Math.max(0, ...L.map(m => m.round));
        assert.equal(lRounds, k === 1 ? 0 : 2 * (k - 1), `n=${n}: one-loss rounds`);
      }
    }
  }
  // firstRoundPairs matches the built bracket, draw position by draw position.
  for (let n = 2; n <= 64; n++) {
    const s = K.buildBracket({ entrants: ids(n), format: 'single' });
    K.firstRoundPairs(n).forEach(([a, b], i) => {
      const m = s.matches[`W1-${i + 1}`];
      assert.equal(m.slots[0].player_id, ids(n)[a - 1]);
      assert.equal(b == null ? null : m.slots[1].player_id, b == null ? null : ids(n)[b - 1]);
    });
  }
  // Chris's example: 10 players → a 16-spot bracket, 2 real round-1 matches, 6 byes.
  const ten = K.buildBracket({ entrants: ids(10), format: 'single' });
  const w1 = Object.values(ten.matches).filter(m => m.bracket === 'W' && m.round === 1);
  assert.equal(w1.length, 8);
  assert.equal(w1.filter(m => m.is_bye).length, 6);
  assert.equal(w1.filter(m => m.status === 'ready').length, 2);
});

test('standard places: single 1, 2, 3–4, 5–8, 9–16 …; double 1, 2, 3, 4, 5–6, 7–8, 9–12 …', () => {
  const groups = places => {
    const out = [];
    for (const p of places) {
      const key = p.place === p.place_to ? `${p.place}` : `${p.place}-${p.place_to}`;
      if (!out.includes(key)) out.push(key);
    }
    return out;
  };
  const cases = [
    [{ format: 'single' }, 16, ['1', '2', '3-4', '5-8', '9-16']],
    [{ format: 'single' }, 10, ['1', '2', '3-4', '5-8', '9-10']],
    [{ format: 'single', thirdPlace: true }, 10, ['1', '2', '3', '4', '5-8', '9-10']],
    [{ format: 'single' }, 12, ['1', '2', '3-4', '5-8', '9-12']],
    [{ format: 'double', trueDouble: true }, 16, ['1', '2', '3', '4', '5-6', '7-8', '9-12', '13-16']],
    [{ format: 'double', trueDouble: true }, 8, ['1', '2', '3', '4', '5-6', '7-8']]
  ];
  for (const [f, n, want] of cases) {
    for (let t = 0; t < 5; t++) {
      const rnd = rngFrom(n * 101 + t);
      const s = K.buildBracket({ entrants: K.randomDrawOrder(ids(n), x => Math.floor(rnd() * x)), ...f });
      playOut(s, rnd);
      assert.deepEqual(groups(K.finishingPlaces(s)), want, `${JSON.stringify(f)} n=${n}`);
    }
  }
  // Double with byes: groups are counted from real players, so no gaps (10 players → last place 10).
  for (let t = 0; t < 10; t++) {
    const rnd = rngFrom(777 + t);
    const s = K.buildBracket({ entrants: K.randomDrawOrder(ids(10), x => Math.floor(rnd() * x)), format: 'double' });
    playOut(s, rnd);
    const g = groups(K.finishingPlaces(s));
    assert.deepEqual(g.slice(0, 4), ['1', '2', '3', '4'], `double n=10: ${g}`);
  }
});

test('double: simulated nights have no immediate rematches on the one-loss side', () => {
  // "Immediate" = the two players' previous real match was against each other. Only checked in one-loss
  // rounds with more than one match (a round with a single match has no choice — e.g. 3 players).
  let checked = 0;
  for (let n = 4; n <= 128; n++) {
    for (let t = 0; t < 4; t++) {
      const rnd = rngFrom(n * 31 + t);
      const s = K.buildBracket({ entrants: K.randomDrawOrder(ids(n), x => Math.floor(rnd() * x)), format: 'double' });
      const results = playOut(s, rnd);
      const lastMet = new Map();
      for (const r of results) {
        const m = s.matches[r.code];
        const roundSize = Object.values(s.matches).filter(x => x.bracket === m.bracket && x.round === m.round && !x.is_bye).length;
        if (m.bracket === 'L' && roundSize > 1) {
          checked++;
          assert.notEqual(lastMet.get(r.winner), r.loser, `n=${n} t=${t}: ${r.code} immediate rematch`);
        }
        lastMet.set(r.winner, r.loser); lastMet.set(r.loser, r.winner);
      }
    }
  }
  assert.ok(checked > 1000);
});

test('double: one-loss pairings avoid any winners-side rematch where the bracket allows it', () => {
  // Count, over many draws, how often two players meet on the one-loss side after already meeting on the
  // winners side. Some are unavoidable in small fields; it must stay rare.
  let meetings = 0, repeats = 0;
  for (let n = 6; n <= 64; n++) {
    for (let t = 0; t < 3; t++) {
      const rnd = rngFrom(n * 7 + t);
      const s = K.buildBracket({ entrants: K.randomDrawOrder(ids(n), x => Math.floor(rnd() * x)), format: 'double' });
      const results = playOut(s, rnd);
      const metW = new Set();
      for (const r of results) {
        const key = [r.winner, r.loser].sort().join('-');
        if (s.matches[r.code].bracket === 'W') metW.add(key);
        if (s.matches[r.code].bracket === 'L') { meetings++; if (metW.has(key)) repeats++; }
      }
    }
  }
  assert.ok(repeats / meetings < 0.03, `${repeats} of ${meetings} one-loss matches were winners-side rematches`);
});

test('true double: F1 won by the winners side voids the if match; won by the one-loss side opens it', () => {
  const s = K.buildBracket({ entrants: ids(4), format: 'double', trueDouble: true });
  const rnd = rngFrom(1);
  for (let g = 0; g < 100 && s.matches.F1.status !== 'ready'; g++) {
    const m = K.orderedMatches(s).find(x => x.status === 'ready' && x.code !== 'F1');
    K.applyResult(s, m.code, 0);
  }
  const copy = JSON.parse(JSON.stringify(s));
  K.applyResult(s, 'F1', 0);
  assert.equal(s.matches.F2.status, 'void');
  assert.equal(K.champion(s), s.matches.F1.winner_id);
  K.applyResult(copy, 'F1', 1);
  assert.equal(copy.matches.F2.status, 'ready');
  assert.equal(K.champion(copy), null);
  K.applyResult(copy, 'F2', 0);
  assert.equal(K.champion(copy), copy.matches.F2.winner_id);
});

test('roll back clears everything after a result, and the bracket can be replayed to the end', () => {
  for (const f of formats) {
    for (let n = 3; n <= 40; n++) {
      const rnd = rngFrom(n * 13);
      const s = K.buildBracket({ entrants: ids(n), ...f });
      playOut(s, rnd);
      const realW1 = Object.values(s.matches).filter(m => m.bracket === 'W' && m.round === 1 && !m.is_bye);
      const target = realW1[Math.floor(rnd() * realW1.length)];
      const downstream = K.downstreamResults(s, target.code);
      assert.ok(downstream.length >= 1, `n=${n}: a round-1 result always feeds a later result`);
      K.rollback(s, target.code);
      assert.equal(s.matches[target.code].status, 'ready');
      for (const c of downstream) assert.ok(['pending', 'ready'].includes(s.matches[c].status), `n=${n}: ${c} not cleared`);
      assert.equal(K.champion(s), null);
      const results = playOut(s, rnd);
      assert.ok(K.champion(s) != null, `${f.format} n=${n}: replay finished`);
      assert.equal(K.finishingPlaces(s).length, n);
      assert.ok(results.length > 0);
    }
  }
});

test('a result can be edited without a roll back until the next match has one', () => {
  const s = K.buildBracket({ entrants: ids(8), format: 'double' });
  K.applyResult(s, 'W1-1', 0);
  assert.deepEqual(K.downstreamResults(s, 'W1-1'), []);
  K.applyResult(s, 'W1-2', 0);
  K.applyResult(s, 'W2-1', 1);
  assert.deepEqual(K.downstreamResults(s, 'W1-1'), ['W2-1']);
});

test('cannot score a match that is not ready', () => {
  const s = K.buildBracket({ entrants: ids(8), format: 'double' });
  assert.throws(() => K.applyResult(s, 'W2-1', 0), /not waiting/);
  assert.throws(() => K.applyResult(s, 'L1-1', 0), /not waiting/);
});

test('handicap: races by hall rating band and by tier; base race when off or unrated', () => {
  const cfg = {
    race: { winners: 8, losers: 6 },
    handicap: {
      enabled: true, basis: 'hall_rating',
      bands: [{ min: 7, max: 10, winners: 8, losers: 6 }, { min: 5, max: 6.5, winners: 7, losers: 5 }, { min: 0, max: 4.5, winners: 6, losers: 4 }]
    }
  };
  assert.deepEqual(K.racesForPlayer(cfg, { hall_rating: 7.5 }), { winners: 8, losers: 6 });
  assert.deepEqual(K.racesForPlayer(cfg, { hall_rating: '5.0' }), { winners: 7, losers: 5 });
  assert.deepEqual(K.racesForPlayer(cfg, { hall_rating: 3 }), { winners: 6, losers: 4 });
  assert.deepEqual(K.racesForPlayer(cfg, { hall_rating: null }), { winners: 8, losers: 6 });
  const tierCfg = { race: { winners: 8, losers: 6 }, handicap: { enabled: true, basis: 'tier', tiers: { A: { winners: 8, losers: 6 }, C: { winners: 6, losers: 4 } } } };
  assert.deepEqual(K.racesForPlayer(tierCfg, { tier: 'C' }), { winners: 6, losers: 4 });
  assert.deepEqual(K.racesForPlayer(tierCfg, { tier: 'B' }), { winners: 8, losers: 6 });
  assert.deepEqual(K.racesForPlayer({ race: { winners: 5, losers: 4 } }, { hall_rating: 9 }), { winners: 5, losers: 4 });
  assert.equal(K.raceKeyFor({ bracket: 'L' }), 'losers');
  for (const b of ['W', 'F', 'P']) assert.equal(K.raceKeyFor({ bracket: b }), 'winners');
});

test('game scores are checked against each player\'s race', () => {
  assert.equal(K.validateGames([8, 6], 0, [8, 5]), null);
  assert.equal(K.validateGames([8, 6], 1, [7, 6]), null);
  assert.match(K.validateGames([8, 6], 0, [7, 5]), /must be 8/);
  assert.match(K.validateGames([8, 6], 0, [8, 6]), /under 6/);
  assert.match(K.validateGames([8, 6], 0, [8, -1]), /whole numbers/);
});

test('rejects bad input', () => {
  assert.throws(() => K.buildBracket({ entrants: [1], format: 'double' }), /at least 2/);
  assert.throws(() => K.buildBracket({ entrants: [1, 1], format: 'double' }), /twice/);
  assert.throws(() => K.buildBracket({ entrants: [1, 2], format: 'triple' }), /single or double/);
});
