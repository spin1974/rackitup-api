// test/knockout-bracket.test.js — run with:  node --test test/knockout-bracket.test.js   (Node 22: `node --test test/` fails — it reads test/ as a file name)
// Plays every field size from 2 to 128, in every format, with random results, and checks the rules.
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

test('round 1 never pairs two byes, and byes are spread over the draw', () => {
  for (let n = 2; n <= 128; n++) {
    const s = K.buildBracket({ entrants: ids(n), format: 'double' });
    const w1 = Object.values(s.matches).filter(m => m.bracket === 'W' && m.round === 1);
    for (const m of w1) assert.ok(!(m.slots[0].bye && m.slots[1].bye), `n=${n} ${m.code} has two byes`);
    assert.equal(w1.filter(m => m.is_bye).length, K.nextPow2(n) - n, `n=${n} bye count`);
  }
});

test('double: a drop-in never lands on someone they could have just beaten (all sizes)', () => {
  // Structural check: for each one-loss drop-in spot, the winners-side match the drop-in comes from
  // must not be the one that beat any player who can be sitting in that spot, for the most recent
  // winners round. Only unavoidable when exactly one player drops in (the one-loss final).
  for (let n = 3; n <= 256; n++) {
    const s = K.buildBracket({ entrants: ids(n), format: 'double' });
    const k = s.rounds;
    for (let m = 1; m <= k - 1; m++) {
      const drops = Object.values(s.matches).filter(x => x.bracket === 'L' && x.round === 2 * m);
      if (drops.length === 1) continue;
      for (const d of drops) {
        const fromW = d.slots[1].from.code;                  // W{m+1}-j
        const j = Number(fromW.split('-')[1]);
        const beaten = [`W${m}-${2 * j - 1}`, `W${m}-${2 * j}`];  // its last two winners-side matches
        // Who can be in slot 0: losers of which W{m} matches?
        const seen = new Set();
        const walk = code => { for (const sl of s.matches[code].slots) { if (!sl.from) continue; if (sl.from.outcome === 'loser') seen.add(sl.from.code); else walk(sl.from.code); } };
        walk(d.slots[0].from.code);
        for (const b of beaten) assert.ok(!seen.has(b), `n=${n}: ${d.code} can be a rematch with a ${b} loser`);
      }
    }
  }
});

test('double: simulated nights have no immediate rematches on the one-loss side', () => {
  for (let n = 5; n <= 128; n++) {
    for (let t = 0; t < 3; t++) {
      const rnd = rngFrom(n * 31 + t);
      const s = K.buildBracket({ entrants: K.randomDrawOrder(ids(n), x => Math.floor(rnd() * x)), format: 'double' });
      const results = playOut(s, rnd);
      const lastMet = new Map();   // player -> opponent in their previous real match
      for (const r of results) {
        const m = s.matches[r.code];
        if (m.bracket === 'L' && m.round % 2 === 0 && Object.values(s.matches).filter(x => x.bracket === 'L' && x.round === m.round).length > 1) {
          assert.notEqual(lastMet.get(r.winner), r.loser, `n=${n}: ${r.code} immediate rematch`);
        }
        lastMet.set(r.winner, r.loser); lastMet.set(r.loser, r.winner);
      }
    }
  }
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
