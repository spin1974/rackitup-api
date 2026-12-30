// node --test test/league-scoring.test.js
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { matchResult } = require('../lib/league-scoring');
// each inner list is one round of [home, away] games
const rows = rounds => rounds.flatMap((games, i) => games.map(([home_score, away_score]) => ({ round_number: i + 1, home_score, away_score })));
const who = (wc, rounds) => { const m = matchResult(wc, rows(rounds)); return [m.winner, m.decided_by]; };

test('games level, rounds decide (the week 1 Team 2 v Team 4ish case)', () => {
  const r = [[[10, 7], [7, 10], [3, 14]], [[10, 7], [7, 10], [10, 7]], [[10, 7], [0, 17], [7, 10]], [[10, 7], [10, 7], [0, 17]]];
  const m = matchResult('rounds_won', rows(r));
  assert.deepEqual([m.home.games, m.away.games], [6, 6]);
  assert.deepEqual([m.home.rounds, m.away.rounds], [1, 3]);
  assert.deepEqual([m.winner, m.decided_by], ['away', 'rounds']);
});
test('rounds beat points: more points but fewer rounds loses', () => {
  const r = [[[17, 0]], [[7, 10]], [[7, 10]]];
  assert.deepEqual(who('rounds_won', r), ['away', 'rounds']);
  assert.deepEqual(who('total_points', r), ['home', 'points']);
  assert.deepEqual(who('games_won', r), ['away', 'games']);
});
test('rounds level: points decide', () => {
  assert.deepEqual(who('rounds_won', [[[17, 0]], [[7, 10]]]), ['home', 'points']);
});
test('rounds and points level: games decide', () => {
  // R1 24-27, R2 27-24: 1-1 rounds, 51-51 points, home wins 4 games of 6
  const r = [[[10, 7], [10, 7], [4, 13]], [[10, 7], [10, 7], [7, 10]]];
  const m = matchResult('rounds_won', rows(r));
  assert.deepEqual([m.home, m.away], [{ rounds: 1, points: 51, games: 4 }, { rounds: 1, points: 51, games: 2 }]);
  assert.deepEqual([m.winner, m.decided_by], ['home', 'games']);
});
test('games league, level on games: falls to rounds', () => {
  assert.deepEqual(who('games_won', [[[17, 0], [7, 10]]]), ['home', 'rounds']);
});
test('level on everything, and no results: no winner', () => {
  assert.deepEqual(who('rounds_won', [[[10, 7]], [[7, 10]]]), [null, null]);
  assert.deepEqual(who('rounds_won', []), [null, null]);
});
test('unknown or missing win condition behaves as games_won', () => {
  assert.deepEqual(who(undefined, [[[17, 0]], [[7, 10]], [[7, 10]]]), ['away', 'games']);
});
