// node --test test/league-scoring.test.js
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { matchWinnerOrder, standingsOrder, nextScoring, matchResult, rankTeams } = require('../lib/league-scoring');
// each inner list is one round of [home, away] games
const rows = rounds => rounds.flatMap((games, i) => games.map(([home_score, away_score]) => ({ round_number: i + 1, home_score, away_score })));
const who = (order, rounds) => { const m = matchResult(order, rows(rounds)); return [m.winner, m.decided_by]; };
const RPG = ['rounds', 'points', 'games'];

test('games level, rounds decide (the week 1 Team 2 v Team 4ish case)', () => {
  const r = [[[10, 7], [7, 10], [3, 14]], [[10, 7], [7, 10], [10, 7]], [[10, 7], [0, 17], [7, 10]], [[10, 7], [10, 7], [0, 17]]];
  const m = matchResult(RPG, rows(r));
  assert.deepEqual([m.home.games, m.away.games, m.home.rounds, m.away.rounds], [6, 6, 1, 3]);
  assert.deepEqual([m.winner, m.decided_by], ['away', 'rounds']);
});
test('the first item in the order decides', () => {
  const r = [[[17, 0]], [[7, 10]], [[7, 10]]];
  assert.deepEqual(who(RPG, r), ['away', 'rounds']);
  assert.deepEqual(who(['points', 'rounds', 'games'], r), ['home', 'points']);
  assert.deepEqual(who(['games', 'points', 'rounds'], r), ['away', 'games']);
});
test('the fallback follows the order too, not a fixed one', () => {
  // rounds 1-1; home has more points, away has more games
  const r = [[[17, 0], [7, 10], [7, 10]], [[7, 10], [7, 10], [7, 10]]];
  const m = matchResult(RPG, rows(r));
  assert.deepEqual([m.home, m.away], [{ rounds: 1, points: 52, games: 1 }, { rounds: 1, points: 50, games: 5 }]);
  assert.deepEqual(who(['rounds', 'points', 'games'], r), ['home', 'points']);
  assert.deepEqual(who(['rounds', 'games', 'points'], r), ['away', 'games']);
});
test('level on everything, and no results: no winner', () => {
  assert.deepEqual(who(RPG, [[[10, 7]], [[7, 10]]]), [null, null]);
  assert.deepEqual(who(RPG, []), [null, null]);
});

test('match winner order: saved list wins, otherwise from win_condition', () => {
  assert.deepEqual(matchWinnerOrder({ win_condition: 'games_won', config: { match_winner_order: ['points', 'games', 'rounds'] } }), ['points', 'games', 'rounds']);
  assert.deepEqual(matchWinnerOrder({ win_condition: 'rounds_won', config: null }), RPG);
  assert.deepEqual(matchWinnerOrder({ win_condition: 'total_points', config: {} }), ['points', 'rounds', 'games']);
  assert.deepEqual(matchWinnerOrder({ win_condition: 'games_won', config: { match_winner_order: ['junk', 'games', 'games'] } }), ['games', 'rounds', 'points']);
});
test('standings: season totals by default, matches won first if chosen; the old saved list is ignored', () => {
  assert.deepEqual(standingsOrder({ win_condition: 'rounds_won', tiebreaker_order: ['points', 'head_to_head', 'playoff'] }), ['rounds', 'points', 'games', 'wins', 'head_to_head']);
  assert.deepEqual(standingsOrder({ win_condition: 'rounds_won', config: { standings_rank_by: 'matches' } }), ['wins', 'rounds', 'points', 'games', 'head_to_head']);
  assert.deepEqual(standingsOrder({ config: { match_winner_order: ['games', 'points', 'rounds'], standings_rank_by: 'junk' } }), ['games', 'points', 'rounds', 'wins', 'head_to_head']);
});
test('hall spreadsheet: 18 rounds / 1453 points ranks above 17 / 1554, whatever the match wins', () => {
  const t = [{ team_id: 1, team_name: 'FELT UP', wins: 4, total_points_for: 1554 }, { team_id: 2, team_name: 'NO TABLE CHALK', wins: 3, total_points_for: 1453 }];
  const m = [{ home_team_id: 1, away_team_id: 2, result: { home: { rounds: 17, games: 90 }, away: { rounds: 18, games: 88 }, winner: 'away' } }];
  assert.deepEqual(rankTeams(standingsOrder({ win_condition: 'rounds_won' }), t, m).map(x => x.team_id), [2, 1]);
  assert.deepEqual(rankTeams(standingsOrder({ win_condition: 'rounds_won', config: { standings_rank_by: 'matches' } }), t, m).map(x => x.team_id), [1, 2]);
});
test('saving rank by: kept when a page leaves it out, counted as a change when it differs', () => {
  const lg = { win_condition: 'rounds_won', config: { match_winner_order: RPG, standings_rank_by: 'matches' } };
  assert.deepEqual([nextScoring(lg, { config: {} }).rank_by, nextScoring(lg, { config: {} }).changed], ['matches', false]);
  assert.equal(nextScoring(lg, { config: { standings_rank_by: 'totals' } }).changed, true);
});
test('saving: win_condition follows the list; unrelated saves change nothing', () => {
  const lg = { win_condition: 'rounds_won', config: { match_winner_order: RPG } };
  const a = nextScoring(lg, { config: { match_winner_order: ['points', 'rounds', 'games'] }, win_condition: 'rounds_won' });
  assert.deepEqual([a.match, a.win_condition, a.changed], [['points', 'rounds', 'games'], 'total_points', true]);
  assert.equal(nextScoring(lg, { name: 'x', config: { player_order: 'random' } }).changed, false);
  assert.equal(nextScoring(lg, { win_condition: 'rounds_won', tiebreaker_order: ['points'] }).changed, false);
});
test('saving from an older page that only knows win_condition', () => {
  const lg = { win_condition: 'rounds_won', config: { match_winner_order: RPG } };
  const n = nextScoring(lg, { win_condition: 'games_won', config: { match_winner_order: RPG } });
  assert.deepEqual([n.match, n.win_condition], [['games', 'rounds', 'points'], 'games_won']);
});

const T = (team_id, wins, total_points_for) => ({ team_id, team_name: 'T' + team_id, wins, total_points_for });
const M = (home_team_id, away_team_id, hr, ar) => ({ home_team_id, away_team_id, result: { home: { rounds: hr, games: hr * 3 }, away: { rounds: ar, games: ar * 3 }, winner: hr > ar ? 'home' : ar > hr ? 'away' : null } });
const ranked = (o, t, m) => rankTeams(o, t, m).map(x => [x.team_id, x.rank]);
test('ranking follows the order given', () => {
  const t = [T(1, 2, 500), T(2, 2, 520), T(3, 1, 600)], m = [M(1, 2, 5, 1), M(3, 1, 2, 4), M(2, 3, 4, 2)];
  assert.deepEqual(ranked(['wins', 'rounds', 'points', 'head_to_head'], t, m), [[1, 1], [2, 2], [3, 3]]);
  assert.deepEqual(ranked(['wins', 'points', 'rounds', 'head_to_head'], t, m), [[2, 1], [1, 2], [3, 3]]);
  assert.deepEqual(ranked(['points', 'wins', 'rounds', 'head_to_head'], t, m), [[3, 1], [2, 2], [1, 3]]);
  assert.deepEqual(rankTeams(['wins'], t, m).map(x => [x.rounds_won, x.games_won]), [[9, 27], [5, 15], [4, 12]]);
});
test('head-to-head counts only matches between the level teams', () => {
  const t = [T(1, 2, 0), T(2, 2, 0), T(3, 0, 0)], m = [M(2, 1, 4, 2), M(1, 3, 6, 0), M(1, 3, 6, 0)];
  assert.deepEqual(ranked(['wins', 'head_to_head'], t, m), [[2, 1], [1, 2], [3, 3]]);
});
test('level on everything shares a rank', () => {
  assert.deepEqual(ranked(['wins', 'points'], [T(2, 1, 9), T(1, 1, 9), T(3, 0, 0)], []), [[1, 1], [2, 1], [3, 3]]);
});
