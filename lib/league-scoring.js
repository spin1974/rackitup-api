// lib/league-scoring.js — who won a League match, and how teams rank (pure: no DB, no Express). v0.7.0 · 2027-01-01
// Tests: node --test test/league-scoring.test.js
//
// Match Winner Order: set per league (League Setup, step 4 / Settings tab) in leagues.config.match_winner_order, any order of
// 'rounds', 'points', 'games'. The first one that isn't level decides. The default below is ONLY for leagues that never saved one.
//
// Rank Teams By: set per league in leagues.config.standings_rank_by. Both use the league's own Match Winner Order:
//   'totals'   (default) season totals in that order, so a team keeps the rounds it won in a match it lost. With rounds first
//              this is the hall spreadsheet's rule: total rounds, then total points.
//   'matches'  matches won first, then the season totals.
// leagues.tiebreaker_order is an old column that nothing reads.
//
// leagues.win_condition is kept equal to the first Match Winner item. An older page that still sends win_condition on its own
// moves that item to the top.
//
// Pages never work any of this out themselves: they show what the API returns.
'use strict';

const MATCH_KEYS = ['rounds', 'points', 'games'];
const RANK_BY = ['totals', 'matches'];
const WIN_CONDITION_KEY = { rounds_won: 'rounds', total_points: 'points', games_won: 'games' };
const KEY_WIN_CONDITION = { rounds: 'rounds_won', points: 'total_points', games: 'games_won' };

const known = (list, keys) => Array.isArray(list) ? [...new Set(list.filter(k => keys.includes(k)))] : [];
const complete = (list, keys) => [...list, ...keys.filter(k => !list.includes(k))];
const toFront = (key, list) => [key, ...list.filter(k => k !== key)];
const sameOrder = (a, b) => a.length === b.length && a.every((k, i) => k === b[i]);

// The league's Match Winner Order. Never saved: win_condition first, then rounds, points, games.
function matchWinnerOrder(league) {
  const saved = known(league.config && league.config.match_winner_order, MATCH_KEYS);
  if (saved.length) return complete(saved, MATCH_KEYS);
  return toFront(WIN_CONDITION_KEY[league.win_condition] || 'games', MATCH_KEYS);
}

function standingsRankBy(league) {
  const saved = league.config && league.config.standings_rank_by;
  return RANK_BY.includes(saved) ? saved : RANK_BY[0];
}

// How this league's teams are ranked. Always worked out from the two settings, never saved.
function standingsOrder(league) {
  const totals = matchWinnerOrder(league);
  return standingsRankBy(league) === 'matches' ? ['wins', ...totals, 'head_to_head'] : [...totals, 'wins', 'head_to_head'];
}

// What both settings become when `body` is saved over `league`.
function nextScoring(league, body) {
  const current = matchWinnerOrder(league);
  const sent = known(body.config && body.config.match_winner_order, MATCH_KEYS);
  let match = sent.length ? complete(sent, MATCH_KEYS) : current;
  const key = WIN_CONDITION_KEY[body.win_condition];
  if (key && sameOrder(match, current) && key !== match[0]) match = toFront(key, match);
  // A page that doesn't know about rank_by leaves it out; keep what is stored.
  const sentRankBy = body.config && body.config.standings_rank_by;
  const rank_by = RANK_BY.includes(sentRankBy) ? sentRankBy : standingsRankBy(league);
  return {
    match, rank_by,
    win_condition: KEY_WIN_CONDITION[match[0]],
    changed: !sameOrder(match, current) || rank_by !== standingsRankBy(league)
  };
}

// order: a Match Winner Order. rows: current results only, [{ round_number, home_score, away_score, is_ero, is_reverse_ero }]
// A round goes to the team with more points in it. A level round counts for neither side.
// EROs (winner broke and ran out) and reverse EROs (the breaker came up dry and the other player ran out) are counted for
// the winner of the game; they never decide a match.
// -> { home: { rounds, points, games, eros, reverse_eros }, away: {...}, order, winner: 'home' | 'away' | null, decided_by: one of order | null }
function matchResult(order, rows) {
  const home = { rounds: 0, points: 0, games: 0, eros: 0, reverse_eros: 0 };
  const away = { rounds: 0, points: 0, games: 0, eros: 0, reverse_eros: 0 };
  const rounds = new Map();
  for (const r of rows) {
    const h = Number(r.home_score), a = Number(r.away_score);
    home.points += h;
    away.points += a;
    if (h > a) home.games++;
    else if (a > h) away.games++;
    if (r.is_ero) (h > a ? home : away).eros++;
    if (r.is_reverse_ero) (h > a ? home : away).reverse_eros++;
    const t = rounds.get(r.round_number) || { h: 0, a: 0 };
    t.h += h;
    t.a += a;
    rounds.set(r.round_number, t);
  }
  for (const t of rounds.values()) {
    if (t.h > t.a) home.rounds++;
    else if (t.a > t.h) away.rounds++;
  }
  for (const key of order) {
    if (home[key] !== away[key]) return { home, away, order, winner: home[key] > away[key] ? 'home' : 'away', decided_by: key };
  }
  return { home, away, order, winner: null, decided_by: null };
}

// order: from standingsOrder(). teams: [{ team_id, team_name }]
// matches: [{ home_team_id, away_team_id, result: matchResult(...) }] for the completed nights.
// -> one row per team that has played, in ranking order, with everything counted from `matches`:
//    wins, losses, ties, rounds_won, games_won, eros, reverse_eros, total_points_for, total_points_against, rank (level on everything = same rank, listed by name)
function rankTeams(order, teams, matches) {
  const totals = new Map();
  const add = (id, mine, theirs, outcome) => {
    const t = totals.get(id) || { wins: 0, losses: 0, ties: 0, rounds_won: 0, games_won: 0, eros: 0, reverse_eros: 0, total_points_for: 0, total_points_against: 0 };
    t[outcome]++;
    t.rounds_won += mine.rounds;
    t.games_won += mine.games;
    t.eros += mine.eros || 0;
    t.reverse_eros += mine.reverse_eros || 0;
    t.total_points_for += mine.points;
    t.total_points_against += theirs.points;
    totals.set(id, t);
  };
  for (const m of matches) {
    const { home, away, winner } = m.result;
    add(m.home_team_id, home, away, winner === 'home' ? 'wins' : winner ? 'losses' : 'ties');
    add(m.away_team_id, away, home, winner === 'away' ? 'wins' : winner ? 'losses' : 'ties');
  }
  const rows = teams.filter(t => totals.has(t.team_id)).map(t => ({ ...t, ...totals.get(t.team_id) }));

  // Head-to-head: match wins minus losses, counting only matches between the teams still level.
  const headToHead = group => {
    const net = new Map(group.map(t => [t.team_id, 0]));
    for (const m of matches) {
      if (!m.result.winner || !net.has(m.home_team_id) || !net.has(m.away_team_id)) continue;
      const d = m.result.winner === 'home' ? 1 : -1;
      net.set(m.home_team_id, net.get(m.home_team_id) + d);
      net.set(m.away_team_id, net.get(m.away_team_id) - d);
    }
    return t => net.get(t.team_id);
  };
  // Splits a level group by the first key, then settles each part that is still level with the keys left.
  const settle = (group, keys) => {
    if (group.length < 2 || !keys.length) return [group];
    const [key, ...rest] = keys;
    const value = key === 'wins' ? t => t.wins
      : key === 'rounds' ? t => t.rounds_won
      : key === 'games' ? t => t.games_won
      : key === 'points' ? t => t.total_points_for
      : headToHead(group);
    const parts = new Map();
    for (const t of group) parts.set(value(t), [...(parts.get(value(t)) || []), t]);
    return [...parts.keys()].sort((a, b) => b - a).flatMap(v => settle(parts.get(v), rest));
  };
  const out = [];
  for (const level of settle(rows, order)) {
    const rank = out.length + 1;
    level.sort((a, b) => String(a.team_name).localeCompare(String(b.team_name)));
    for (const t of level) out.push({ ...t, rank });
  }
  return out;
}

module.exports = { matchWinnerOrder, standingsOrder, standingsRankBy, nextScoring, matchResult, rankTeams };
