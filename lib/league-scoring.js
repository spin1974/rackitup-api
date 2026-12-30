// lib/league-scoring.js — who won a League match, and how teams rank (pure: no DB, no Express). v0.2.0 · 2026-12-29
// Tests: node --test test/league-scoring.test.js
//
// Both orders come from the league's own settings (League Setup, step 4 / Settings tab):
//   Match Winner Order   leagues.config.match_winner_order   any order of 'rounds', 'points', 'games'
//   Standings Order      leagues.tiebreaker_order            any order of 'wins', 'rounds', 'points', 'head_to_head'
// The first one that isn't level decides. The defaults below are ONLY for leagues that never saved a list.
//
// leagues.win_condition is kept equal to the first Match Winner item. An older page that still sends win_condition on its own
// moves that item to the top.
//
// Pages never work any of this out themselves: they show what the API returns.
'use strict';

const MATCH_KEYS = ['rounds', 'points', 'games'];
const STANDINGS_KEYS = ['wins', 'rounds', 'points', 'head_to_head'];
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

// The league's Standings Order. Lists saved by the old wizard left 'wins' out (it was hidden, always first) and could hold
// 'playoff', which nothing can work out yet.
function standingsOrder(league) {
  const saved = known(league.tiebreaker_order, STANDINGS_KEYS);
  return complete(saved.length && !saved.includes('wins') ? ['wins', ...saved] : saved, STANDINGS_KEYS);
}

// What both orders become when `body` is saved over `league`.
function nextOrders(league, body) {
  const current = matchWinnerOrder(league);
  const sent = known(body.config && body.config.match_winner_order, MATCH_KEYS);
  let match = sent.length ? complete(sent, MATCH_KEYS) : current;
  const key = WIN_CONDITION_KEY[body.win_condition];
  if (key && sameOrder(match, current) && key !== match[0]) match = toFront(key, match);
  const standings = Array.isArray(body.tiebreaker_order) ? standingsOrder(body) : standingsOrder(league);
  return {
    match, standings,
    win_condition: KEY_WIN_CONDITION[match[0]],
    changed: !sameOrder(match, current) || !sameOrder(standings, standingsOrder(league))
  };
}

// order: a Match Winner Order. rows: current results only, [{ round_number, home_score, away_score }]
// A round goes to the team with more points in it. A level round counts for neither side.
// -> { home: { rounds, points, games }, away: {...}, order, winner: 'home' | 'away' | null, decided_by: one of order | null }
function matchResult(order, rows) {
  const home = { rounds: 0, points: 0, games: 0 };
  const away = { rounds: 0, points: 0, games: 0 };
  const rounds = new Map();
  for (const r of rows) {
    const h = Number(r.home_score), a = Number(r.away_score);
    home.points += h;
    away.points += a;
    if (h > a) home.games++;
    else if (a > h) away.games++;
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

// order: a Standings Order. teams: league_standings rows (team_id, team_name, wins, total_points_for).
// matches: [{ home_team_id, away_team_id, result: matchResult(...) }] for the completed nights.
// -> the same rows in ranking order, each with rounds_won and rank (level on everything = same rank, listed by name)
function rankTeams(order, teams, matches) {
  const roundsWon = new Map();
  const add = (id, n) => roundsWon.set(id, (roundsWon.get(id) || 0) + n);
  for (const m of matches) {
    add(m.home_team_id, m.result.home.rounds);
    add(m.away_team_id, m.result.away.rounds);
  }
  const rows = teams.map(t => ({ ...t, rounds_won: roundsWon.get(t.team_id) || 0 }));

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
    const value = key === 'wins' ? t => Number(t.wins)
      : key === 'rounds' ? t => t.rounds_won
      : key === 'points' ? t => Number(t.total_points_for)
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

module.exports = { matchWinnerOrder, standingsOrder, nextOrders, matchResult, rankTeams };
