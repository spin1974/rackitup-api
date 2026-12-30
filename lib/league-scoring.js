// lib/league-scoring.js — who won a League match (pure: no DB, no Express). v0.1.0 · 2026-12-29
// Tests: node --test test/league-scoring.test.js
//
// The league's win_condition decides first. If that is level, fall through the rest of rounds -> points -> games.
//   rounds_won    rounds, points, games
//   total_points  points, rounds, games
//   games_won     games, rounds, points
// A round goes to the team with more points in it. A level round counts for neither side.
//
// tournaments/league-management.html carries a copy of matchResult() for the History tab. The API's answer (what goes into
// league_standings) is the one that counts. CHANGE BOTH TOGETHER.
'use strict';

const FALLBACK_ORDER = ['rounds', 'points', 'games'];
const PRIMARY = { rounds_won: 'rounds', total_points: 'points', games_won: 'games' };

// rows: current results only, [{ round_number, home_score, away_score }]
// -> { home: { rounds, points, games }, away: {...}, primary, winner: 'home' | 'away' | null, decided_by: 'rounds' | 'points' | 'games' | null }
function matchResult(winCondition, rows) {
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
  const primary = PRIMARY[winCondition] || 'games';
  for (const key of [primary, ...FALLBACK_ORDER.filter(k => k !== primary)]) {
    if (home[key] !== away[key]) return { home, away, primary, winner: home[key] > away[key] ? 'home' : 'away', decided_by: key };
  }
  return { home, away, primary, winner: null, decided_by: null };
}

module.exports = { matchResult };
