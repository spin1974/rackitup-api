// routes/player-swap.js — Player Swap: replace a wrongly entered player in an event, for any module that supports it.
// v0.2.1 · buildStamp 2027-01-01
// v0.2.1: League Format also moves the player's fees: payments, billed roster spots and the pro bono flag.
// v0.2.0: Try League, Round Robin, Chip Tournament and League Format added (Knockout's handler stays in routes/knockout.js).
//         Every player row gains `group_label` (tier / group / team) so the page can group the list the same way for all modules.
// v0.1.0: Knockout only.
// Mounted from server.js with:
//   const playerSwap = require('./routes/player-swap');
//   playerSwap.setHelpers({ computeTryLeagueMatchDeltas, computeRoundRobinStandings });
//   app.use(playerSwap);
// Needs migrations/2026-12-13_player_swap_audit.sql (the 'player_swapped' audit action) — run 2026-12-13.
//
// The page (halladmin/player-swap.html) is the same for every module; each module supplies a small handler object:
//   { label, listEvents(db, hallId), listPlayers(db, hallId, eventId), swapPlayer(client, req, eventId, fromId, toId) }
// swapPlayer runs inside the transaction opened here and does its own locking, checks, stats and audit row.
//
// The rule for every module (Chris, 2026-12-13): results, scores, ratings, races, handicaps, seeds stay exactly as
// played — only WHO played changes. So:
//   * every player-id column in the event's rows is relabelled from the wrong player to the right one;
//   * the right player must not already be anywhere in the event (409);
//   * events still in setup (League: draft) aren't offered — they have their own Remove / Add;
//   * on a finished event, the lifetime-stats contribution for this event moves from the wrong player to the right
//     one. Try League / Round Robin recompute it with the module's own stats function (the same one Finish uses), so
//     the numbers can't fork. Chip and Knockout keep it on the roster row. League Format's per-league player stats are
//     a full recompute from results, so the row is relabelled.
'use strict';

const express = require('express');
const router  = express.Router();

const pool = require('../db');
const { requireAuth, requireHallAuth, requireHallAdmin } = require('../middleware/auth');
const { logEventAudit } = require('../lib/audit');

// Stats functions that still live in server.js — injected at mount time (see the header) rather than duplicated.
const helpers = {};
router.setHelpers = h => Object.assign(helpers, h);
function needHelper(name) {
  if (typeof helpers[name] !== 'function') throw new Error(`player-swap: ${name} was not passed to setHelpers()`);
  return helpers[name];
}

function httpErr(status, message) { const e = new Error(message); e.status = status; return e; }

const route = fn => async (req, res) => {
  try {
    await fn(req, res);
  } catch (err) {
    const status = err.status || 500;
    if (status === 500) console.error('[player-swap]', err);
    res.status(status).json({ error: err.message });
  }
};

const intParam = (v, name) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) throw httpErr(400, `Invalid ${name}`);
  return n;
};

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Shared pieces
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

const fullName = p => `${p.first_name || ''} ${p.last_name || ''}`.trim();

// The replacement must be a live player in this hall.
async function getToPlayer(client, hallId, toId) {
  const r = await client.query(
    `SELECT player_id, first_name, last_name FROM player WHERE player_id = $1 AND poolhall_id = $2 AND deleted_at IS NULL`,
    [toId, hallId]
  );
  if (!r.rows.length) throw httpErr(404, 'Replacement player not found');
  return r.rows[0];
}

async function getFromPlayer(client, fromId) {
  const r = await client.query(`SELECT player_id, first_name, last_name FROM player WHERE player_id = $1`, [fromId]);
  return r.rows[0] || { player_id: fromId, first_name: 'Player', last_name: `#${fromId}` };
}

// Relabel every listed player column in `table` from → to, on rows matching `where` (which may use $3, $4 … from
// `params`). Returns the number of rows touched.
async function relabel(client, table, cols, where, params, fromId, toId) {
  const set = cols.map(c => `${c} = CASE WHEN ${c} = $1 THEN $2 ELSE ${c} END`).join(', ');
  const r = await client.query(
    `UPDATE ${table} SET ${set} WHERE (${where}) AND $1 IN (${cols.join(', ')})`,
    [fromId, toId, ...params]
  );
  return r.rowCount;
}

// Move one event's lifetime-stats contribution from → to on a cumulative per-(player, hall) stats table.
//   countCol: the "events played" counter. fields: { column: amount }. playedAt: when the event was played.
async function moveStats(client, { table, countCol, fields, hallId, fromId, toId, playedAt, hasUpdatedAt = false }) {
  const cols = Object.keys(fields);
  const vals = cols.map(c => Number(fields[c]) || 0);
  const touch = hasUpdatedAt ? ', updated_at = NOW()' : '';
  // Off the wrong player (never below zero) …
  await client.query(
    `UPDATE ${table} SET ${countCol} = GREATEST(${countCol} - 1, 0)
       ${cols.map((c, i) => `, ${c} = GREATEST(${c} - $${i + 3}, 0)`).join('')}${touch}
     WHERE player_id = $1 AND poolhall_id = $2`,
    [fromId, hallId, ...vals]
  );
  await client.query(`DELETE FROM ${table} WHERE player_id = $1 AND poolhall_id = $2 AND ${countCol} = 0`, [fromId, hallId]);
  // … onto the right one, the same way Finish adds it.
  const n = cols.length;
  await client.query(
    `INSERT INTO ${table} (player_id, poolhall_id, ${countCol}, ${cols.join(', ')}, last_played_at${hasUpdatedAt ? ', updated_at' : ''})
     VALUES ($1, $2, 1, ${cols.map((c, i) => `$${i + 3}`).join(', ')}, $${n + 3}${hasUpdatedAt ? ', NOW()' : ''})
     ON CONFLICT (player_id, poolhall_id) DO UPDATE SET
       ${countCol} = ${table}.${countCol} + 1,
       ${cols.map(c => `${c} = ${table}.${c} + EXCLUDED.${c}`).join(', ')},
       last_played_at = GREATEST(${table}.last_played_at, EXCLUDED.last_played_at)${touch}`,
    [toId, hallId, ...vals, playedAt || new Date()]
  );
}

async function audit(client, req, eventType, eventId, snapshot, summary) {
  await logEventAudit(client, { poolhallId: req.hallId, eventType, eventId, action: 'player_swapped', req, snapshot, detail: summary });
}

function summaryOf(eventId, event, from, to, extra) {
  return {
    event_id: eventId, event_name: event.name, event_status: event.status,
    from: { player_id: from.player_id, name: fullName(from) },
    to:   { player_id: to.player_id,   name: fullName(to) },
    ...extra
  };
}

const PLAYER_COLS = `p.first_name, p.last_name, p.home_town, p.hall_rating`;

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Try League — tryleague_sessions / tryleague_session_players / tryleague_matches; stats tryleague_player_stats
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
const tryLeague = {
  label: 'Try League',

  async listEvents(db, hallId) {
    const r = await db.query(
      `SELECT s.session_id AS event_id, s.name, s.status, s.created_at, s.started_at, s.finished_at,
              (SELECT COUNT(*)::int FROM tryleague_session_players sp WHERE sp.session_id = s.session_id) AS player_count
         FROM tryleague_sessions s
        WHERE s.poolhall_id = $1 AND s.status IN ('running', 'finished')
        ORDER BY COALESCE(s.finished_at, s.started_at, s.created_at) DESC LIMIT 200`,
      [hallId]
    );
    return r.rows;
  },

  async listPlayers(db, hallId, eventId) {
    const s = await db.query(`SELECT session_id, name, status FROM tryleague_sessions WHERE session_id = $1 AND poolhall_id = $2`, [eventId, hallId]);
    if (!s.rows.length) throw httpErr(404, 'Session not found');
    const r = await db.query(
      `SELECT sp.player_id, ${PLAYER_COLS},
              NULLIF(CONCAT_WS(' · ', 'Group ' || NULLIF(sp.group_name, ''), sp.side), '') AS group_label
         FROM tryleague_session_players sp JOIN player p ON p.player_id = sp.player_id
        WHERE sp.session_id = $1
        ORDER BY sp.group_name NULLS LAST, sp.side NULLS LAST, p.last_name, p.first_name`,
      [eventId]
    );
    return { event: { event_id: eventId, name: s.rows[0].name, status: s.rows[0].status }, players: r.rows };
  },

  async swapPlayer(client, req, eventId, fromId, toId) {
    const sR = await client.query(
      `SELECT session_id, poolhall_id, name, status, config, created_at, started_at, finished_at
         FROM tryleague_sessions WHERE session_id = $1 AND poolhall_id = $2 FOR UPDATE`,
      [eventId, req.hallId]
    );
    if (!sR.rows.length) throw httpErr(404, 'Session not found');
    const s = sR.rows[0];
    if (s.status === 'setup') throw httpErr(409, 'This session is still in setup — change the roster on its Players tab');
    const inFrom = await client.query(`SELECT 1 FROM tryleague_session_players WHERE session_id = $1 AND player_id = $2`, [eventId, fromId]);
    if (!inFrom.rows.length) throw httpErr(404, 'That player is not in this session');
    const to = await getToPlayer(client, req.hallId, toId);
    const dup = await client.query(
      `SELECT 1 FROM tryleague_session_players WHERE session_id = $1 AND player_id = $2
       UNION ALL SELECT 1 FROM tryleague_matches WHERE session_id = $1 AND $2 IN (p1_id, p2_id, breaker_id, winner_id) LIMIT 1`,
      [eventId, toId]
    );
    if (dup.rows.length) throw httpErr(409, `${fullName(to)} is already in this session`);
    const from = await getFromPlayer(client, fromId);

    await relabel(client, 'tryleague_session_players', ['player_id'], 'session_id = $3', [eventId], fromId, toId);
    const matches = await relabel(client, 'tryleague_matches', ['p1_id', 'p2_id', 'breaker_id', 'winner_id'], 'session_id = $3', [eventId], fromId, toId);

    let statsMoved = false;
    if (s.status === 'finished') {
      // Same rows and the same function upsertTryLeagueStats uses at Finish; a roster player with no scored games still
      // counted one session played.
      const rows = await client.query(
        `SELECT p1_id, p2_id, winner_id, is_rotate, score1, score2 FROM tryleague_matches
          WHERE session_id = $1 AND status = 'done' AND winner_id IS NOT NULL AND score1 IS NOT NULL`,
        [eventId]
      );
      const d = needHelper('computeTryLeagueMatchDeltas')(rows.rows).get(toId) || { wins: 0, losses: 0, points: 0 };
      await moveStats(client, {
        table: 'tryleague_player_stats', countCol: 'sessions_played', hallId: req.hallId, fromId, toId,
        fields: { total_wins: d.wins, total_losses: d.losses, total_points: d.points },
        playedAt: s.finished_at || s.started_at || s.created_at
      });
      statsMoved = true;
    }
    const summary = summaryOf(eventId, s, from, to, { matches_updated: matches, stats_moved: statsMoved });
    await audit(client, req, 'try_league', eventId, s, summary);
    return summary;
  }
};

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Round Robin — roundrobin_tournaments / roundrobin_tournament_players / roundrobin_matches; stats roundrobin_player_stats
// The roster row keeps its seed_rating (handicap is computed live from it) and its entry_token, so a printed sheet's QR
// still works and now enters scores for the right player.
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
const roundRobin = {
  label: 'Round Robin',

  async listEvents(db, hallId) {
    const r = await db.query(
      `SELECT t.tournament_id AS event_id, t.name, t.status, t.created_at, NULL::timestamptz AS started_at,
              CASE WHEN t.status = 'finished' THEN t.updated_at END AS finished_at,
              (SELECT COUNT(*)::int FROM roundrobin_tournament_players tp WHERE tp.tournament_id = t.tournament_id) AS player_count
         FROM roundrobin_tournaments t
        WHERE t.poolhall_id = $1 AND t.status IN ('running', 'finished')
        ORDER BY t.updated_at DESC LIMIT 200`,
      [hallId]
    );
    return r.rows;
  },

  async listPlayers(db, hallId, eventId) {
    const t = await db.query(`SELECT tournament_id, name, status FROM roundrobin_tournaments WHERE tournament_id = $1 AND poolhall_id = $2`, [eventId, hallId]);
    if (!t.rows.length) throw httpErr(404, 'Tournament not found');
    const r = await db.query(
      `SELECT tp.player_id, ${PLAYER_COLS}, tp.seed_rating,
              CASE WHEN tp.group_idx IS NULL THEN NULL ELSE 'Group ' || (tp.group_idx + 1) END AS group_label
         FROM roundrobin_tournament_players tp JOIN player p ON p.player_id = tp.player_id
        WHERE tp.tournament_id = $1
        ORDER BY tp.group_idx NULLS LAST, p.last_name, p.first_name`,
      [eventId]
    );
    return { event: { event_id: eventId, name: t.rows[0].name, status: t.rows[0].status }, players: r.rows };
  },

  async swapPlayer(client, req, eventId, fromId, toId) {
    const tR = await client.query(
      `SELECT tournament_id, poolhall_id, name, status, config, created_at, updated_at
         FROM roundrobin_tournaments WHERE tournament_id = $1 AND poolhall_id = $2 FOR UPDATE`,
      [eventId, req.hallId]
    );
    if (!tR.rows.length) throw httpErr(404, 'Tournament not found');
    const t = tR.rows[0];
    if (t.status === 'setup') throw httpErr(409, 'This tournament is still in setup — change the roster on its Players tab');
    const inFrom = await client.query(`SELECT 1 FROM roundrobin_tournament_players WHERE tournament_id = $1 AND player_id = $2`, [eventId, fromId]);
    if (!inFrom.rows.length) throw httpErr(404, 'That player is not in this tournament');
    const to = await getToPlayer(client, req.hallId, toId);
    const dup = await client.query(
      `SELECT 1 FROM roundrobin_tournament_players WHERE tournament_id = $1 AND player_id = $2
       UNION ALL SELECT 1 FROM roundrobin_matches WHERE tournament_id = $1 AND $2 IN (p1_id, p2_id, winner_id, entered_by_player_id) LIMIT 1`,
      [eventId, toId]
    );
    if (dup.rows.length) throw httpErr(409, `${fullName(to)} is already in this tournament`);
    const from = await getFromPlayer(client, fromId);

    await relabel(client, 'roundrobin_tournament_players', ['player_id'], 'tournament_id = $3', [eventId], fromId, toId);
    const matches = await relabel(client, 'roundrobin_matches', ['p1_id', 'p2_id', 'winner_id', 'entered_by_player_id'], 'tournament_id = $3', [eventId], fromId, toId);

    let statsMoved = false;
    if (t.status === 'finished') {
      // Same inputs and the same standings function the Finish route uses (it can't fork from what the hall saw).
      const players = await client.query(
        `SELECT rtp.player_id, rtp.group_idx, rtp.seed_rating, p.first_name, p.last_name, p.hall_rating
           FROM roundrobin_tournament_players rtp JOIN player p ON p.player_id = rtp.player_id
          WHERE rtp.tournament_id = $1`,
        [eventId]
      );
      const rows = await client.query(
        `SELECT match_id, group_idx, round_num, match_num, p1_id, p2_id, score1, score2, winner_id, is_bye, is_makeup, status
           FROM roundrobin_matches WHERE tournament_id = $1`,
        [eventId]
      );
      const standings = needHelper('computeRoundRobinStandings')(t.config || {}, players.rows, rows.rows);
      let mine = null;
      for (const g of standings.groups || []) for (const p of g.players || []) if (p.player_id === toId) mine = p;
      if (mine) {
        await moveStats(client, {
          table: 'roundrobin_player_stats', countCol: 'tournaments', hallId: req.hallId, fromId, toId, hasUpdatedAt: true,
          fields: { wins: mine.wins, losses: mine.losses, byes: mine.byes, ball_points: mine.ball_points, handicap_points: mine.handicap_bonus },
          playedAt: t.updated_at
        });
        statsMoved = true;
      }
    }
    const summary = summaryOf(eventId, t, from, to, { matches_updated: matches, stats_moved: statsMoved });
    await audit(client, req, 'round_robin', eventId, t, summary);
    return summary;
  }
};

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Chip Tournament — chip_tournaments / chip_tournament_players / chip_matches; stats chip_player_stats
// One Off events are never listed: their players are guests that vanish at Finish.
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
const chip = {
  label: 'Chip Tournament',

  async listEvents(db, hallId) {
    const r = await db.query(
      `SELECT t.tournament_id AS event_id, t.name, t.status, t.created_at, t.started_at, t.finished_at,
              (SELECT COUNT(*)::int FROM chip_tournament_players tp WHERE tp.tournament_id = t.tournament_id) AS player_count
         FROM chip_tournaments t
        WHERE t.poolhall_id = $1 AND t.status IN ('running', 'finished') AND t.is_one_off = false
        ORDER BY COALESCE(t.finished_at, t.started_at, t.created_at) DESC LIMIT 200`,
      [hallId]
    );
    return r.rows;
  },

  async listPlayers(db, hallId, eventId) {
    const t = await db.query(
      `SELECT tournament_id, name, status FROM chip_tournaments WHERE tournament_id = $1 AND poolhall_id = $2 AND is_one_off = false`,
      [eventId, hallId]
    );
    if (!t.rows.length) throw httpErr(404, 'Tournament not found');
    const r = await db.query(
      `SELECT tp.player_id, ${PLAYER_COLS}, NULL AS group_label, tp.finish_position AS place
         FROM chip_tournament_players tp JOIN player p ON p.player_id = tp.player_id
        WHERE tp.tournament_id = $1
        ORDER BY tp.finish_position NULLS LAST, p.last_name, p.first_name`,
      [eventId]
    );
    return { event: { event_id: eventId, name: t.rows[0].name, status: t.rows[0].status }, players: r.rows };
  },

  async swapPlayer(client, req, eventId, fromId, toId) {
    const tR = await client.query(
      `SELECT tournament_id, poolhall_id, name, status, config, is_one_off, created_at, started_at, finished_at
         FROM chip_tournaments WHERE tournament_id = $1 AND poolhall_id = $2 FOR UPDATE`,
      [eventId, req.hallId]
    );
    if (!tR.rows.length) throw httpErr(404, 'Tournament not found');
    const t = tR.rows[0];
    if (t.is_one_off) throw httpErr(409, 'One Off tournaments use guest players and can’t be swapped');
    if (t.status === 'setup') throw httpErr(409, 'This tournament is still in setup — change the roster on its Players tab');
    const fromRow = await client.query(
      `SELECT status, wins, losses, rebuys, payout FROM chip_tournament_players WHERE tournament_id = $1 AND player_id = $2`,
      [eventId, fromId]
    );
    if (!fromRow.rows.length) throw httpErr(404, 'That player is not in this tournament');
    const to = await getToPlayer(client, req.hallId, toId);
    const dup = await client.query(
      `SELECT 1 FROM chip_tournament_players WHERE tournament_id = $1 AND player_id = $2
       UNION ALL SELECT 1 FROM chip_matches WHERE tournament_id = $1 AND $2 IN (p1_id, p2_id, breaker_id, winner_id, loser_id) LIMIT 1`,
      [eventId, toId]
    );
    if (dup.rows.length) throw httpErr(409, `${fullName(to)} is already in this tournament`);
    const from = await getFromPlayer(client, fromId);

    await relabel(client, 'chip_tournament_players', ['player_id'], 'tournament_id = $3', [eventId], fromId, toId);
    const matches = await relabel(client, 'chip_matches', ['p1_id', 'p2_id', 'breaker_id', 'winner_id', 'loser_id'], 'tournament_id = $3', [eventId], fromId, toId);

    // Finish only counted champion / eliminated rows, from the roster row's own totals.
    let statsMoved = false;
    const f = fromRow.rows[0];
    if (t.status === 'finished' && (f.status === 'champion' || f.status === 'eliminated')) {
      await moveStats(client, {
        table: 'chip_player_stats', countCol: 'tournaments_played', hallId: req.hallId, fromId, toId,
        fields: { total_wins: f.wins, total_losses: f.losses, total_rebuys: f.rebuys, total_earnings: f.payout || 0 },
        playedAt: t.finished_at || t.started_at || t.created_at
      });
      statsMoved = true;
    }
    const summary = summaryOf(eventId, t, from, to, { matches_updated: matches, stats_moved: statsMoved });
    await audit(client, req, 'chip_tournament', eventId, t, summary);
    return summary;
  }
};

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// League Format — the "event" is a league (season). Active and completed leagues only: draft leagues edit their teams
// on the Teams tab, and archived leagues are a permanent record (their archive summary is a snapshot).
// Player ids live in team_players, league_matchup_results (every row, current or superseded), league_match_substitutions,
// league_match_captains and league_team_rating_snapshots.player_ratings (jsonb). Team standings don't hold players.
// player_league_stats is a full recompute from results, so the row is simply relabelled.
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
const league = {
  label: 'League Format',

  async listEvents(db, hallId) {
    const r = await db.query(
      `SELECT l.id AS event_id, CONCAT_WS(' — ', l.name, l.season_label) AS name,
              CASE l.status WHEN 'active' THEN 'running' ELSE 'finished' END AS status,
              l.created_at, l.start_date AS started_at, CASE WHEN l.status = 'completed' THEN l.updated_at END AS finished_at,
              (SELECT COUNT(DISTINCT tp.player_id)::int FROM team_players tp JOIN teams t ON t.id = tp.team_id WHERE t.league_id = l.id) AS player_count
         FROM leagues l
        WHERE l.poolhall_id = $1 AND l.status IN ('active', 'completed')
        ORDER BY l.updated_at DESC LIMIT 200`,
      [hallId]
    );
    return r.rows;
  },

  async listPlayers(db, hallId, eventId) {
    const l = await db.query(
      `SELECT id, CONCAT_WS(' — ', name, season_label) AS name, status FROM leagues WHERE id = $1 AND poolhall_id = $2`, [eventId, hallId]
    );
    if (!l.rows.length) throw httpErr(404, 'League not found');
    const r = await db.query(
      `SELECT tp.player_id, ${PLAYER_COLS}, t.name AS group_label,
              CASE WHEN tp.role = 'regular' THEN NULL ELSE tp.role END AS role,
              tp.left_date
         FROM team_players tp JOIN teams t ON t.id = tp.team_id JOIN player p ON p.player_id = tp.player_id
        WHERE t.league_id = $1
        ORDER BY t.name, tp.sort_order NULLS LAST, p.last_name, p.first_name`,
      [eventId]
    );
    return {
      event: { event_id: eventId, name: l.rows[0].name, status: l.rows[0].status === 'active' ? 'running' : 'finished' },
      players: r.rows
    };
  },

  async swapPlayer(client, req, eventId, fromId, toId) {
    const lR = await client.query(
      `SELECT id, poolhall_id, name, season_label, status, created_at, updated_at FROM leagues WHERE id = $1 AND poolhall_id = $2 FOR UPDATE`,
      [eventId, req.hallId]
    );
    if (!lR.rows.length) throw httpErr(404, 'League not found');
    const l = lR.rows[0];
    if (l.status === 'draft') throw httpErr(409, 'This league is still a draft — change its teams on the Teams tab');
    if (l.status === 'archived') throw httpErr(409, 'This league is archived — its season summary is a permanent record');
    const inFrom = await client.query(
      `SELECT 1 FROM team_players tp JOIN teams t ON t.id = tp.team_id WHERE t.league_id = $1 AND tp.player_id = $2 LIMIT 1`,
      [eventId, fromId]
    );
    if (!inFrom.rows.length) throw httpErr(404, 'That player is not on a team in this league');
    const to = await getToPlayer(client, req.hallId, toId);
    // "Anywhere in the league" includes a day-of sub or acting captain, not just the rosters.
    const dup = await client.query(
      `SELECT 1 FROM team_players tp JOIN teams t ON t.id = tp.team_id WHERE t.league_id = $1 AND tp.player_id = $2
       UNION ALL SELECT 1 FROM league_matchup_results r JOIN league_matchups m ON m.id = r.league_matchup_id
                  WHERE m.league_id = $1 AND $2 IN (r.home_player_id, r.away_player_id)
       UNION ALL SELECT 1 FROM league_match_substitutions s JOIN league_matchups m ON m.id = s.league_matchup_id
                  WHERE m.league_id = $1 AND $2 IN (s.rostered_player_id, s.sub_player_id)
       UNION ALL SELECT 1 FROM league_match_captains c JOIN league_matchups m ON m.id = c.league_matchup_id
                  WHERE m.league_id = $1 AND c.acting_player_id = $2
       UNION ALL SELECT 1 FROM player_league_stats WHERE league_id = $1 AND player_id = $2
       LIMIT 1`,
      [eventId, toId]
    );
    if (dup.rows.length) throw httpErr(409, `${fullName(to)} is already in this league`);
    const from = await getFromPlayer(client, fromId);

    const inLeague = 'league_matchup_id IN (SELECT id FROM league_matchups WHERE league_id = $3)';
    const roster = await relabel(client, 'team_players', ['player_id'], 'team_id IN (SELECT id FROM teams WHERE league_id = $3)', [eventId], fromId, toId);
    const results = await relabel(client, 'league_matchup_results', ['home_player_id', 'away_player_id'], inLeague, [eventId], fromId, toId);
    const subs = await relabel(client, 'league_match_substitutions', ['rostered_player_id', 'sub_player_id'], inLeague, [eventId], fromId, toId);
    const captains = await relabel(client, 'league_match_captains', ['acting_player_id'], inLeague, [eventId], fromId, toId);
    const snaps = await client.query(
      `UPDATE league_team_rating_snapshots SET player_ratings = (
         SELECT COALESCE(jsonb_agg(CASE WHEN (e->>'player_id')::int = $2 THEN jsonb_set(e, '{player_id}', to_jsonb($3::int)) ELSE e END), '[]'::jsonb)
           FROM jsonb_array_elements(player_ratings) e)
        WHERE league_id = $1 AND player_ratings @> jsonb_build_array(jsonb_build_object('player_id', $2::int))`,
      [eventId, fromId, toId]
    );
    const stats = await client.query(
      `UPDATE player_league_stats SET player_id = $3, updated_at = NOW() WHERE league_id = $1 AND player_id = $2`,
      [eventId, fromId, toId]
    );
    // Fees follow the player: what was paid and owed was for this roster spot.
    const payments = await relabel(client, 'league_payments', ['player_id'], 'league_id = $3', [eventId], fromId, toId);
    await relabel(client, 'league_fee_stints', ['player_id'], 'league_id = $3', [eventId], fromId, toId);
    await client.query(
      `UPDATE leagues SET config = jsonb_set(config, '{fees,pro_bono_player_ids}', (
         SELECT COALESCE(jsonb_agg(CASE WHEN e = to_jsonb($2::int) THEN to_jsonb($3::int) ELSE e END), '[]'::jsonb)
           FROM jsonb_array_elements(config->'fees'->'pro_bono_player_ids') e))
        WHERE id = $1 AND config->'fees'->'pro_bono_player_ids' @> to_jsonb($2::int)`,
      [eventId, fromId, toId]
    );
    const ev = { name: [l.name, l.season_label].filter(Boolean).join(' — '), status: l.status };
    const summary = summaryOf(eventId, ev, from, to, {
      roster_rows: roster, results_updated: results, subs_updated: subs, captains_updated: captains,
      rating_snapshots_updated: snaps.rowCount, stats_moved: stats.rowCount > 0, payments_moved: payments
    });
    await audit(client, req, 'league', eventId, l, summary);
    return summary;
  }
};

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Routes
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

// Order here = order in the page's Module list.
const MODULES = {
  knockout:   require('./knockout')._swap,
  roundrobin: roundRobin,
  chip:       chip,
  tryleague:  tryLeague,
  league:     league
};

function moduleFor(key) {
  if (!Object.prototype.hasOwnProperty.call(MODULES, key)) throw httpErr(404, 'Player swap is not available for that module');
  return MODULES[key];
}

router.get('/hall/player-swap/modules', requireAuth, requireHallAuth, route(async (req, res) => {
  res.json({ modules: Object.entries(MODULES).map(([key, m]) => ({ key, label: m.label })) });
}));

router.get('/hall/player-swap/:module/events', requireAuth, requireHallAuth, route(async (req, res) => {
  const m = moduleFor(req.params.module);
  res.json({ events: await m.listEvents(pool, req.hallId) });
}));

router.get('/hall/player-swap/:module/events/:eventId/players', requireAuth, requireHallAuth, route(async (req, res) => {
  const m = moduleFor(req.params.module);
  res.json(await m.listPlayers(pool, req.hallId, intParam(req.params.eventId, 'event')));
}));

// Swap: { from_player_id, to_player_id }.
router.post('/hall/player-swap/:module/events/:eventId', requireAuth, requireHallAdmin, route(async (req, res) => {
  const m = moduleFor(req.params.module);
  const eventId = intParam(req.params.eventId, 'event');
  const fromId = intParam(req.body.from_player_id, 'from_player_id');
  const toId = intParam(req.body.to_player_id, 'to_player_id');
  if (fromId === toId) throw httpErr(400, 'Pick a different player to swap in');
  const client = await pool.connect();
  let summary;
  try {
    await client.query('BEGIN');
    summary = await m.swapPlayer(client, req, eventId, fromId, toId);
    await client.query('COMMIT');
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (e) { /* no open transaction */ }
    throw err;
  } finally {
    client.release();
  }
  res.json({ swapped: summary, ...(await m.listPlayers(pool, req.hallId, eventId)) });
}));

module.exports = router;
