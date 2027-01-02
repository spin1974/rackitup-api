// routes/league-templates.js — League templates, and bringing teams forward from a past league. Hall admins only.
// v0.1.0 · buildStamp 2027-01-01
// Mounted from server.js. Needs 2027-01-01_league_templates.sql (league_templates, leagues.template_id).
//
// A template is a COPY of a league's settings, never a link: changing it later doesn't touch any league made from it.
//   Copied:        playing night, team size, matches, ratings, scoring and ranking, handicap, tables, schedule type, playoffs, fee amounts.
//   Never copied:  season label, dates, skip dates, teams, players, pro bono players, schedule, scores, payments.
// Bringing teams forward is separate, so either can be used without the other.
'use strict';

const express = require('express');
const router  = express.Router();
const pool = require('../db');
const { requireAuth, requireHallAdmin } = require('../middleware/auth');
const { matchWinnerOrder, standingsRankBy } = require('../lib/league-scoring');
const { owingFor } = require('./league-fees');

// leagues columns a template carries. Every other column is per-season or unused.
const COLUMNS = ['playing_day', 'players_per_team', 'matches_per_night', 'preferred_rating_type', 'rating_enforcement', 'win_condition',
  'bye_handling', 'has_playoffs', 'playoff_format', 'leaderboard_default', 'player_lb_default', 'schedule_type'];

function httpErr(status, message) { const e = new Error(message); e.status = status; return e; }
const route = fn => async (req, res) => {
  try { await fn(req, res); }
  catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'There is already a template with that name' });
    if (!err.status) console.error('[league-templates]', err);
    res.status(err.status || 500).json({ error: err.message });
  }
};
const intId = (v, name) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) throw httpErr(400, `Invalid ${name}`);
  return n;
};
const text = (v, max) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : null);
const isDate = s => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(Date.parse(s + 'T00:00:00Z'));

async function inTransaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const out = await fn(client);
    await client.query('COMMIT');
    return out;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally { client.release(); }
}
async function hallLeague(db, id, hallId, lock) {
  const r = await db.query(`SELECT * FROM leagues WHERE id = $1 AND poolhall_id = $2${lock ? ' FOR UPDATE' : ''}`, [intId(id, 'league id'), hallId]);
  if (!r.rows.length) throw httpErr(404, 'League not found');
  return r.rows[0];
}

// The settings a template keeps. config is copied whole, so a setting added later is carried without touching this file;
// anything in it that belongs to one season must be dropped here.
function snapshot(league) {
  const config = { ...(league.config || {}), match_winner_order: matchWinnerOrder(league), standings_rank_by: standingsRankBy(league) };
  if (config.fees) config.fees = { ...config.fees, pro_bono_player_ids: [] };
  return { league_name: league.name, columns: Object.fromEntries(COLUMNS.map(c => [c, league[c]])), config };
}

const LIST = `SELECT t.id, t.name, t.settings, t.updated_at, CONCAT_WS(' — ', l.name, l.season_label) AS source_league
                FROM league_templates t LEFT JOIN leagues l ON l.id = t.source_league_id`;

router.get('/hall/league-templates', requireAuth, requireHallAdmin, route(async (req, res) => {
  const r = await pool.query(`${LIST} WHERE t.poolhall_id = $1 ORDER BY lower(t.name)`, [req.hallId]);
  res.json({ templates: r.rows });
}));

// Save a league's settings as a new template. The league remembers it, so Settings offers to update the same one next time.
router.post('/hall/league-templates', requireAuth, requireHallAdmin, route(async (req, res) => {
  const name = text(req.body.name, 120);
  if (!name) throw httpErr(400, 'Enter a name for the template');
  const id = await inTransaction(async client => {
    const league = await hallLeague(client, req.body.league_id, req.hallId, true);
    const r = await client.query(
      `INSERT INTO league_templates (poolhall_id, name, settings, source_league_id, created_by_user_id) VALUES ($1, $2, $3, $4, $5) RETURNING id`,
      [req.hallId, name, JSON.stringify(snapshot(league)), league.id, req.user.user_id]);
    await client.query(`UPDATE leagues SET template_id = $1 WHERE id = $2`, [r.rows[0].id, league.id]);
    return r.rows[0].id;
  });
  res.status(201).json({ template: (await pool.query(`${LIST} WHERE t.id = $1`, [id])).rows[0] });
}));

// Overwrite a template with a league's current settings.
router.put('/hall/league-templates/:id', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intId(req.params.id, 'template id');
  await inTransaction(async client => {
    const league = await hallLeague(client, req.body.league_id, req.hallId, true);
    const r = await client.query(
      `UPDATE league_templates SET settings = $1, source_league_id = $2, updated_at = NOW() WHERE id = $3 AND poolhall_id = $4`,
      [JSON.stringify(snapshot(league)), league.id, id, req.hallId]);
    if (!r.rowCount) throw httpErr(404, 'Template not found');
    await client.query(`UPDATE leagues SET template_id = $1 WHERE id = $2`, [id, league.id]);
  });
  res.json({ template: (await pool.query(`${LIST} WHERE t.id = $1`, [id])).rows[0] });
}));

router.delete('/hall/league-templates/:id', requireAuth, requireHallAdmin, route(async (req, res) => {
  const r = await pool.query(`DELETE FROM league_templates WHERE id = $1 AND poolhall_id = $2`, [intId(req.params.id, 'template id'), req.hallId]);
  if (!r.rowCount) throw httpErr(404, 'Template not found');
  res.json({ deleted: true });
}));

// Create a draft league from a template. Body: { name, season_label, playing_day?, start_date, end_date, skip_dates }
router.post('/hall/league-templates/:id/leagues', requireAuth, requireHallAdmin, route(async (req, res) => {
  const b = req.body || {};
  const name = text(b.name, 120);
  if (!name) throw httpErr(400, 'League name is required');
  if (!isDate(b.start_date) || !isDate(b.end_date)) throw httpErr(400, 'Start and end dates are required');
  if (b.start_date >= b.end_date) throw httpErr(400, 'End date must be after start date');
  const t = (await pool.query(`SELECT id, settings FROM league_templates WHERE id = $1 AND poolhall_id = $2`, [intId(req.params.id, 'template id'), req.hallId])).rows[0];
  if (!t) throw httpErr(404, 'Template not found');

  // Only known columns, and only ones the template has: a column added after it was saved takes the database default.
  const saved = t.settings.columns || {};
  const values = { ...Object.fromEntries(COLUMNS.filter(c => saved[c] != null).map(c => [c, saved[c]])) };
  if (text(b.playing_day, 20)) values.playing_day = b.playing_day.trim();
  Object.assign(values, {
    poolhall_id: req.hallId, name, season_label: text(b.season_label, 80), status: 'draft', start_date: b.start_date, end_date: b.end_date,
    skip_dates: JSON.stringify(Array.isArray(b.skip_dates) ? b.skip_dates.filter(s => s && isDate(s.date)).map(s => ({ date: s.date, label: text(s.label, 120) || '' })) : []),
    config: JSON.stringify(t.settings.config || {}), template_id: t.id, created_by: req.user.user_id
  });
  const cols = Object.keys(values); // all from the lists above, never from the request
  const r = await pool.query(
    `INSERT INTO leagues (${cols.join(', ')}) VALUES (${cols.map((_, i) => `$${i + 1}`).join(', ')}) RETURNING id, name`, Object.values(values));
  res.status(201).json({ league: r.rows[0] });
}));

// ── Bring teams forward ───────────────────────────────────────────────────────
// Copies team names and current rosters (captain, regulars, subs, in order) into a draft league that has no teams yet.
// Players who left the team or were deleted from the hall stay behind. Ratings are the players' own, so they're today's.
// Returns what the admin should know while fixing the teams: who was left out, who still owes, and who was pro bono last time.
router.post('/hall/leagues/:id/copy-teams', requireAuth, requireHallAdmin, route(async (req, res) => {
  const out = await inTransaction(async client => {
    const league = await hallLeague(client, req.params.id, req.hallId, true);
    if (league.status !== 'draft') throw httpErr(409, 'Teams can only be brought into a league that has not been activated');
    const from = await hallLeague(client, req.body.from_league_id, req.hallId);
    if (from.id === league.id) throw httpErr(400, 'Choose a different league to bring teams from');
    if ((await client.query(`SELECT 1 FROM teams WHERE league_id = $1 LIMIT 1`, [league.id])).rows.length) throw httpErr(409, 'This league already has teams');

    const teams = (await client.query(`SELECT id, name FROM teams WHERE league_id = $1 AND status = 'active' ORDER BY id`, [from.id])).rows;
    if (!teams.length) throw httpErr(400, 'That league has no teams');
    const roster = (await client.query(
      `SELECT tp.team_id, tp.player_id, tp.role, p.deleted_at IS NOT NULL AS gone, CONCAT_WS(' ', p.first_name, p.last_name) AS name
         FROM team_players tp JOIN player p ON p.player_id = tp.player_id
        WHERE tp.team_id = ANY($1::int[]) AND tp.left_date IS NULL
        ORDER BY (tp.role = 'sub'), tp.sort_order NULLS LAST, tp.id`, [teams.map(t => t.id)])).rows;

    const size = league.players_per_team || 5;
    let players = 0;
    for (const t of teams) {
      const teamId = (await client.query(`INSERT INTO teams (league_id, poolhall_id, name) VALUES ($1, $2, $3) RETURNING id`, [league.id, req.hallId, t.name])).rows[0].id;
      // Roster order decides who is a regular: the first `size` places. Subs start after them even if a regular's place is empty.
      let spot = 0, bench = size;
      for (const p of roster.filter(r => r.team_id === t.id && !r.gone)) {
        const core = p.role !== 'sub' && spot < size;
        await client.query(`INSERT INTO team_players (team_id, player_id, role, sort_order) VALUES ($1, $2, $3, $4)`,
          [teamId, p.player_id, core ? p.role : 'sub', core ? spot++ : bench++]);
        players++;
      }
    }
    return { from, teams: teams.length, players, left_out: roster.filter(r => r.gone).map(r => r.name) };
  });
  const { owing, pro_bono } = await owingFor(out.from);
  res.status(201).json({ teams: out.teams, players: out.players, left_out: out.left_out, from: [out.from.name, out.from.season_label].filter(Boolean).join(' — '), owing, pro_bono });
}));

module.exports = router;
