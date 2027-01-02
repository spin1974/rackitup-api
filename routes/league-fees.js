// routes/league-fees.js — League fees: settings, the phone night sheet, recording and voiding payments, statements, season summary.
// v0.3.1 · buildStamp 2027-01-01
// v0.3.1: owingFor() for routes/league-templates.js (who still owes from a past league).
// v0.3.0: one payment can be split between players, each with its own note ("Paid by ..."). Night sheet has season_left_cents.
// v0.2.0: the summary says who is behind (nights before today), by how many weeks and since when.
// Mounted from server.js. Needs 2027-01-01_league_fees.sql (league_payments, league_fee_stints, the fee_collector role).
// The maths is in lib/league-fees.js. Design: context_league_designs.md "League Payments (billing)".
//
// Who can do what:
//   hall_admin     everything.
//   fee_collector  (bar staff) the night sheet, a player's statement, recording a payment, undoing their OWN entry for 12 hours.
// Nothing here is public, and hall_viewer never sees money.
'use strict';

const express = require('express');
const router  = express.Router();
const pool = require('../db');
const { requireAuth, requireHallAdmin, requireFeeStaff } = require('../middleware/auth');
const { MAX_FEE_CENTS, hallToday, readFees, buildCharges, playerAccount, behind, seasonTotals, nightRow } = require('../lib/league-fees');

const MAX_PAYMENT_CENTS = 1000000;
const STAFF_UNDO_HOURS = 12;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function httpErr(status, message, code) { const e = new Error(message); e.status = status; e.code_ = code; return e; }
const route = fn => async (req, res) => {
  try { await fn(req, res); }
  catch (err) {
    if (!err.status) console.error('[league-fees]', err);
    res.status(err.status || 500).json({ error: err.message, ...(err.code_ ? { code: err.code_ } : {}) });
  }
};
const intId = (v, name) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) throw httpErr(400, `Invalid ${name}`);
  return n;
};
const isDate = s => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(Date.parse(s + 'T00:00:00Z')) && new Date(s + 'T00:00:00Z').toISOString().slice(0, 10) === s;
const dayGap = (a, b) => Math.abs(Date.parse(a + 'T00:00:00Z') - Date.parse(b + 'T00:00:00Z')) / 86400000;
// The page's own date (the phone is in the hall), as long as it is within a day of the server's idea of it.
const pageToday = v => { const t = hallToday(); return isDate(v) && dayGap(v, t) <= 1 ? v : t; };
const isAdmin = req => req.user.role_name === 'hall_admin';
const clip = (v, n) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, n) : null);

async function getLeague(db, req, lock) {
  const r = await db.query(
    `SELECT id, name, season_label, status, config FROM leagues WHERE id = $1 AND poolhall_id = $2${lock ? ' FOR NO KEY UPDATE' : ''}`,
    [intId(req.params.id, 'league id'), req.hallId]
  );
  if (!r.rows.length) throw httpErr(404, 'League not found');
  return { ...r.rows[0], fees: readFees(r.rows[0].config) };
}

// Everything the maths needs for one league. A draft uses its draft schedule and current rosters, so Setup can show an estimate.
async function loadBooks(db, league) {
  const id = league.id, draft = league.status === 'draft';
  const nights = draft
    ? await db.query(`SELECT DISTINCT week_number AS id, week_number AS night_number, '0001-01-01'::text AS night_date FROM league_matchup_drafts WHERE league_id = $1`, [id])
    : await db.query(`SELECT id, night_number, night_date::text AS night_date, status FROM league_nights WHERE league_id = $1 ORDER BY night_number`, [id]);
  const matchups = draft
    ? await db.query(`SELECT week_number AS league_night_id, home_team_id, away_team_id, is_bye FROM league_matchup_drafts WHERE league_id = $1`, [id])
    : await db.query(`SELECT league_night_id, home_team_id, away_team_id, is_bye FROM league_matchups WHERE league_id = $1 ORDER BY id`, [id]);
  const stints = draft
    ? await db.query(
        `SELECT tp.team_id, tp.player_id, NULL AS from_date, NULL AS to_date FROM team_players tp JOIN teams t ON t.id = tp.team_id
          WHERE t.league_id = $1 AND tp.left_date IS NULL AND tp.role IN ('captain', 'regular')`, [id])
    : await db.query(`SELECT team_id, player_id, from_date::text AS from_date, to_date::text AS to_date FROM league_fee_stints WHERE league_id = $1 ORDER BY from_date NULLS FIRST, id`, [id]);
  const entries = await db.query(
    `SELECT lp.id, lp.player_id, lp.team_id, lp.entry_type, lp.amount_cents, lp.paid_on::text AS paid_on, lp.league_night_id, lp.memo, lp.batch_id,
            lp.recorded_at, lp.recorded_by_user_id, COALESCE(NULLIF(u.display_name, ''), u.user_name) AS recorded_by,
            lp.voided_at, lp.void_reason, COALESCE(NULLIF(v.display_name, ''), v.user_name) AS voided_by
       FROM league_payments lp
       LEFT JOIN users u ON u.user_id = lp.recorded_by_user_id
       LEFT JOIN users v ON v.user_id = lp.voided_by_user_id
      WHERE lp.league_id = $1 ORDER BY lp.recorded_at, lp.id`, [id]);
  const teams = await db.query(`SELECT id, name FROM teams WHERE league_id = $1 ORDER BY name`, [id]);
  const ids = [...new Set([...stints.rows, ...entries.rows].map(r => r.player_id))];
  const players = await db.query(
    `SELECT p.player_id, p.first_name, p.last_name,
            (SELECT tp.sort_order FROM team_players tp JOIN teams t ON t.id = tp.team_id
              WHERE t.league_id = $2 AND tp.player_id = p.player_id AND tp.left_date IS NULL ORDER BY (tp.role = 'sub'), tp.id LIMIT 1) AS sort_order
       FROM player p WHERE p.player_id = ANY($1::int[])`, [ids, id]);

  const charges = buildCharges(league.fees, nights.rows, matchups.rows, stints.rows);
  const entriesOf = new Map();
  for (const e of entries.rows) entriesOf.set(e.player_id, [...(entriesOf.get(e.player_id) || []), e]);
  // Current team, or the last one they paid for.
  const teamOf = new Map();
  for (const s of stints.rows) if (!teamOf.has(s.player_id) || !s.to_date) teamOf.set(s.player_id, s.team_id);
  const teamName = new Map(teams.rows.map(t => [t.id, t.name]));
  const bono = new Set(league.fees.pro_bono_player_ids);
  const people = players.rows.map(p => ({
    player_id: p.player_id,
    name: [p.first_name, p.last_name].filter(Boolean).join(' '),
    sort_order: p.sort_order,
    team_id: teamOf.get(p.player_id) || null,
    team_name: teamName.get(teamOf.get(p.player_id)) || null,
    pro_bono: bono.has(p.player_id)
  })).sort((a, b) => a.name.localeCompare(b.name));
  return {
    nights: nights.rows, matchups: matchups.rows, stints: stints.rows, entries: entries.rows, teams: teams.rows, people, teamName,
    chargesOf: pid => charges.get(pid) || [],
    entriesOf: pid => entriesOf.get(pid) || [],
    charges
  };
}

function needOn(league) {
  if (league.status === 'draft') throw httpErr(409, 'This league has not been activated yet');
  if (!league.fees.enabled) throw httpErr(409, 'Fees are not switched on for this league');
}

const canUndo = (req, e) => !e.voided_at && (isAdmin(req) ||
  (e.recorded_by_user_id === req.user.user_id && Date.now() - new Date(e.recorded_at).getTime() < STAFF_UNDO_HOURS * 3600000));
const entryOut = (req, e) => ({
  id: e.id, batch_id: e.batch_id, entry_type: e.entry_type, amount_cents: e.amount_cents, paid_on: e.paid_on, league_night_id: e.league_night_id, memo: e.memo,
  recorded_at: e.recorded_at, recorded_by: e.recorded_by, voided_at: e.voided_at, voided_by: e.voided_by, void_reason: e.void_reason, can_undo: canUndo(req, e)
});

// ── Settings (League Setup) ───────────────────────────────────────────────────
// The fee amounts lock once a payment is on record, so earlier charges can't change. Pro bono players can change any time.
async function feesLocked(db, leagueId) {
  return (await db.query(`SELECT 1 FROM league_payments WHERE league_id = $1 AND voided_at IS NULL LIMIT 1`, [leagueId])).rows.length > 0;
}
async function settingsOut(db, league) {
  const books = await loadBooks(db, league);
  const accounts = new Map(books.people.map(p => [p.player_id, playerAccount(books.chargesOf(p.player_id), books.entriesOf(p.player_id), '9999-12-31')]));
  const plain = buildCharges({ green_fee_cents: 0, prize_cents: 0, admin_fee_cents: 1, pro_bono_player_ids: [] }, books.nights, books.matchups, books.stints);
  return {
    fees: league.fees,
    locked: await feesLocked(db, league.id),
    players: books.people.filter(p => books.charges.has(p.player_id)).map(({ player_id, name, team_name }) => ({ player_id, name, team_name })),
    nights: books.nights.length,
    // Chargeable nights per player, and who was there on night 1, so the page can total up while the amounts are typed.
    counts: [...plain].map(([player_id, list]) => ({ player_id, nights: list.filter(c => c.kind === 'night').length, admin: list.some(c => c.kind === 'admin') })),
    season: seasonTotals(books.charges, accounts)
  };
}

router.get('/hall/leagues/:id/fees', requireAuth, requireHallAdmin, route(async (req, res) => {
  res.json(await settingsOut(pool, await getLeague(pool, req)));
}));

router.put('/hall/leagues/:id/fees', requireAuth, requireHallAdmin, route(async (req, res) => {
  const b = req.body || {};
  const amount = (k, label) => {
    if (!Number.isInteger(b[k]) || b[k] < 0 || b[k] > MAX_FEE_CENTS) throw httpErr(400, `${label} must be between $0 and $${MAX_FEE_CENTS / 100}`);
    return b[k];
  };
  const next = {
    enabled: b.enabled === true,
    green_fee_cents: amount('green_fee_cents', 'Green fee'),
    prize_cents: amount('prize_cents', 'Prize pool'),
    admin_fee_cents: amount('admin_fee_cents', 'Admin fee'),
    pro_bono_player_ids: [...new Set((Array.isArray(b.pro_bono_player_ids) ? b.pro_bono_player_ids : []).map(v => intId(v, 'player id')))]
  };
  if (next.enabled && next.green_fee_cents + next.prize_cents + next.admin_fee_cents === 0) throw httpErr(400, 'Enter at least one fee amount');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const league = await getLeague(client, req, true);
    if (league.status === 'archived') throw httpErr(409, 'This league is archived');
    const changed = ['enabled', 'green_fee_cents', 'prize_cents', 'admin_fee_cents'].some(k => next[k] !== league.fees[k]);
    if (changed && await feesLocked(client, league.id)) throw httpErr(409, 'Payments have been recorded, so the fee amounts can no longer be changed', 'locked');
    const onTeams = await client.query(
      `SELECT tp.player_id FROM team_players tp JOIN teams t ON t.id = tp.team_id WHERE t.league_id = $1 AND tp.player_id = ANY($2::int[])`,
      [league.id, next.pro_bono_player_ids]
    );
    const known = new Set(onTeams.rows.map(r => r.player_id));
    if (next.pro_bono_player_ids.some(p => !known.has(p))) throw httpErr(400, 'A pro bono player is not on a team in this league');
    await client.query(
      `UPDATE leagues SET config = jsonb_set(COALESCE(config, '{}'::jsonb), '{fees}', $2::jsonb), updated_at = NOW() WHERE id = $1`,
      [league.id, JSON.stringify(next)]
    );
    await client.query('COMMIT');
    res.json(await settingsOut(pool, { ...league, fees: next }));
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally { client.release(); }
}));

// ── Phone: which leagues, and one night ───────────────────────────────────────
router.get('/hall/fees/leagues', requireAuth, requireFeeStaff, route(async (req, res) => {
  const r = await pool.query(
    `SELECT l.id, l.name, l.season_label,
            COALESCE((SELECT json_agg(json_build_object('id', n.id, 'night_number', n.night_number, 'night_date', n.night_date::text) ORDER BY n.night_number)
                        FROM league_nights n WHERE n.league_id = l.id), '[]') AS nights
       FROM leagues l
      WHERE l.poolhall_id = $1 AND l.status = 'active' AND l.config->'fees'->'enabled' = 'true'::jsonb
      ORDER BY l.name, l.id`, [req.hallId]);
  res.json({ leagues: r.rows });
}));

async function nightSheet(req, league, nightId, today) {
  const books = await loadBooks(pool, league);
  const night = books.nights.find(n => n.id === nightId);
  if (!night) throw httpErr(404, 'Night not found');
  const asOf = night.night_date > today ? night.night_date : today;
  const rows = books.people.map(p => {
    const charges = books.chargesOf(p.player_id), entries = books.entriesOf(p.player_id);
    const tonight = charges.find(c => c.night_id === nightId && c.kind === 'night');
    return {
      player_id: p.player_id, name: p.name, sort_order: p.sort_order, pro_bono: p.pro_bono,
      team_id: tonight ? tonight.team_id : p.team_id, team_name: books.teamName.get(tonight ? tonight.team_id : p.team_id) || null,
      plays: !!tonight,
      ...nightRow(charges, entries, nightId, asOf),
      entries: entries.filter(e => e.league_night_id === nightId && !e.voided_at).map(e => entryOut(req, e))
    };
  });
  const bySpot = (a, b) => (a.sort_order ?? 999) - (b.sort_order ?? 999) || a.name.localeCompare(b.name);
  const teams = [];
  for (const m of books.matchups.filter(x => x.league_night_id === nightId && !x.is_bye)) {
    for (const [id, other] of [[m.home_team_id, m.away_team_id], [m.away_team_id, m.home_team_id]]) {
      teams.push({ team_id: id, name: books.teamName.get(id), plays: books.teamName.get(other), players: rows.filter(r => r.plays && r.team_id === id).sort(bySpot) });
    }
  }
  const taken = books.entries.filter(e => e.league_night_id === nightId && !e.voided_at);
  const byPerson = new Map();
  for (const e of taken) {
    const k = e.recorded_by || 'Unknown', v = e.entry_type === 'refund' ? -e.amount_cents : e.amount_cents;
    byPerson.set(k, (byPerson.get(k) || 0) + v);
  }
  return {
    league: { id: league.id, name: league.name, season_label: league.season_label },
    night: { id: night.id, night_number: night.night_number, night_date: night.night_date },
    teams,
    others: rows.filter(r => !r.plays),
    expected_cents: rows.reduce((a, r) => a + r.tonight_cents, 0),
    taken_cents: [...byPerson.values()].reduce((a, v) => a + v, 0),
    taken_by: [...byPerson].map(([name, amount_cents]) => ({ name, amount_cents })).sort((a, b) => b.amount_cents - a.amount_cents)
  };
}

router.get('/hall/leagues/:id/fees/nights/:nightId', requireAuth, requireFeeStaff, route(async (req, res) => {
  const league = await getLeague(pool, req);
  needOn(league);
  res.json(await nightSheet(req, league, intId(req.params.nightId, 'night id'), pageToday(req.query.today)));
}));

// ── One player's statement ────────────────────────────────────────────────────
router.get('/hall/leagues/:id/fees/players/:playerId', requireAuth, requireFeeStaff, route(async (req, res) => {
  const league = await getLeague(pool, req);
  needOn(league);
  const pid = intId(req.params.playerId, 'player id'), today = pageToday(req.query.today);
  const books = await loadBooks(pool, league);
  const person = books.people.find(p => p.player_id === pid);
  if (!person) throw httpErr(404, 'That player has no fees in this league');
  const charges = books.chargesOf(pid), entries = books.entriesOf(pid);
  const { collected, extra_cents, ...account } = playerAccount(charges, entries, today);
  const numberOf = new Map(books.nights.map(n => [n.id, n.night_number]));
  const lines = [
    ...charges.filter(c => c.date <= today).map(c => ({ line: 'charge', date: c.date, order: 0, kind: c.kind, night_number: c.night_number, amount_cents: c.amount, green_cents: c.green, prize_cents: c.prize, pro_bono: person.pro_bono })),
    ...entries.map(e => ({ line: 'entry', date: e.paid_on, order: 1, night_number: numberOf.get(e.league_night_id) || null, ...entryOut(req, e) }))
  ].sort((a, b) => a.date.localeCompare(b.date) || a.order - b.order);
  let running = 0;
  for (const l of lines) {
    if (l.line === 'charge') running += l.amount_cents;
    else if (!l.voided_at) running += l.entry_type === 'refund' ? l.amount_cents : -l.amount_cents;
    l.balance_cents = running;
    delete l.order;
  }
  res.json({ player: person, ...account, lines });
}));

// ── Season summary (League Management, Fees tab) ──────────────────────────────
router.get('/hall/leagues/:id/fees/summary', requireAuth, requireHallAdmin, route(async (req, res) => {
  const league = await getLeague(pool, req);
  needOn(league);
  const today = pageToday(req.query.today);
  const books = await loadBooks(pool, league);
  const accounts = new Map(books.people.map(p => [p.player_id, playerAccount(books.chargesOf(p.player_id), books.entriesOf(p.player_id), today)]));
  const nameOf = new Map(books.people.map(p => [p.player_id, p]));
  res.json({
    fees: league.fees,
    totals: seasonTotals(books.charges, accounts),
    players: books.people.map(p => {
      const { collected, extra_cents, ...a } = accounts.get(p.player_id);
      const live = books.entriesOf(p.player_id).filter(e => !e.voided_at && e.entry_type === 'payment');
      return { ...p, ...a, ...behind(books.chargesOf(p.player_id), books.entriesOf(p.player_id), today), last_paid_on: live.reduce((m, e) => (!m || e.paid_on > m ? e.paid_on : m), null) };
    }),
    nights: books.nights,
    entries: books.entries.map(e => ({ ...entryOut(req, e), player_id: e.player_id, name: nameOf.get(e.player_id).name, team_name: books.teamName.get(e.team_id) || null }))
  });
}));

// ── Record ────────────────────────────────────────────────────────────────────
// { batch_id (uuid made by the page, one per tap), entry_type, paid_on, league_night_id, memo, entries: [{ player_id, amount_cents, seen_cents?, memo? }] }
// An entry's own memo ("Paid by Jim") goes in front of the shared one.
// The same batch_id sent again (double tap, retry on bad wifi) records nothing new.
// seen_cents = what the page showed as already taken from that player for the night. If another phone got there first: 409 'changed'.
router.post('/hall/leagues/:id/fees/payments', requireAuth, requireFeeStaff, route(async (req, res) => {
  const b = req.body || {};
  if (!UUID.test(b.batch_id || '')) throw httpErr(400, 'batch_id is required');
  const type = b.entry_type || 'payment';
  if (!['payment', 'refund'].includes(type)) throw httpErr(400, 'Invalid entry type');
  const today = hallToday();
  const paidOn = b.paid_on === undefined ? today : b.paid_on;
  if (!isDate(paidOn)) throw httpErr(400, 'Invalid date');
  if (paidOn > today && dayGap(paidOn, today) > 1) throw httpErr(400, 'The payment date is in the future');
  if (!isAdmin(req)) {
    if (type !== 'payment') throw httpErr(403, 'Only a hall admin can record a refund');
    if (dayGap(paidOn, today) > 1) throw httpErr(403, 'Only a hall admin can record a payment for another day');
  }
  const list = Array.isArray(b.entries) ? b.entries : [];
  if (!list.length || list.length > 40) throw httpErr(400, 'Nothing to record');
  const entries = list.map(e => {
    if (!Number.isInteger(e.amount_cents) || e.amount_cents <= 0 || e.amount_cents > MAX_PAYMENT_CENTS) throw httpErr(400, 'Enter an amount above $0');
    return { player_id: intId(e.player_id, 'player id'), amount_cents: e.amount_cents, seen: Number.isInteger(e.seen_cents) ? e.seen_cents : null, memo: clip([clip(e.memo, 200), clip(b.memo, 200)].filter(Boolean).join(' · '), 200) };
  });
  if (new Set(entries.map(e => e.player_id)).size !== entries.length) throw httpErr(400, 'A player is listed twice');

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const league = await getLeague(client, req, true); // one payment at a time per league, so the seen_cents check holds
    needOn(league);
    if (league.status === 'archived') throw httpErr(409, 'This league is archived');
    const before = await client.query(`SELECT league_id FROM league_payments WHERE batch_id = $1 LIMIT 1`, [b.batch_id]);
    if (before.rows.length) {
      if (before.rows[0].league_id !== league.id) throw httpErr(409, 'That payment was already used in another league');
      await client.query('COMMIT');
      return res.json({ batch_id: b.batch_id, recorded: 0, repeat: true });
    }
    let nightId = null;
    if (b.league_night_id != null) {
      nightId = intId(b.league_night_id, 'night id');
      const n = await client.query(`SELECT 1 FROM league_nights WHERE id = $1 AND league_id = $2`, [nightId, league.id]);
      if (!n.rows.length) throw httpErr(404, 'Night not found');
    }
    const ids = entries.map(e => e.player_id);
    const spots = await client.query(
      `SELECT DISTINCT ON (player_id) player_id, team_id FROM league_fee_stints WHERE league_id = $1 AND player_id = ANY($2::int[])
        ORDER BY player_id, (to_date IS NULL) DESC, id DESC`, [league.id, ids]);
    const teamOf = new Map(spots.rows.map(r => [r.player_id, r.team_id]));
    if (ids.some(p => !teamOf.has(p))) throw httpErr(404, 'That player has no fees in this league');
    if (nightId) {
      const t = await client.query(
        `SELECT player_id, SUM(CASE WHEN entry_type = 'refund' THEN -amount_cents ELSE amount_cents END)::int AS cents
           FROM league_payments WHERE league_id = $1 AND league_night_id = $2 AND voided_at IS NULL AND player_id = ANY($3::int[]) GROUP BY player_id`,
        [league.id, nightId, ids]);
      const taken = new Map(t.rows.map(r => [r.player_id, r.cents]));
      if (entries.some(e => e.seen !== null && e.seen !== (taken.get(e.player_id) || 0))) {
        throw httpErr(409, 'Someone else just recorded a payment here. Check the list and try again.', 'changed');
      }
    }
    for (const e of entries) {
      await client.query(
        `INSERT INTO league_payments (league_id, poolhall_id, player_id, team_id, entry_type, amount_cents, paid_on, league_night_id, memo, batch_id, recorded_by_user_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
        [league.id, req.hallId, e.player_id, teamOf.get(e.player_id), type, e.amount_cents, paidOn, nightId, e.memo, b.batch_id, req.user.user_id]);
    }
    await client.query('COMMIT');
    res.status(201).json({ batch_id: b.batch_id, recorded: entries.length });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally { client.release(); }
}));

// ── Void: { batch_id } for everything one tap recorded, or { payment_id } for one line. Kept on record, out of the sums. ──
router.post('/hall/leagues/:id/fees/void', requireAuth, requireFeeStaff, route(async (req, res) => {
  const b = req.body || {};
  const byBatch = b.batch_id !== undefined;
  if (byBatch && !UUID.test(b.batch_id)) throw httpErr(400, 'Invalid batch_id');
  const reason = clip(b.reason, 200) || (isAdmin(req) ? null : 'Undone');
  if (!reason) throw httpErr(400, 'A reason is required');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const league = await getLeague(client, req, true);
    if (league.status === 'archived') throw httpErr(409, 'This league is archived');
    const r = await client.query(
      `SELECT id, recorded_by_user_id, recorded_at, voided_at FROM league_payments WHERE league_id = $1 AND ${byBatch ? 'batch_id = $2::uuid' : 'id = $2::int'}`,
      [league.id, byBatch ? b.batch_id : intId(b.payment_id, 'payment id')]);
    if (!r.rows.length) throw httpErr(404, 'Payment not found');
    const open = r.rows.filter(e => !e.voided_at);
    if (open.some(e => !canUndo(req, e))) throw httpErr(403, 'You can only undo your own entries from tonight. Ask a hall admin.');
    await client.query(`UPDATE league_payments SET voided_at = NOW(), voided_by_user_id = $2, void_reason = $3 WHERE id = ANY($1::int[])`, [open.map(e => e.id), req.user.user_id, reason]);
    await client.query('COMMIT');
    res.json({ voided: open.length });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally { client.release(); }
}));

// Who still owes from a league, and who was pro bono, for bringing its teams forward. Empty if it never collected fees.
async function owingFor(league) {
  const fees = readFees(league.config);
  if (!fees.enabled || league.status === 'draft') return { owing: [], pro_bono: [] };
  const books = await loadBooks(pool, { ...league, fees });
  const today = hallToday();
  return {
    owing: books.people.map(p => ({ name: p.name, team_name: p.team_name, owing_cents: playerAccount(books.chargesOf(p.player_id), books.entriesOf(p.player_id), today).balance_cents }))
      .filter(p => p.owing_cents > 0).sort((a, b) => b.owing_cents - a.owing_cents),
    pro_bono: books.people.filter(p => p.pro_bono).map(p => p.name)
  };
}

module.exports = router;
module.exports.owingFor = owingFor;
