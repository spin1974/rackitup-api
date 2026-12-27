// routes/knockout.js — Knockout (single / double elimination): hall admin + public routes.
// v0.1.9 · buildStamp 2026-12-26
// v0.1.9: PRIZE MONEY (lib/knockout-money.js) — entry fee × players (or a typed total), minus a green fee (per player, % of
//         the take or flat), gives the pot; payouts are suggested for the field size, own %, or own $. fullEvent adds
//         tiers[].money; Finish pays from it. No migration (config jsonb); events without the new keys behave as before.
//         FIX: in a one-bracket event, payouts / track_games saved after the lock only reached the main settings, so Finish
//         used the old ones. They now go through to the locked bracket.
// v0.1.8: ONE OFF knockouts, same rules as Chip's (routes/chip.js). Players are guests, typed in for the night; nothing is
//         kept: Finish (POST …/finish-one-off) and Delete erase the event, its brackets AND its guests in one transaction,
//         with a bare audit row (no names). A guest is a real `player` row, born soft-deleted and tagged with
//         player.guest_knockout_id, so every Players DB list, standings and stats query (deleted_at IS NULL) never sees it.
//         A One Off never stays 'finished', so no lifetime stats, standings or Historical. No tags, no handicap, no Player
//         Swap. Needs the 2026-12-26_knockout_one_off.sql migration first.
// v0.1.7: lifetime stats counted live — GET /hall/knockout-tag-standings (unified Standings) and
//         router.liveKnockoutLifetime (GET /hall/players); site-admin orphan cleanup — GET /admin/db/knockout-orphans,
//         DELETE /admin/db/knockout-tournaments/:id. Additive only, no migration.
// v0.1.6: bracket engine v0.3.0 (standard bracket — byes in round 1 only, standard B side). fullEvent sends each tier's
//         round-1 layout by draw position (tiers[].round1 = [[posA, posB|null], …], null = bye) so the pages' draw
//         preview shows the same matches the bracket will have. Additive only.
// v0.1.5: player-swap listPlayers also returns group_label (the tier name), shared shape with the other modules.
// v0.1.4: player swap — router._swap (listEvents / listPlayers / swapPlayer), used by routes/player-swap.js. Replaces a
//         wrongly entered player in a running or finished event; results and races stay as played. Audit 'player_swapped'.
// v0.1.3: public short names — when two players share a first name AND last initial (Bob Baker / Bob Bador) the public
//         page shows enough of the last name to tell them apart ("Bob Bak." / "Bob Bad."); everyone else unchanged
// v0.1.2: public route also sends each match's loser_id, winner_to_slot / loser_to_slot and started_at / finished_at
//         (for reports/knockout.html: "Winner of W1-2" on the right slot, results newest first). Additive only.
// v0.1.1: two handicap error messages say "A side / B side races" (the two halves of a double are called A side and B side
//         to players; config keys stay race.winners / race.losers and match codes stay W… / L…).
// Mounted from server.js with:  app.use(require('./routes/knockout'));
// Needs migrations/2026-11-29_knockout.sql run first (DB → API → frontend).
//
// The bracket rules live in lib/knockout-bracket.js (pure, tested for every field size). These routes only:
//   load a tier's match rows → turn them into the engine's `state` → call the engine → write back the codes it changed.
// Every change to a tier's bracket runs inside one transaction that first locks the tier row (SELECT … FOR UPDATE), so two
// devices entering results at once are applied one after the other, never interleaved.
//
// ── Shape ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
// An event (knockout_tournaments) has one or more tiers (knockout_tiers, tier 0 always exists). Each tier is its own
// bracket with its own copy of the settings. A tier goes setup → running (draw locked, bracket built) → done (champion
// decided; a roll back can take it back to running). The event goes setup → running (first tier locked) → finished.
//
// ── Decisions made while writing this (2026-12-03) — see context_knockout.md ───────────────────────────────────────────
// * Main settings → tiers: a PUT of the event config also updates every tier that is still in setup AND whose config was
//   still identical to the old event config (i.e. never customised). A customised tier keeps its own settings.
// * Any roster change in a tier (add, remove, move between tiers) clears that tier's draw — it must be redrawn. Locking a
//   tier that has no (complete) draw does a fresh random draw first.
// * Swap is allowed until the tier's first real result or first match in play. After lock that rebuilds the bracket.
// * Unlock (late arrival): allowed under the same rule; deletes the bracket, keeps the draw, tier back to setup.
// * Tables are a hall-wide pool: the EVENT config's use_tables / tables drive the free-table suggestion.
// * After a tier's draw is locked only prize_pool, payouts, track_games, use_tables and tables can change in its config.
// * Payout rows are per player per place: {place, place_to, amount} pays `amount` for each place in place..place_to.
//   Shared places split the total of the places they cover (3rd+4th shared → each gets (3rd + 4th) / 2).
// * One active (setup/running) event per hall, like Round Robin.
'use strict';

const express = require('express');
const router  = express.Router();

const pool = require('../db');
const { requireAuth, requireSiteAdmin, requireHallAuth, requireHallAdmin } = require('../middleware/auth');
const { logEventAudit } = require('../lib/audit');
const K = require('../lib/knockout-bracket');
const { MONEY_DEFAULTS, moneyFor } = require('../lib/knockout-money');

const EVENT_TYPE = 'knockout';

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

function httpErr(status, message, extra) {
  const e = new Error(message); e.status = status; if (extra) e.extra = extra; return e;
}

// Wrap a route body: errors with .status become that response; anything else is a 500.
const route = fn => async (req, res) => {
  try {
    await fn(req, res);
  } catch (err) {
    const status = err.status || 500;
    if (status === 500) console.error('[knockout]', err);
    res.status(status).json({ error: err.message, ...(err.extra || {}) });
  }
};

// Run `fn(client)` in a transaction; always releases the client.
async function inTx(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const out = await fn(client);
    await client.query('COMMIT');
    return out;
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (e) { /* no open transaction */ }
    throw err;
  } finally {
    client.release();
  }
}

const intParam = (v, name) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0) throw httpErr(400, `Invalid ${name}`);
  return n;
};

// Key-order-independent JSON, so "is this tier's config still the same as the event's" isn't fooled by key order.
function stableStringify(v) {
  if (Array.isArray(v)) return '[' + v.map(stableStringify).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + stableStringify(v[k])).join(',') + '}';
  return JSON.stringify(v);
}

// ── Config ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
const DEFAULT_CONFIG = Object.freeze({
  format: 'double', true_double: true, third_place: false,
  race: { winners: 7, losers: 5 },
  handicap: { enabled: false, basis: 'hall_rating', bands: [], tiers: {} },
  track_games: false, use_tables: false, tables: [],
  prize_pool: 0, payouts: [], ...MONEY_DEFAULTS
});
// What may still change in a tier once its draw is locked.
const LOCKED_TIER_KEYS = new Set(['prize_pool', 'payouts', 'money_in', 'green_fee', 'split', 'track_games', 'use_tables', 'tables']);
const TIER_LETTERS = ['A', 'B', 'C', 'D'];

const isRace = n => Number.isInteger(n) && n >= 1 && n <= 99;
const isRacePair = r => r && typeof r === 'object' && isRace(r.winners) && isRace(r.losers);

// Fill defaults (top level + race + handicap) and validate. Throws 400 on anything wrong. Returns a fresh object.
function normalizeConfig(input) {
  const c = { ...JSON.parse(JSON.stringify(DEFAULT_CONFIG)), ...(input || {}) };
  c.race = { ...DEFAULT_CONFIG.race, ...(input && input.race) };
  c.handicap = { ...DEFAULT_CONFIG.handicap, ...(input && input.handicap) };
  c.money_in = { ...DEFAULT_CONFIG.money_in, ...(input && input.money_in) };
  c.green_fee = { ...DEFAULT_CONFIG.green_fee, ...(input && input.green_fee) };
  if (c.format !== 'single' && c.format !== 'double') throw httpErr(400, 'format must be single or double');
  for (const k of ['true_double', 'third_place', 'track_games', 'use_tables']) {
    if (typeof c[k] !== 'boolean') throw httpErr(400, `${k} must be true or false`);
  }
  if (!isRacePair(c.race)) throw httpErr(400, 'race.winners and race.losers must be whole numbers from 1 to 99');
  const h = c.handicap;
  if (typeof h.enabled !== 'boolean') throw httpErr(400, 'handicap.enabled must be true or false');
  if (h.basis !== 'hall_rating' && h.basis !== 'tier') throw httpErr(400, 'handicap.basis must be hall_rating or tier');
  if (!Array.isArray(h.bands)) throw httpErr(400, 'handicap.bands must be a list');
  for (const b of h.bands) {
    if (!b || typeof b.min !== 'number' || typeof b.max !== 'number' || b.min > b.max || !isRacePair(b)) {
      throw httpErr(400, 'Each handicap band needs min ≤ max and whole-number A side / B side races');
    }
  }
  if (!h.tiers || typeof h.tiers !== 'object' || Array.isArray(h.tiers)) throw httpErr(400, 'handicap.tiers must be an object');
  for (const [k, v] of Object.entries(h.tiers)) {
    if (!TIER_LETTERS.includes(k) || !isRacePair(v)) throw httpErr(400, 'handicap.tiers takes A–D, each with A side / B side races');
  }
  if (!Array.isArray(c.tables) || !c.tables.every(t => Number.isInteger(t) && t >= 1 && t <= 999)) {
    throw httpErr(400, 'tables must be a list of table numbers');
  }
  c.tables = [...new Set(c.tables)].sort((a, b) => a - b);
  if (typeof c.prize_pool !== 'number' || !(c.prize_pool >= 0)) throw httpErr(400, 'prize_pool must be 0 or more');
  if (!Array.isArray(c.payouts)) throw httpErr(400, 'payouts must be a list');
  for (const p of c.payouts) {
    if (!p || !Number.isInteger(p.place) || p.place < 1) throw httpErr(400, 'Each payout needs a place of 1 or more');
    if (p.place_to == null) p.place_to = p.place;
    if (!Number.isInteger(p.place_to) || p.place_to < p.place) throw httpErr(400, 'A payout place_to must be ≥ its place');
    if (p.amount == null) p.amount = 0;
    if (typeof p.amount !== 'number' || !(p.amount >= 0)) throw httpErr(400, 'Each payout amount must be 0 or more');
    if (p.pct == null) p.pct = 0;
    if (typeof p.pct !== 'number' || !(p.pct >= 0 && p.pct <= 100)) throw httpErr(400, 'Each payout percentage must be from 0 to 100');
  }
  const mi = c.money_in, g = c.green_fee, isMoney = n => typeof n === 'number' && Number.isFinite(n) && n >= 0;
  if (!['pool', 'per_player', 'total'].includes(mi.mode)) throw httpErr(400, 'money_in.mode must be pool, per_player or total');
  if (!isMoney(mi.entry_fee) || !isMoney(mi.total)) throw httpErr(400, 'The entry fee and total taken must be 0 or more');
  if (!['per_player', 'percent', 'flat'].includes(g.type)) throw httpErr(400, 'green_fee.type must be per_player, percent or flat');
  if (!isMoney(g.amount) || (g.type === 'percent' && g.amount > 100)) throw httpErr(400, 'The green fee must be 0 or more (0 to 100 for a percentage)');
  if (!['amount', 'percent', 'auto'].includes(c.split)) throw httpErr(400, 'split must be amount, percent or auto');
  return c;
}

// Top-level merge of a partial config onto a full one (the desktop saves one section at a time, like Chip's Setup tab).
function mergeConfig(base, patch) {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw httpErr(400, 'config must be an object');
  return normalizeConfig({ ...base, ...patch });
}

// ── Loading ────────────────────────────────────────────────────────────────────────────────────────────────────────────
async function getTournament(db, id, hallId, { lock = false } = {}) {
  const r = await db.query(
    `SELECT tournament_id, poolhall_id, name, status, config, public_id, is_one_off, created_at, started_at, finished_at, updated_at
       FROM knockout_tournaments WHERE tournament_id = $1 AND poolhall_id = $2 ${lock ? 'FOR UPDATE' : ''}`,
    [id, hallId]
  );
  if (r.rows.length === 0) throw httpErr(404, 'Knockout not found');
  return r.rows[0];
}

async function getTier(db, tournamentId, tierIdx, { lock = false } = {}) {
  const r = await db.query(
    `SELECT tournament_id, tier_idx, name, config, status, draw_locked_at
       FROM knockout_tiers WHERE tournament_id = $1 AND tier_idx = $2 ${lock ? 'FOR UPDATE' : ''}`,
    [tournamentId, tierIdx]
  );
  if (r.rows.length === 0) throw httpErr(404, 'Tier not found');
  return r.rows[0];
}

// One Off guards.
const noHandicap = (t, cfg) => {
  if (t.is_one_off && cfg.handicap.enabled) throw httpErr(400, 'A One Off knockout has no handicap: guests carry no rating');
};

// Erase a One Off and everything that belongs to it, on `client` (the caller owns the transaction and has locked the event
// row). Guests go last: entries and matches point at them. Returns the counts for the audit row.
async function wipeOneOff(client, id, hallId) {
  const own = await client.query(
    `SELECT 1 FROM knockout_tournaments WHERE tournament_id = $1 AND poolhall_id = $2 AND is_one_off = true FOR UPDATE`, [id, hallId]
  );
  if (!own.rows.length) throw httpErr(404, 'One Off knockout not found');
  const counts = await client.query(
    `SELECT (SELECT COUNT(*)::int FROM knockout_entries WHERE tournament_id = $1) AS player_count,
            (SELECT COUNT(*)::int FROM knockout_matches WHERE tournament_id = $1 AND status = 'done' AND NOT is_bye) AS matches_done`, [id]
  );
  await client.query(`DELETE FROM knockout_matches WHERE tournament_id = $1`, [id]);
  await client.query(`DELETE FROM knockout_event_tags WHERE tournament_id = $1`, [id]);
  await client.query(`DELETE FROM knockout_entries WHERE tournament_id = $1`, [id]);
  await client.query(`DELETE FROM knockout_tiers WHERE tournament_id = $1`, [id]);
  await client.query(`DELETE FROM knockout_tournaments WHERE tournament_id = $1`, [id]);
  await client.query(`DELETE FROM player WHERE guest_knockout_id = $1 AND poolhall_id = $2`, [id, hallId]);
  return counts.rows[0];
}
// The audit row of an erased One Off: no name, no roster, no results.
const auditOneOff = (client, req, id, action, counts) => logEventAudit(client, {
  poolhallId: req.hallId, eventType: EVENT_TYPE, eventId: id, action, req,
  snapshot: { tournament_id: id, one_off: true }, detail: { one_off: true, ...counts }
});

const notFinished = t => { if (t.status === 'finished') throw httpErr(409, 'This knockout is finished'); };
const tierInSetup = tier => {
  if (tier.status !== 'setup') throw httpErr(409, `Tier ${tier.name || tier.tier_idx} has its draw locked`);
};

async function getEntries(db, tournamentId, tierIdx = null) {
  const r = await db.query(
    `SELECT e.entry_id, e.player_id, e.tier_idx, e.draw_position, e.rating_snapshot, e.tier_snapshot,
            e.race_winners, e.race_losers, e.place, e.place_to, e.payout,
            e.sets_won, e.sets_lost, e.games_won, e.games_lost,
            p.first_name, COALESCE(p.last_name, '') AS last_name, p.hall_rating, p.tier
       FROM knockout_entries e JOIN player p ON p.player_id = e.player_id
      WHERE e.tournament_id = $1 ${tierIdx == null ? '' : 'AND e.tier_idx = $2'}
      ORDER BY e.tier_idx, e.draw_position NULLS LAST, p.last_name, p.first_name`,
    tierIdx == null ? [tournamentId] : [tournamentId, tierIdx]
  );
  return r.rows;
}

const MATCH_COLS = `match_id, tournament_id, tier_idx, code, bracket, round, position, p1_id, p2_id, p1_bye, p2_bye,
  p1_race, p2_race, winner_id, loser_id, p1_games, p2_games, is_bye, status, table_number,
  winner_to, winner_to_slot, loser_to, loser_to_slot, started_at, finished_at, entered_by_user_id, updated_at`;

async function getMatchRows(db, tournamentId, tierIdx = null) {
  const r = await db.query(
    `SELECT ${MATCH_COLS} FROM knockout_matches
      WHERE tournament_id = $1 ${tierIdx == null ? '' : 'AND tier_idx = $2'}
      ORDER BY tier_idx, match_id`,
    tierIdx == null ? [tournamentId] : [tournamentId, tierIdx]
  );
  return r.rows;
}

// ── DB rows ⇄ engine state ─────────────────────────────────────────────────────────────────────────────────────────────
// Engine slots are 0/1; the DB uses p1/p2 and winner_to_slot 1/2.
function stateFromRows(rows) {
  const matches = {};
  let rounds = 0;
  for (const r of rows) {
    const winnerSlot = r.winner_id == null ? null : (r.winner_id === r.p1_id ? 0 : 1);
    matches[r.code] = {
      code: r.code, bracket: r.bracket, round: r.round, position: r.position,
      slots: [
        { player_id: r.p1_id, bye: r.p1_bye, from: null },
        { player_id: r.p2_id, bye: r.p2_bye, from: null }
      ],
      winner_to: r.winner_to ? { code: r.winner_to, slot: r.winner_to_slot - 1 } : null,
      loser_to:  r.loser_to  ? { code: r.loser_to,  slot: r.loser_to_slot  - 1 } : null,
      status: r.status, is_bye: r.is_bye,
      winner_slot: winnerSlot, winner_id: r.winner_id, loser_id: r.loser_id,
      games: r.p1_games != null && r.p2_games != null ? [r.p1_games, r.p2_games] : null
    };
    if (r.bracket === 'W') rounds = Math.max(rounds, r.round);
  }
  const format = matches.F1 ? 'double' : 'single';
  return { format, trueDouble: !!matches.F2, thirdPlace: !!matches.P1, size: 2 ** rounds, rounds, matches };
}

// A player's race for a match, from their entry (fixed when the draw was locked).
function raceFor(entriesById, playerId, match) {
  if (playerId == null) return null;
  const e = entriesById.get(playerId);
  if (!e) return null;
  return K.raceKeyFor(match) === 'losers' ? e.race_losers : e.race_winners;
}

// Write the listed codes back. Table / start time are cleared when a match goes back to waiting; finish time and who
// entered it are cleared when it stops being done.
async function writeBack(client, tournamentId, tierIdx, state, codes, entriesById) {
  for (const code of codes) {
    const m = state.matches[code];
    const [a, b] = m.slots;
    const games = m.games || [null, null];
    await client.query(
      `UPDATE knockout_matches SET
         p1_id = $4, p2_id = $5, p1_bye = $6, p2_bye = $7, p1_race = $8, p2_race = $9,
         winner_id = $10, loser_id = $11, p1_games = $12, p2_games = $13, is_bye = $14, status = $15::varchar,
         table_number       = CASE WHEN $15::varchar IN ('pending','ready','void') THEN NULL ELSE table_number END,
         started_at         = CASE WHEN $15::varchar IN ('pending','ready','void') THEN NULL ELSE started_at END,
         finished_at        = CASE WHEN $15::varchar = 'done' THEN COALESCE(finished_at, NOW()) ELSE NULL END,
         entered_by_user_id = CASE WHEN $15::varchar = 'done' THEN entered_by_user_id ELSE NULL END,
         updated_at = NOW()
       WHERE tournament_id = $1 AND tier_idx = $2 AND code = $3`,
      [tournamentId, tierIdx, code,
       a.player_id, b.player_id, a.bye, b.bye,
       raceFor(entriesById, a.player_id, m), raceFor(entriesById, b.player_id, m),
       m.winner_id, m.loser_id, games[0], games[1], m.is_bye, m.status]
    );
  }
}

// Insert a freshly built bracket.
async function insertBracket(client, tournamentId, tierIdx, state, entriesById) {
  for (const m of K.orderedMatches(state)) {
    const [a, b] = m.slots;
    await client.query(
      `INSERT INTO knockout_matches
         (tournament_id, tier_idx, code, bracket, round, position, p1_id, p2_id, p1_bye, p2_bye, p1_race, p2_race,
          winner_id, loser_id, is_bye, status, winner_to, winner_to_slot, loser_to, loser_to_slot, finished_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,
               CASE WHEN $16::varchar = 'done' THEN NOW() ELSE NULL END)`,
      [tournamentId, tierIdx, m.code, m.bracket, m.round, m.position,
       a.player_id, b.player_id, a.bye, b.bye,
       raceFor(entriesById, a.player_id, m), raceFor(entriesById, b.player_id, m),
       m.winner_id, m.loser_id, m.is_bye, m.status,
       m.winner_to ? m.winner_to.code : null, m.winner_to ? m.winner_to.slot + 1 : null,
       m.loser_to ? m.loser_to.code : null, m.loser_to ? m.loser_to.slot + 1 : null]
    );
  }
}

// Has the tier any real result, or a match in play? (Swap / unlock are refused once it has.)
const bracketStarted = rows => rows.some(r => (r.status === 'done' && !r.is_bye) || r.status === 'playing');

// After a result / roll back: tier is 'done' once a champion is decided, else 'running'.
async function syncTierStatus(client, tournamentId, tierIdx, state) {
  const status = K.champion(state) != null ? 'done' : 'running';
  await client.query(
    `UPDATE knockout_tiers SET status = $3, updated_at = NOW() WHERE tournament_id = $1 AND tier_idx = $2 AND status <> $3`,
    [tournamentId, tierIdx, status]
  );
  return status;
}

// Any roster change in a tier invalidates its draw.
async function clearDraw(client, tournamentId, tierIdx) {
  await client.query(
    `UPDATE knockout_entries SET draw_position = NULL WHERE tournament_id = $1 AND tier_idx = $2`,
    [tournamentId, tierIdx]
  );
}

// Live sets / games W-L per player from the match rows (byes don't count).
function liveRecords(matchRows) {
  const rec = new Map();
  const get = id => { if (!rec.has(id)) rec.set(id, { sets_won: 0, sets_lost: 0, games_won: 0, games_lost: 0 }); return rec.get(id); };
  for (const m of matchRows) {
    if (m.status !== 'done' || m.is_bye || m.winner_id == null) continue;
    get(m.winner_id).sets_won++;
    get(m.loser_id).sets_lost++;
    if (m.p1_games != null && m.p2_games != null) {
      get(m.p1_id).games_won += m.p1_games; get(m.p1_id).games_lost += m.p2_games;
      get(m.p2_id).games_won += m.p2_games; get(m.p2_id).games_lost += m.p1_games;
    }
  }
  return rec;
}

// Payout for a finishing group: the total of the places it covers, split evenly, to the cent.
function payoutFor(payouts, place, placeTo) {
  if (!Array.isArray(payouts) || payouts.length === 0) return null;
  let total = 0;
  for (let p = place; p <= placeTo; p++) {
    for (const row of payouts) if (p >= row.place && p <= (row.place_to || row.place)) total += row.amount;
  }
  return Math.round((total / (placeTo - place + 1)) * 100) / 100;
}

async function tagsByTier(db, tournamentId) {
  const r = await db.query(
    `SELECT ket.tier_idx, et.id, et.name, et.is_active
       FROM knockout_event_tags ket JOIN event_tags et ON et.id = ket.tag_id
      WHERE ket.tournament_id = $1 ORDER BY ket.tier_idx, et.name`,
    [tournamentId]
  );
  const out = new Map();
  for (const t of r.rows) {
    if (!out.has(t.tier_idx)) out.set(t.tier_idx, []);
    out.get(t.tier_idx).push({ id: t.id, name: t.name, is_active: t.is_active });
  }
  return out;
}

// Full event as the desktop / mobile pages need it.
async function fullEvent(db, tournamentId, hallId) {
  const tournament = await getTournament(db, tournamentId, hallId);
  const tiersR = await db.query(
    `SELECT tier_idx, name, config, status, draw_locked_at FROM knockout_tiers WHERE tournament_id = $1 ORDER BY tier_idx`,
    [tournamentId]
  );
  const entries = await getEntries(db, tournamentId);
  const matches = await getMatchRows(db, tournamentId);
  const tags = await tagsByTier(db, tournamentId);
  const records = liveRecords(matches);

  const tiers = tiersR.rows.map(t => {
    const rows = matches.filter(m => m.tier_idx === t.tier_idx);
    let champion_id = null;
    if (rows.length) champion_id = K.champion(stateFromRows(rows));
    return {
      ...t, tags: tags.get(t.tier_idx) || [], champion_id,
      player_count: entries.filter(e => e.tier_idx === t.tier_idx).length,
      bracket_started: bracketStarted(rows)
    };
  }).map(t => {
    // Round-1 layout by draw position, for the draw preview. A tier with a bracket reads it from its own W1 matches (so a
    // bracket built by an older engine still previews right); a tier in setup gets the layout the engine will build.
    const pos = new Map(entries.filter(e => e.tier_idx === t.tier_idx).map(e => [e.player_id, e.draw_position]));
    const w1 = matches.filter(m => m.tier_idx === t.tier_idx && m.bracket === 'W' && m.round === 1)
                      .sort((a, b) => a.position - b.position);
    const round1 = w1.length
      ? w1.map(m => [m.p1_id != null ? pos.get(m.p1_id) ?? null : null, m.p2_id != null ? pos.get(m.p2_id) ?? null : null])
      : (t.player_count >= 2 ? K.firstRoundPairs(t.player_count) : []);
    return { ...t, round1, money: moneyFor(normalizeConfig(t.config), t.player_count) };
  });

  // Table pool is hall-wide: the event config's tables, minus any on a match in play.
  const cfg = tournament.config || {};
  const busy = new Set(matches.filter(m => m.status === 'playing' && m.table_number != null).map(m => m.table_number));
  const free_tables = cfg.use_tables ? (cfg.tables || []).filter(t => !busy.has(t)) : [];

  return {
    tournament, tiers, free_tables,
    entries: entries.map(e => {
      const live = records.get(e.player_id) || { sets_won: 0, sets_lost: 0, games_won: 0, games_lost: 0 };
      return tournament.status === 'finished' ? e : { ...e, ...live };
    }),
    matches
  };
}

// Shared by result / edit: games come in as p1_games / p2_games.
function readGames(body, tierConfig, match) {
  const has = body.p1_games != null || body.p2_games != null;
  if (!has) {
    if (tierConfig.track_games) throw httpErr(400, 'Enter both game scores (Track game scores is on)');
    return null;
  }
  return [body.p1_games, body.p2_games];
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Hall routes — events
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

// List (Historical tab uses the finished ones).
router.get('/hall/knockout-tournaments', requireAuth, requireHallAuth, route(async (req, res) => {
  const r = await pool.query(
    `SELECT kt.tournament_id, kt.name, kt.status, kt.config, kt.public_id, kt.is_one_off, kt.created_at, kt.started_at, kt.finished_at,
            (SELECT COUNT(*)::int FROM knockout_entries e WHERE e.tournament_id = kt.tournament_id) AS player_count,
            (SELECT COUNT(*)::int FROM knockout_tiers t WHERE t.tournament_id = kt.tournament_id) AS tier_count,
            COALESCE((SELECT json_agg(json_build_object('tier_idx', ket.tier_idx, 'id', et.id, 'name', et.name,
                                                        'is_active', et.is_active) ORDER BY ket.tier_idx, et.name)
                        FROM knockout_event_tags ket JOIN event_tags et ON et.id = ket.tag_id
                       WHERE ket.tournament_id = kt.tournament_id), '[]'::json) AS tags
       FROM knockout_tournaments kt WHERE kt.poolhall_id = $1 ORDER BY kt.created_at DESC`,
    [req.hallId]
  );
  res.json({ tournaments: r.rows });
}));

// Create: the event plus tier 0 (a copy of the event config).
router.post('/hall/knockout-tournaments', requireAuth, requireHallAdmin, route(async (req, res) => {
  const name = (req.body.name || '').trim();
  if (!name) throw httpErr(400, 'Knockout name is required');
  if (name.length > 120) throw httpErr(400, 'Name is too long (120 characters max)');
  const config = normalizeConfig(req.body.config);
  const isOneOff = req.body.is_one_off === true;
  noHandicap({ is_one_off: isOneOff }, config);
  const tournament = await inTx(async client => {
    // One active event per hall. Lock the hall's rows so two creates can't both pass the check.
    await client.query(`SELECT pg_advisory_xact_lock(hashtext('knockout_create'), $1)`, [req.hallId]);
    const active = await client.query(
      `SELECT tournament_id FROM knockout_tournaments WHERE poolhall_id = $1 AND status IN ('setup','running') LIMIT 1`,
      [req.hallId]
    );
    if (active.rows.length) throw httpErr(409, 'A knockout is already active. Finish it before creating a new one.');
    const r = await client.query(
      `INSERT INTO knockout_tournaments (poolhall_id, name, config, public_id, is_one_off)
       VALUES ($1, $2, $3, LEFT(MD5(RANDOM()::TEXT), 12), $4)
       RETURNING tournament_id, poolhall_id, name, status, config, public_id, is_one_off, created_at`,
      [req.hallId, name, JSON.stringify(config), isOneOff]
    );
    await client.query(
      `INSERT INTO knockout_tiers (tournament_id, tier_idx, name, config) VALUES ($1, 0, NULL, $2)`,
      [r.rows[0].tournament_id, JSON.stringify(config)]
    );
    return r.rows[0];
  });
  await logEventAudit(pool, {
    poolhallId: req.hallId, eventType: EVENT_TYPE, eventId: tournament.tournament_id, action: 'created', req, snapshot: tournament
  });
  res.status(201).json(await fullEvent(pool, tournament.tournament_id, req.hallId));
}));

router.get('/hall/knockout-tournaments/:id', requireAuth, requireHallAuth, route(async (req, res) => {
  res.json(await fullEvent(pool, intParam(req.params.id, 'id'), req.hallId));
}));

// Update name and/or main settings (config is merged at the top level). Tiers still in setup that were never customised
// follow the new settings.
router.put('/hall/knockout-tournaments/:id', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    if (req.body.name !== undefined) {
      const name = String(req.body.name || '').trim();
      if (!name) throw httpErr(400, 'Knockout name is required');
      if (name.length > 120) throw httpErr(400, 'Name is too long (120 characters max)');
      await client.query(`UPDATE knockout_tournaments SET name = $2, updated_at = NOW() WHERE tournament_id = $1`, [id, name]);
    }
    if (req.body.config !== undefined) {
      const oldCfg = normalizeConfig(t.config);
      const newCfg = mergeConfig(oldCfg, req.body.config);
      noHandicap(t, newCfg);
      await client.query(`UPDATE knockout_tournaments SET config = $2, updated_at = NOW() WHERE tournament_id = $1`,
        [id, JSON.stringify(newCfg)]);
      const tiers = await client.query(
        `SELECT tier_idx, config FROM knockout_tiers WHERE tournament_id = $1 AND status = 'setup' FOR UPDATE`, [id]
      );
      const oldKey = stableStringify(oldCfg);
      for (const tier of tiers.rows) {
        if (stableStringify(normalizeConfig(tier.config)) === oldKey) {
          await client.query(`UPDATE knockout_tiers SET config = $3, updated_at = NOW() WHERE tournament_id = $1 AND tier_idx = $2`,
            [id, tier.tier_idx, JSON.stringify(newCfg)]);
        }
      }
      // One bracket, already locked: the page still edits the "main" settings, so what may change after the lock goes to it too.
      const all = await client.query(`SELECT tier_idx, config, status FROM knockout_tiers WHERE tournament_id = $1 FOR UPDATE`, [id]);
      if (all.rows.length === 1 && all.rows[0].status !== 'setup') {
        const patch = Object.fromEntries(Object.entries(req.body.config).filter(([k]) => LOCKED_TIER_KEYS.has(k)));
        await client.query(`UPDATE knockout_tiers SET config = $3, updated_at = NOW() WHERE tournament_id = $1 AND tier_idx = $2`,
          [id, all.rows[0].tier_idx, JSON.stringify(mergeConfig(normalizeConfig(all.rows[0].config), patch))]);
      }
    }
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// Delete — any status. Cascades tiers, entries, matches and tags. Lifetime stats are counted live, so they drop too.
router.delete('/hall/knockout-tournaments/:id', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const t = await getTournament(pool, id, req.hallId);
  if (t.is_one_off) {
    await inTx(async client => auditOneOff(client, req, id, 'deleted', await wipeOneOff(client, id, req.hallId)));
    return res.json({ message: 'Knockout deleted', tournament: { tournament_id: id, name: t.name } });
  }
  const counts = await pool.query(
    `SELECT (SELECT COUNT(*)::int FROM knockout_entries WHERE tournament_id = $1) AS player_count,
            (SELECT COUNT(*)::int FROM knockout_tiers   WHERE tournament_id = $1) AS tier_count,
            (SELECT COUNT(*)::int FROM knockout_matches WHERE tournament_id = $1 AND status = 'done' AND NOT is_bye) AS matches_done`,
    [id]
  );
  const roster = await pool.query(
    `SELECT p.first_name, p.last_name FROM knockout_entries e JOIN player p ON p.player_id = e.player_id
      WHERE e.tournament_id = $1 ORDER BY e.tier_idx, p.last_name, p.first_name`, [id]
  );
  const r = await pool.query(
    `DELETE FROM knockout_tournaments WHERE tournament_id = $1 AND poolhall_id = $2 RETURNING tournament_id, name`, [id, req.hallId]
  );
  if (r.rows.length === 0) throw httpErr(404, 'Knockout not found');
  await logEventAudit(pool, {
    poolhallId: req.hallId, eventType: EVENT_TYPE, eventId: id, action: 'deleted', req, snapshot: t,
    detail: { ...counts.rows[0], roster: roster.rows.map(p => `${p.first_name} ${p.last_name}`) }
  });
  res.json({ message: 'Knockout deleted', tournament: r.rows[0] });
}));

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Tiers
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

// Add a tier — starts as a copy of the main settings.
router.post('/hall/knockout-tournaments/:id/tiers', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    const next = await client.query(`SELECT COALESCE(MAX(tier_idx), -1) + 1 AS idx FROM knockout_tiers WHERE tournament_id = $1`, [id]);
    const name = req.body.name ? String(req.body.name).trim().slice(0, 60) : null;
    const cfg = req.body.config ? mergeConfig(normalizeConfig(t.config), req.body.config) : normalizeConfig(t.config);
    noHandicap(t, cfg);
    await client.query(`INSERT INTO knockout_tiers (tournament_id, tier_idx, name, config) VALUES ($1, $2, $3, $4)`,
      [id, next.rows[0].idx, name, JSON.stringify(cfg)]);
  });
  res.status(201).json(await fullEvent(pool, id, req.hallId));
}));

// Rename a tier and/or change its settings (merged). After its draw is locked only payouts / prize pool / tables /
// track_games can change.
router.put('/hall/knockout-tournaments/:id/tiers/:tierIdx', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const tierIdx = intParam(req.params.tierIdx, 'tier');
  await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    const tier = await getTier(client, id, tierIdx, { lock: true });
    if (req.body.name !== undefined) {
      const name = req.body.name ? String(req.body.name).trim().slice(0, 60) : null;
      await client.query(`UPDATE knockout_tiers SET name = $3, updated_at = NOW() WHERE tournament_id = $1 AND tier_idx = $2`,
        [id, tierIdx, name]);
    }
    if (req.body.config !== undefined) {
      if (tier.status !== 'setup') {
        const blocked = Object.keys(req.body.config || {}).filter(k => !LOCKED_TIER_KEYS.has(k));
        if (blocked.length) throw httpErr(409, `The draw is locked — ${blocked.join(', ')} can no longer change`);
      }
      const cfg = mergeConfig(normalizeConfig(tier.config), req.body.config);
      noHandicap(t, cfg);
      await client.query(`UPDATE knockout_tiers SET config = $3, updated_at = NOW() WHERE tournament_id = $1 AND tier_idx = $2`,
        [id, tierIdx, JSON.stringify(cfg)]);
    }
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// Remove a tier (setup only, never tier 0). Its players move to tier 0 (which must also still be in setup).
router.delete('/hall/knockout-tournaments/:id/tiers/:tierIdx', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const tierIdx = intParam(req.params.tierIdx, 'tier');
  if (tierIdx === 0) throw httpErr(400, 'The first tier cannot be removed');
  await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    const tier = await getTier(client, id, tierIdx, { lock: true });
    tierInSetup(tier);
    const n = await client.query(`SELECT COUNT(*)::int AS n FROM knockout_entries WHERE tournament_id = $1 AND tier_idx = $2`, [id, tierIdx]);
    if (n.rows[0].n > 0) {
      const t0 = await getTier(client, id, 0, { lock: true });
      if (t0.status !== 'setup') throw httpErr(409, 'Move this tier’s players first — the first tier’s draw is locked');
      await client.query(`UPDATE knockout_entries SET tier_idx = 0, draw_position = NULL WHERE tournament_id = $1 AND tier_idx = $2`, [id, tierIdx]);
      await clearDraw(client, id, 0);
    }
    await client.query(`DELETE FROM knockout_tiers WHERE tournament_id = $1 AND tier_idx = $2`, [id, tierIdx]);
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// Place players by hand: { assignments: [{ player_id, tier_idx }] }. Both the old and new tier must be in setup.
router.put('/hall/knockout-tournaments/:id/tier-assignments', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const list = req.body.assignments;
  if (!Array.isArray(list)) throw httpErr(400, 'assignments must be a list');
  await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    const tiers = await client.query(`SELECT tier_idx, status FROM knockout_tiers WHERE tournament_id = $1 FOR UPDATE`, [id]);
    const statusOf = new Map(tiers.rows.map(r => [r.tier_idx, r.status]));
    const entries = await client.query(`SELECT player_id, tier_idx FROM knockout_entries WHERE tournament_id = $1`, [id]);
    const tierOf = new Map(entries.rows.map(r => [r.player_id, r.tier_idx]));
    const touched = new Set();
    for (const a of list) {
      const pid = Number(a.player_id), to = Number(a.tier_idx);
      if (!tierOf.has(pid)) throw httpErr(400, `Player ${a.player_id} is not in this knockout`);
      if (!statusOf.has(to)) throw httpErr(400, `No tier ${a.tier_idx}`);
      const from = tierOf.get(pid);
      if (from === to) continue;
      if (statusOf.get(from) !== 'setup' || statusOf.get(to) !== 'setup') throw httpErr(409, 'Players can only move between tiers whose draw is not locked');
      await client.query(`UPDATE knockout_entries SET tier_idx = $3 WHERE tournament_id = $1 AND player_id = $2`, [id, pid, to]);
      tierOf.set(pid, to);
      touched.add(from); touched.add(to);
    }
    for (const ti of touched) await clearDraw(client, id, ti);
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// Assign Randomly / Assign Tiered across every tier still in setup: { mode: 'random' | 'tiered' }.
// Random deals a shuffled list round the tiers; Tiered sorts by hall rating (highest first, unrated last) and cuts the
// list into even blocks, tier 0 = strongest. Only decides the bracket — who plays whom inside a tier is still a random draw.
router.post('/hall/knockout-tournaments/:id/tier-assignments/auto', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const mode = req.body.mode;
  if (mode !== 'random' && mode !== 'tiered') throw httpErr(400, 'mode must be random or tiered');
  await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    const tiers = await client.query(
      `SELECT tier_idx FROM knockout_tiers WHERE tournament_id = $1 AND status = 'setup' ORDER BY tier_idx FOR UPDATE`, [id]
    );
    const open = tiers.rows.map(r => r.tier_idx);
    if (open.length < 2) throw httpErr(409, 'Needs at least two tiers whose draw is not locked');
    const players = await client.query(
      `SELECT e.player_id, p.hall_rating FROM knockout_entries e JOIN player p ON p.player_id = e.player_id
        WHERE e.tournament_id = $1 AND e.tier_idx = ANY($2::smallint[])`, [id, open]
    );
    let ordered;
    if (mode === 'random') {
      ordered = K.randomDrawOrder(players.rows.map(r => r.player_id));
      for (let i = 0; i < ordered.length; i++) {
        await client.query(`UPDATE knockout_entries SET tier_idx = $3 WHERE tournament_id = $1 AND player_id = $2`,
          [id, ordered[i], open[i % open.length]]);
      }
    } else {
      // Ties and unrated players are shuffled first, so the cut between two tiers isn't decided by insertion order.
      ordered = K.randomDrawOrder(players.rows.map(r => r.player_id));
      const rating = new Map(players.rows.map(r => [r.player_id, r.hall_rating == null ? null : Number(r.hall_rating)]));
      ordered.sort((a, b) => {
        const ra = rating.get(a), rb = rating.get(b);
        if (ra == null && rb == null) return 0;
        if (ra == null) return 1;
        if (rb == null) return -1;
        return rb - ra;
      });
      const n = ordered.length, k = open.length;
      for (let i = 0; i < n; i++) {
        const block = Math.min(k - 1, Math.floor((i * k) / n));
        await client.query(`UPDATE knockout_entries SET tier_idx = $3 WHERE tournament_id = $1 AND player_id = $2`,
          [id, ordered[i], open[block]]);
      }
    }
    for (const ti of open) await clearDraw(client, id, ti);
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// Tags per tier. Allowed in any status — the Historical tab edits tags after Finish.
router.put('/hall/knockout-tournaments/:id/tiers/:tierIdx/tags', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const tierIdx = intParam(req.params.tierIdx, 'tier');
  const tagIds = Array.isArray(req.body.tag_ids) ? [...new Set(req.body.tag_ids.map(n => parseInt(n, 10)))] : [];
  if (tagIds.some(n => !Number.isInteger(n))) throw httpErr(400, 'tag_ids must be integers');
  const tags = await inTx(async client => {
    const t = await getTournament(client, id, req.hallId);
    if (t.is_one_off) throw httpErr(409, 'A One Off knockout cannot have tags');
    await getTier(client, id, tierIdx, { lock: true });
    if (tagIds.length) {
      const valid = await client.query(`SELECT id FROM event_tags WHERE poolhall_id = $1 AND id = ANY($2::int[])`, [req.hallId, tagIds]);
      if (valid.rows.length !== tagIds.length) throw httpErr(400, 'One or more tag_ids are invalid for this hall');
    }
    await client.query(`DELETE FROM knockout_event_tags WHERE tournament_id = $1 AND tier_idx = $2`, [id, tierIdx]);
    for (const tagId of tagIds) {
      await client.query(`INSERT INTO knockout_event_tags (tournament_id, tier_idx, tag_id) VALUES ($1, $2, $3)`, [id, tierIdx, tagId]);
    }
    const r = await client.query(
      `SELECT et.id, et.name, et.is_active FROM knockout_event_tags ket JOIN event_tags et ON et.id = ket.tag_id
        WHERE ket.tournament_id = $1 AND ket.tier_idx = $2 ORDER BY et.name`, [id, tierIdx]
    );
    return r.rows;
  });
  res.json({ tier_idx: tierIdx, tags });
}));

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Entries
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

// Register: { player_ids: [..] } (or { player_id }), optional tier_idx (default 0). Already-registered players are skipped.
router.post('/hall/knockout-tournaments/:id/entries', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const raw = Array.isArray(req.body.player_ids) ? req.body.player_ids : (req.body.player_id != null ? [req.body.player_id] : []);
  const ids = [...new Set(raw.map(Number))];
  if (!ids.length || ids.some(n => !Number.isInteger(n))) throw httpErr(400, 'player_ids is required');
  const tierIdx = req.body.tier_idx == null ? 0 : intParam(req.body.tier_idx, 'tier');
  const added = await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    if (t.is_one_off) throw httpErr(409, 'A One Off knockout takes guests only');
    const tier = await getTier(client, id, tierIdx, { lock: true });
    tierInSetup(tier);
    const ok = await client.query(
      `SELECT player_id FROM player WHERE poolhall_id = $1 AND player_id = ANY($2::int[]) AND deleted_at IS NULL`, [req.hallId, ids]
    );
    if (ok.rows.length !== ids.length) throw httpErr(404, 'One or more players were not found');
    const r = await client.query(
      `INSERT INTO knockout_entries (tournament_id, player_id, tier_idx)
       SELECT $1, unnest($2::int[]), $3 ON CONFLICT (tournament_id, player_id) DO NOTHING RETURNING player_id`,
      [id, ids, tierIdx]
    );
    if (r.rows.length) await clearDraw(client, id, tierIdx);
    return r.rows.map(x => x.player_id);
  });
  res.status(201).json({ added, ...(await fullEvent(pool, id, req.hallId)) });
}));

// One Off: add a guest — { first_name, last_name?, tier_idx? }. Creates the guest `player` row (soft-deleted from birth, no
// rating, tagged with this event) and the entry together. Two guests can't have exactly the same name: the bracket and the
// tap-the-winner buttons could not tell them apart.
router.post('/hall/knockout-tournaments/:id/guests', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const clean = v => String(v || '').trim().replace(/\s+/g, ' ').slice(0, 60);
  const first = clean(req.body.first_name), last = clean(req.body.last_name);
  if (!first) throw httpErr(400, 'Guest name is required');
  const tierIdx = req.body.tier_idx == null ? 0 : intParam(req.body.tier_idx, 'tier');
  const guest = await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    if (!t.is_one_off) throw httpErr(409, 'Guests can only be added to a One Off knockout');
    notFinished(t);
    tierInSetup(await getTier(client, id, tierIdx, { lock: true }));
    const have = await client.query(
      `SELECT COUNT(*)::int AS n,
              COUNT(*) FILTER (WHERE LOWER(TRIM(first_name || ' ' || COALESCE(last_name, ''))) = LOWER($2))::int AS same
         FROM player WHERE guest_knockout_id = $1`, [id, `${first} ${last}`.trim()]
    );
    if (have.rows[0].n >= 128) throw httpErr(409, 'A One Off knockout is limited to 128 guests');
    if (have.rows[0].same) throw httpErr(409, `There is already a guest called ${`${first} ${last}`.trim()} — add an initial to tell them apart`);
    const p = await client.query(
      `INSERT INTO player (poolhall_id, first_name, last_name, guest_knockout_id, deleted_at)
       VALUES ($1, $2, $3, $4, NOW()) RETURNING player_id, first_name, last_name`,
      [req.hallId, first, last || null, id]
    );
    await client.query(`INSERT INTO knockout_entries (tournament_id, player_id, tier_idx) VALUES ($1, $2, $3)`,
      [id, p.rows[0].player_id, tierIdx]);
    await clearDraw(client, id, tierIdx);
    return p.rows[0];
  });
  res.status(201).json({ added: [guest.player_id], ...(await fullEvent(pool, id, req.hallId)) });
}));

router.delete('/hall/knockout-tournaments/:id/entries/:playerId', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const pid = intParam(req.params.playerId, 'player');
  await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    const e = await client.query(`SELECT tier_idx FROM knockout_entries WHERE tournament_id = $1 AND player_id = $2`, [id, pid]);
    if (!e.rows.length) throw httpErr(404, 'Player is not in this knockout');
    const tier = await getTier(client, id, e.rows[0].tier_idx, { lock: true });
    tierInSetup(tier);
    await client.query(`DELETE FROM knockout_entries WHERE tournament_id = $1 AND player_id = $2`, [id, pid]);
    // One Off: the guest exists only for this event, and a tier in setup has no matches pointing at him.
    if (t.is_one_off) await client.query(`DELETE FROM player WHERE player_id = $1 AND guest_knockout_id = $2`, [pid, id]);
    await clearDraw(client, id, tier.tier_idx);
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Draw — random draw, swap, lock, unlock
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

async function drawTier(client, id, tierIdx) {
  const players = await client.query(`SELECT player_id FROM knockout_entries WHERE tournament_id = $1 AND tier_idx = $2`, [id, tierIdx]);
  const order = K.randomDrawOrder(players.rows.map(r => r.player_id));
  for (let i = 0; i < order.length; i++) {
    await client.query(`UPDATE knockout_entries SET draw_position = $3 WHERE tournament_id = $1 AND player_id = $2`, [id, order[i], i + 1]);
  }
  return order;
}

// Draw order of a tier, or null if any entry has no position.
async function drawOrder(client, id, tierIdx) {
  const r = await client.query(
    `SELECT player_id, draw_position FROM knockout_entries WHERE tournament_id = $1 AND tier_idx = $2 ORDER BY draw_position`, [id, tierIdx]
  );
  if (r.rows.some(x => x.draw_position == null)) return null;
  return r.rows.map(x => x.player_id);
}

// (Re)build a locked tier's bracket from its current draw, replacing any match rows.
async function buildTierBracket(client, id, tierIdx, tierConfig, order) {
  const cfg = normalizeConfig(tierConfig);
  const state = K.buildBracket({ entrants: order, format: cfg.format, trueDouble: cfg.true_double, thirdPlace: cfg.third_place });
  const entries = await getEntries(client, id, tierIdx);
  await client.query(`DELETE FROM knockout_matches WHERE tournament_id = $1 AND tier_idx = $2`, [id, tierIdx]);
  await insertBracket(client, id, tierIdx, state, new Map(entries.map(e => [e.player_id, e])));
  return state;
}

// Random draw (or redraw) of a tier still in setup. Returns the round-1 preview.
router.post('/hall/knockout-tournaments/:id/tiers/:tierIdx/draw', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const tierIdx = intParam(req.params.tierIdx, 'tier');
  await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    const tier = await getTier(client, id, tierIdx, { lock: true });
    tierInSetup(tier);
    const order = await drawTier(client, id, tierIdx);
    if (order.length < 2) throw httpErr(409, 'A tier needs at least 2 players');
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// Swap two players' draw positions: { player_a, player_b }. Allowed until the tier's first result / match in play.
// After lock the bracket is rebuilt from the new order.
router.post('/hall/knockout-tournaments/:id/tiers/:tierIdx/swap', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const tierIdx = intParam(req.params.tierIdx, 'tier');
  const a = Number(req.body.player_a), b = Number(req.body.player_b);
  if (!Number.isInteger(a) || !Number.isInteger(b) || a === b) throw httpErr(400, 'player_a and player_b must be two different players');
  const detail = await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    const tier = await getTier(client, id, tierIdx, { lock: true });
    if (tier.status !== 'setup' && bracketStarted(await getMatchRows(client, id, tierIdx))) {
      throw httpErr(409, 'The draw is frozen — a match has been played or started');
    }
    const r = await client.query(
      `SELECT player_id, draw_position FROM knockout_entries WHERE tournament_id = $1 AND tier_idx = $2 AND player_id = ANY($3::int[])`,
      [id, tierIdx, [a, b]]
    );
    if (r.rows.length !== 2) throw httpErr(400, 'Both players must be in this tier');
    if (r.rows.some(x => x.draw_position == null)) throw httpErr(409, 'Do the draw first');
    const pos = new Map(r.rows.map(x => [x.player_id, x.draw_position]));
    // Positions are 1-based and unique only by convention (no DB constraint), so a plain two-row update is safe.
    await client.query(`UPDATE knockout_entries SET draw_position = $3 WHERE tournament_id = $1 AND player_id = $2`, [id, a, pos.get(b)]);
    await client.query(`UPDATE knockout_entries SET draw_position = $3 WHERE tournament_id = $1 AND player_id = $2`, [id, b, pos.get(a)]);
    if (tier.status !== 'setup') {
      await buildTierBracket(client, id, tierIdx, tier.config, await drawOrder(client, id, tierIdx));
    }
    const d = { tier_idx: tierIdx, player_a: a, player_b: b, from: pos.get(a), to: pos.get(b), after_lock: tier.status !== 'setup' };
    await logEventAudit(client, { poolhallId: req.hallId, eventType: EVENT_TYPE, eventId: id, action: 'draw_swap', req, detail: d });
    return d;
  });
  res.json({ swap: detail, ...(await fullEvent(pool, id, req.hallId)) });
}));

// Lock a tier's draw: fix ratings + races on each entry, build the whole bracket, tier → running, event → running.
// No (complete) draw yet → does a fresh random draw first.
router.post('/hall/knockout-tournaments/:id/tiers/:tierIdx/lock', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const tierIdx = intParam(req.params.tierIdx, 'tier');
  await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    const tier = await getTier(client, id, tierIdx, { lock: true });
    tierInSetup(tier);
    let order = await drawOrder(client, id, tierIdx);
    if (!order || order.length === 0) order = await drawTier(client, id, tierIdx);
    if (order.length < 2) throw httpErr(409, 'A tier needs at least 2 players');
    const cfg = normalizeConfig(tier.config);
    // Fix ratings and races now: a rating change during the event changes nothing already set.
    const players = await client.query(
      `SELECT p.player_id, p.hall_rating, p.tier FROM knockout_entries e JOIN player p ON p.player_id = e.player_id
        WHERE e.tournament_id = $1 AND e.tier_idx = $2`, [id, tierIdx]
    );
    for (const p of players.rows) {
      const races = K.racesForPlayer(cfg, p);
      await client.query(
        `UPDATE knockout_entries SET rating_snapshot = $3, tier_snapshot = $4, race_winners = $5, race_losers = $6
          WHERE tournament_id = $1 AND player_id = $2`,
        [id, p.player_id, p.hall_rating, p.tier ? String(p.tier).slice(0, 1) : null, races.winners, races.losers]
      );
    }
    await buildTierBracket(client, id, tierIdx, cfg, order);
    await client.query(
      `UPDATE knockout_tiers SET status = 'running', draw_locked_at = NOW(), updated_at = NOW() WHERE tournament_id = $1 AND tier_idx = $2`,
      [id, tierIdx]
    );
    await client.query(
      `UPDATE knockout_tournaments SET status = 'running', started_at = COALESCE(started_at, NOW()), updated_at = NOW() WHERE tournament_id = $1`, [id]
    );
    await logEventAudit(client, {
      poolhallId: req.hallId, eventType: EVENT_TYPE, eventId: id, action: 'draw_locked', req,
      detail: { tier_idx: tierIdx, players: order.length, format: cfg.format, draw: order }
    });
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// Unlock (e.g. a late arrival): only before any real result / match in play. Deletes the bracket, keeps the draw.
router.post('/hall/knockout-tournaments/:id/tiers/:tierIdx/unlock', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const tierIdx = intParam(req.params.tierIdx, 'tier');
  await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    const tier = await getTier(client, id, tierIdx, { lock: true });
    if (tier.status === 'setup') throw httpErr(409, 'This tier’s draw is not locked');
    if (bracketStarted(await getMatchRows(client, id, tierIdx))) throw httpErr(409, 'A match has been played or started — roll back instead');
    await client.query(`DELETE FROM knockout_matches WHERE tournament_id = $1 AND tier_idx = $2`, [id, tierIdx]);
    await client.query(
      `UPDATE knockout_tiers SET status = 'setup', draw_locked_at = NULL, updated_at = NOW() WHERE tournament_id = $1 AND tier_idx = $2`,
      [id, tierIdx]
    );
    await client.query(
      `UPDATE knockout_tournaments SET status = 'setup', updated_at = NOW()
        WHERE tournament_id = $1 AND NOT EXISTS (SELECT 1 FROM knockout_tiers WHERE tournament_id = $1 AND status <> 'setup')`, [id]
    );
    await logEventAudit(client, {
      poolhallId: req.hallId, eventType: EVENT_TYPE, eventId: id, action: 'status_change', req,
      detail: { tier_idx: tierIdx, from: tier.status, to: 'setup', reason: 'draw unlocked' }
    });
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Matches — start, stop, result / edit, roll back
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

// Load + lock everything a match operation needs. Lock order: tournament → tier → match rows.
async function matchContext(client, id, hallId, matchId) {
  const t = await getTournament(client, id, hallId, { lock: true });
  notFinished(t);
  const m = await client.query(`SELECT tier_idx, code FROM knockout_matches WHERE tournament_id = $1 AND match_id = $2`, [id, matchId]);
  if (!m.rows.length) throw httpErr(404, 'Match not found');
  const { tier_idx: tierIdx, code } = m.rows[0];
  const tier = await getTier(client, id, tierIdx, { lock: true });
  const rows = await getMatchRows(client, id, tierIdx);
  const row = rows.find(r => r.code === code);
  const entries = await getEntries(client, id, tierIdx);
  return { t, tier, tierIdx, code, rows, row, state: stateFromRows(rows), entriesById: new Map(entries.map(e => [e.player_id, e])) };
}

// Start: ready → playing, optional table { table_number }.
router.post('/hall/knockout-tournaments/:id/matches/:matchId/start', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const matchId = intParam(req.params.matchId, 'match');
  const table = req.body.table_number == null || req.body.table_number === '' ? null : Number(req.body.table_number);
  if (table != null && (!Number.isInteger(table) || table < 1 || table > 999)) throw httpErr(400, 'Invalid table number');
  await inTx(async client => {
    const ctx = await matchContext(client, id, req.hallId, matchId);
    if (ctx.row.status !== 'ready') throw httpErr(409, `${ctx.code} is not ready to start (status ${ctx.row.status})`);
    if (table != null) {
      const busy = await client.query(
        `SELECT code, tier_idx FROM knockout_matches WHERE tournament_id = $1 AND status = 'playing' AND table_number = $2`, [id, table]
      );
      if (busy.rows.length) throw httpErr(409, `Table ${table} is in use (${busy.rows[0].code})`);
    }
    await client.query(
      `UPDATE knockout_matches SET status = 'playing', table_number = $3, started_at = NOW(), updated_at = NOW()
        WHERE tournament_id = $1 AND match_id = $2`, [id, matchId, table]
    );
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// Stop: playing → ready (started by mistake). Clears the table.
router.post('/hall/knockout-tournaments/:id/matches/:matchId/stop', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const matchId = intParam(req.params.matchId, 'match');
  await inTx(async client => {
    const ctx = await matchContext(client, id, req.hallId, matchId);
    if (ctx.row.status !== 'playing') throw httpErr(409, `${ctx.code} is not in play`);
    await client.query(
      `UPDATE knockout_matches SET status = 'ready', table_number = NULL, started_at = NULL, updated_at = NOW()
        WHERE tournament_id = $1 AND match_id = $2`, [id, matchId]
    );
  });
  res.json(await fullEvent(pool, id, req.hallId));
}));

// Result: { winner_id, p1_games?, p2_games? }.
// Ready / playing → records it. Already done → a plain edit if nothing after it has a result (audit score_corrected);
// otherwise 409 { needs_rollback: true, affected: [codes] } and the admin must roll back first.
router.put('/hall/knockout-tournaments/:id/matches/:matchId/result', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const matchId = intParam(req.params.matchId, 'match');
  const winnerId = Number(req.body.winner_id);
  const out = await inTx(async client => {
    const ctx = await matchContext(client, id, req.hallId, matchId);
    const { state, code, row, tier, tierIdx, entriesById } = ctx;
    if (row.is_bye) throw httpErr(409, `${code} is a bye`);
    if (winnerId !== row.p1_id && winnerId !== row.p2_id) throw httpErr(400, 'winner_id must be one of the two players');
    const winnerSlot = winnerId === row.p1_id ? 0 : 1;
    const cfg = normalizeConfig(tier.config);
    const games = readGames(req.body, cfg, row);
    if (games) {
      const msg = K.validateGames([row.p1_race, row.p2_race], winnerSlot, games);
      if (msg) throw httpErr(400, msg);
    }

    let changed;
    let edit = null;
    if (row.status === 'done') {
      const affected = K.downstreamResults(state, code);
      if (affected.length) {
        throw httpErr(409, `Changing ${code} would wipe later results — roll back first`, { needs_rollback: true, affected });
      }
      edit = { before: { winner_id: row.winner_id, p1_games: row.p1_games, p2_games: row.p2_games } };
      const cleared = K.rollback(state, code);
      changed = [...new Set([...cleared, ...K.applyResult(state, code, winnerSlot, games)])];
    } else {
      changed = K.applyResult(state, code, winnerSlot, games);
    }
    await writeBack(client, id, tierIdx, state, changed, entriesById);
    // A plain edit keeps the match's table and start time (writeBack only clears them for waiting matches).
    await client.query(
      `UPDATE knockout_matches SET entered_by_user_id = $3 WHERE tournament_id = $1 AND match_id = $2`, [id, matchId, req.user.user_id || null]
    );
    const tierStatus = await syncTierStatus(client, id, tierIdx, state);
    if (edit) {
      await logEventAudit(client, {
        poolhallId: req.hallId, eventType: EVENT_TYPE, eventId: id, action: 'score_corrected', req,
        detail: { tier_idx: tierIdx, code, ...edit, after: { winner_id: winnerId, p1_games: games ? games[0] : null, p2_games: games ? games[1] : null } }
      });
    }
    return { code, changed, tier_status: tierStatus, champion_id: K.champion(state), edited: !!edit };
  });
  res.json({ result: out, ...(await fullEvent(pool, id, req.hallId)) });
}));

// What a change to this match would wipe — the page asks before offering Edit vs Roll back.
router.get('/hall/knockout-tournaments/:id/matches/:matchId/downstream', requireAuth, requireHallAuth, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const matchId = intParam(req.params.matchId, 'match');
  await getTournament(pool, id, req.hallId);
  const m = await pool.query(`SELECT tier_idx, code FROM knockout_matches WHERE tournament_id = $1 AND match_id = $2`, [id, matchId]);
  if (!m.rows.length) throw httpErr(404, 'Match not found');
  const state = stateFromRows(await getMatchRows(pool, id, m.rows[0].tier_idx));
  res.json({ code: m.rows[0].code, affected: K.downstreamResults(state, m.rows[0].code) });
}));

// Roll back: clear this match's result and everything after it (confirmed by the admin).
router.post('/hall/knockout-tournaments/:id/matches/:matchId/rollback', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const matchId = intParam(req.params.matchId, 'match');
  const out = await inTx(async client => {
    const ctx = await matchContext(client, id, req.hallId, matchId);
    const { state, code, rows, tierIdx, entriesById } = ctx;
    const affected = K.downstreamResults(state, code);
    const changed = K.rollback(state, code);
    const before = rows.filter(r => r.code === code || affected.includes(r.code))
      .map(r => ({ code: r.code, p1_id: r.p1_id, p2_id: r.p2_id, winner_id: r.winner_id, p1_games: r.p1_games, p2_games: r.p2_games, status: r.status }));
    await writeBack(client, id, tierIdx, state, changed, entriesById);
    const tierStatus = await syncTierStatus(client, id, tierIdx, state);
    await logEventAudit(client, {
      poolhallId: req.hallId, eventType: EVENT_TYPE, eventId: id, action: 'rolled_back', req,
      snapshot: before, detail: { tier_idx: tierIdx, code, cleared: affected }
    });
    return { code, cleared: affected, changed, tier_status: tierStatus };
  });
  res.json({ rollback: out, ...(await fullEvent(pool, id, req.hallId)) });
}));

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Finish — places, payouts, records, lifetime stats
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Every tier with players must have a champion. Tiers left empty are ignored. Payouts come from each tier's config.
// Shared by Finish and a One Off's Finish: writes places, payouts and records on the entries and marks the event finished.
// `lifetime` = also add to knockout_player_stats. Returns [{ tier_idx, champion_id, players }].
async function recordFinish(client, id, hallId, { lifetime }) {
  const tiers = await client.query(`SELECT tier_idx, name, config, status FROM knockout_tiers WHERE tournament_id = $1 ORDER BY tier_idx FOR UPDATE`, [id]);
  const out = [];
  for (const tier of tiers.rows) {
    const entries = await getEntries(client, id, tier.tier_idx);
    if (!entries.length) continue;
    if (tier.status !== 'done') throw httpErr(409, `Tier ${tier.name || tier.tier_idx} has not finished yet`);
    const rows = await getMatchRows(client, id, tier.tier_idx);
    const state = stateFromRows(rows);
    const places = K.finishingPlaces(state);
    const records = liveRecords(rows);
    const cfg = normalizeConfig(tier.config);
    const payouts = moneyFor(cfg, entries.length).payouts;
    for (const p of places) {
      const rec = records.get(p.player_id) || { sets_won: 0, sets_lost: 0, games_won: 0, games_lost: 0 };
      const tracked = rows.some(r => r.p1_games != null && (r.p1_id === p.player_id || r.p2_id === p.player_id));
      await client.query(
        `UPDATE knockout_entries SET place = $3, place_to = $4, payout = $5, sets_won = $6, sets_lost = $7, games_won = $8, games_lost = $9
          WHERE tournament_id = $1 AND player_id = $2`,
        [id, p.player_id, p.place, p.place_to, payoutFor(payouts, p.place, p.place_to),
         rec.sets_won, rec.sets_lost, tracked ? rec.games_won : null, tracked ? rec.games_lost : null]
      );
      if (lifetime) await client.query(
        `INSERT INTO knockout_player_stats (player_id, poolhall_id, events_played, titles, best_place, sets_won, sets_lost, updated_at)
         VALUES ($1, $2, 1, $3, $4, $5, $6, NOW())
         ON CONFLICT (player_id, poolhall_id) DO UPDATE SET
           events_played = knockout_player_stats.events_played + 1,
           titles        = knockout_player_stats.titles + EXCLUDED.titles,
           best_place    = LEAST(knockout_player_stats.best_place, EXCLUDED.best_place),
           sets_won      = knockout_player_stats.sets_won + EXCLUDED.sets_won,
           sets_lost     = knockout_player_stats.sets_lost + EXCLUDED.sets_lost,
           updated_at    = NOW()`,
        [p.player_id, hallId, p.place === 1 ? 1 : 0, p.place, rec.sets_won, rec.sets_lost]
      );
    }
    out.push({ tier_idx: tier.tier_idx, champion_id: K.champion(state), players: places.length });
  }
  if (!out.length) throw httpErr(409, 'Nothing to finish — no tier has players');
  await client.query(`UPDATE knockout_tournaments SET status = 'finished', finished_at = NOW(), updated_at = NOW() WHERE tournament_id = $1`, [id]);
  return out;
}

router.post('/hall/knockout-tournaments/:id/finish', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const summary = await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    notFinished(t);
    if (t.is_one_off) throw httpErr(409, 'A One Off knockout is erased when it finishes — reload this page to finish it');
    const out = await recordFinish(client, id, req.hallId, { lifetime: true });
    await logEventAudit(client, {
      poolhallId: req.hallId, eventType: EVENT_TYPE, eventId: id, action: 'finished', req, snapshot: t, detail: { tiers: out }
    });
    return out;
  });
  res.json({ finished: summary, ...(await fullEvent(pool, id, req.hallId)) });
}));

// One Off: Finish = erase. Works out the final places and payouts, reads the finished event into the response, then deletes
// everything — all in one transaction, so nothing is ever visible as finished and a failure erases nothing. The response is
// the only copy: the page keeps it on screen for a screenshot.
router.post('/hall/knockout-tournaments/:id/finish-one-off', requireAuth, requireHallAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  const out = await inTx(async client => {
    const t = await getTournament(client, id, req.hallId, { lock: true });
    if (!t.is_one_off) throw httpErr(409, 'Not a One Off knockout — finish it the normal way');
    const finished = await recordFinish(client, id, req.hallId, { lifetime: false });
    const final = await fullEvent(client, id, req.hallId);
    await auditOneOff(client, req, id, 'finished', await wipeOneOff(client, id, req.hallId));
    return { finished, erased: true, ...final };
  });
  res.json(out);
}));

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Lifetime stats — counted LIVE from finished events (2026-12-26), like the other modules since 2026-12-19. Finish and
// Player Swap still write knockout_player_stats, but nothing reads it: it is never decremented when a finished event is
// deleted, and it can't be tag-filtered. A finished event's entries (place set by Finish) are the source.
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

// For GET /hall/players (server.js, via router.liveKnockoutLifetime).
// Returns Map<player_id, {events_played, titles, best_place, sets_won, sets_lost}>.
async function liveKnockoutLifetime(db, hallId) {
  const r = await db.query(
    `SELECT e.player_id,
            COUNT(*)::int AS events_played,
            COUNT(*) FILTER (WHERE e.place = 1)::int AS titles,
            MIN(e.place)::int AS best_place,
            COALESCE(SUM(e.sets_won), 0)::int  AS sets_won,
            COALESCE(SUM(e.sets_lost), 0)::int AS sets_lost
       FROM knockout_entries e
       JOIN knockout_tournaments k ON k.tournament_id = e.tournament_id
      WHERE k.poolhall_id = $1 AND k.status = 'finished' AND e.place IS NOT NULL
      GROUP BY e.player_id`,
    [hallId]
  );
  return new Map(r.rows.map(x => [x.player_id, x]));
}
router.liveKnockoutLifetime = liveKnockoutLifetime;

// Cross-event Knockout standings for halladmin/standings.html (type=knockout). Same shape as /hall/chip-tag-standings.
// Optional ?tag_ids=1,2 (OR across tags). Tags sit on a TIER, so a tag filter counts only the entries in tiers carrying
// it: "U14" never picks up the U18 bracket of the same event. `tags` on a player = every tag on any tier counted here.
// Ranked titles, then sets won, then fewest sets lost. Earnings are admin-only, never on a public page.
router.get('/hall/knockout-tag-standings', requireAuth, requireHallAuth, route(async (req, res) => {
  let tagIds = String(req.query.tag_ids || '').split(',').map(s => parseInt(s, 10)).filter(n => !isNaN(n));
  let tags = [];
  if (tagIds.length) {
    const t = await pool.query(
      `SELECT id, name, is_active FROM event_tags WHERE id = ANY($1::int[]) AND poolhall_id = $2`, [tagIds, req.hallId]
    );
    tags = t.rows;
    if (!tags.length) throw httpErr(404, 'No matching tags found');
    tagIds = tags.map(x => x.id);
  }
  const scope = `
      FROM knockout_entries e
      JOIN knockout_tournaments k ON k.tournament_id = e.tournament_id
     WHERE k.poolhall_id = $1 AND k.status = 'finished' AND e.place IS NOT NULL
       AND ($2::int[] IS NULL OR EXISTS (
             SELECT 1 FROM knockout_event_tags ket
              WHERE ket.tournament_id = e.tournament_id AND ket.tier_idx = e.tier_idx AND ket.tag_id = ANY($2::int[])))`;
  const params = [req.hallId, tagIds.length ? tagIds : null];

  const count = await pool.query(`SELECT COUNT(DISTINCT e.tournament_id)::int AS n ${scope}`, params);
  const rows = await pool.query(
    `SELECT p.player_id, p.first_name, p.last_name, p.hall_rating, s.events_played, s.titles, s.best_place,
            s.sets_won, s.sets_lost, s.earnings
       FROM (SELECT e.player_id,
                    COUNT(*)::int AS events_played,
                    COUNT(*) FILTER (WHERE e.place = 1)::int AS titles,
                    MIN(e.place)::int AS best_place,
                    COALESCE(SUM(e.sets_won), 0)::int  AS sets_won,
                    COALESCE(SUM(e.sets_lost), 0)::int AS sets_lost,
                    COALESCE(SUM(e.payout), 0)::numeric AS earnings
               ${scope}
              GROUP BY e.player_id) s
       JOIN player p ON p.player_id = s.player_id`, params
  );
  const tagRows = await pool.query(
    `SELECT DISTINCT s.player_id, et.id, et.name
       FROM (SELECT e.player_id, e.tournament_id, e.tier_idx ${scope}) s
       JOIN knockout_event_tags t2 ON t2.tournament_id = s.tournament_id AND t2.tier_idx = s.tier_idx
       JOIN event_tags et ON et.id = t2.tag_id`, params
  );
  const tagsByPlayer = new Map();
  for (const r of tagRows.rows) {
    if (!tagsByPlayer.has(r.player_id)) tagsByPlayer.set(r.player_id, []);
    tagsByPlayer.get(r.player_id).push({ id: r.id, name: r.name });
  }

  const players = rows.rows.map(r => ({
    ...r,
    first_name: r.first_name || '',
    last_name: r.last_name || '',
    hall_rating: r.hall_rating != null ? Number(r.hall_rating) : null,
    earnings: Math.round(Number(r.earnings) * 100) / 100,
    tags: (tagsByPlayer.get(r.player_id) || []).sort((a, b) => a.name.localeCompare(b.name))
  })).sort((a, b) => (b.titles - a.titles) || (b.sets_won - a.sets_won) || (a.sets_lost - b.sets_lost)
                     || a.last_name.localeCompare(b.last_name) || a.first_name.localeCompare(b.first_name));

  // Standard competition ranking on the same keys the sort uses.
  const key = p => `${p.titles}|${p.sets_won}|${p.sets_lost}`;
  const n = new Map();
  for (const p of players) n.set(key(p), (n.get(key(p)) || 0) + 1);
  players.forEach((p, i) => {
    const prev = players[i - 1];
    p.placement = prev && key(prev) === key(p) ? prev.placement : i + 1;
    p.shared_placement = n.get(key(p)) > 1;
  });
  res.json({ tags, tournament_count: count.rows[0].n, players });
}));

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Site admin — orphan cleanup for siteadmin/database.html (2026-12-26). Same shape and rules as the chip / Try League /
// Round Robin orphan routes in server.js: events still in setup or running, any hall; the delete writes no audit row,
// only a server log line. Difference: a finished event is refused — it isn't an orphan, and deleting it here would
// take real results off players with nothing in the audit log. The hall's own delete (audited) covers that.
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
router.get('/admin/db/knockout-orphans', requireAuth, requireSiteAdmin, route(async (req, res) => {
  const minDays = parseInt(req.query.min_age_days, 10);
  if (isNaN(minDays) || minDays < 0) throw httpErr(400, 'min_age_days must be a non-negative integer');
  const r = await pool.query(
    `SELECT k.tournament_id, k.name, k.status, k.created_at,
            ph.poolhall_id, ph.poolhall_name, ph.city, ph.province_state,
            EXTRACT(EPOCH FROM (NOW() - k.created_at)) / 86400 AS age_days,
            (SELECT COUNT(*)::int FROM knockout_entries e WHERE e.tournament_id = k.tournament_id) AS player_count
       FROM knockout_tournaments k JOIN poolhall ph ON ph.poolhall_id = k.poolhall_id
      WHERE k.status IN ('setup', 'running')
        AND k.created_at < NOW() - ($1 || ' days')::INTERVAL
      ORDER BY k.created_at ASC`,
    [minDays]
  );
  res.json({ orphans: r.rows });
}));

router.delete('/admin/db/knockout-tournaments/:id', requireAuth, requireSiteAdmin, route(async (req, res) => {
  const id = intParam(req.params.id, 'id');
  // A One Off also has guest player rows to erase.
  const oo = await pool.query(
    `SELECT k.tournament_id, k.poolhall_id, k.name, k.status, ph.poolhall_name FROM knockout_tournaments k
       JOIN poolhall ph ON ph.poolhall_id = k.poolhall_id WHERE k.tournament_id = $1 AND k.is_one_off = true`, [id]
  );
  if (oo.rows.length) {
    const o = oo.rows[0];
    await inTx(client => wipeOneOff(client, id, o.poolhall_id));
    console.log(`[ADMIN DELETE] knockout (One Off) tournament_id=${id} hall="${o.poolhall_name}" status=${o.status} deleted_by=user_id:${req.user.user_id}`);
    return res.json({ deleted: true, tournament_id: id, name: o.name });
  }
  // Status is checked in the DELETE itself, so an event finished after the page loaded is never removed.
  const r = await pool.query(
    `DELETE FROM knockout_tournaments k USING poolhall ph
      WHERE k.tournament_id = $1 AND ph.poolhall_id = k.poolhall_id AND k.status IN ('setup', 'running')
      RETURNING k.tournament_id, k.name, k.status, ph.poolhall_name`, [id]
  );
  if (!r.rows.length) {
    const there = await pool.query(`SELECT 1 FROM knockout_tournaments WHERE tournament_id = $1`, [id]);
    if (there.rows.length) throw httpErr(409, 'This knockout has finished, so it is not an orphan');
    throw httpErr(404, 'Knockout not found');
  }
  const t = r.rows[0];
  console.log(`[ADMIN DELETE] knockout tournament_id=${t.tournament_id} name="${t.name}" hall="${t.poolhall_name}" status=${t.status} deleted_by=user_id:${req.user.user_id}`);
  res.json({ deleted: true, tournament_id: t.tournament_id, name: t.name });
}));

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Public — bracket page behind the QR code. No ratings, no payouts, short names only (PII rule, context_core.md).
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

// First name alone when unique across the event. When first names clash: first name + last-name initial(s), as Round
// Robin does — and if two of them would still read the same (Bob Baker / Bob Bador → "Bob B."), just enough of the
// last name to tell them apart ("Bob Bak." / "Bob Bad."). Identical full names stay identical (nothing more to show).
function shortNames(players) {
  const first = p => (p.first_name || '').trim();
  const last = p => (p.last_name || '').trim();
  const groups = new Map();
  for (const p of players) { const k = first(p).toLowerCase(); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(p); }
  const out = new Map();
  for (const group of groups.values()) {
    if (group.length === 1) { out.set(group[0].player_id, first(group[0])); continue; }
    const initialsOf = p => last(p).split(/\s+/).filter(Boolean).map(w => w[0].toUpperCase() + '.').join('');
    const count = new Map();
    for (const p of group) { const i = initialsOf(p); count.set(i, (count.get(i) || 0) + 1); }
    for (const p of group) {
      const f = first(p), ln = last(p), ini = initialsOf(p);
      if (!ini) { out.set(p.player_id, f); continue; }
      if (count.get(ini) === 1) { out.set(p.player_id, `${f} ${ini}`); continue; }
      // Same initials: the shortest start of the last name no other same-first-name player shares.
      const others = group.filter(q => q !== p).map(q => last(q).toLowerCase());
      let n = 2;
      while (n < ln.length && others.some(o => o.startsWith(ln.slice(0, n).toLowerCase()))) n++;
      out.set(p.player_id, n >= ln.length ? `${f} ${ln}` : `${f} ${ln.slice(0, n)}.`);
    }
  }
  return out;
}

router.get('/public/knockout-tournaments/:publicId', route(async (req, res) => {
  const publicId = String(req.params.publicId || '');
  if (!/^[a-f0-9]{12}$/i.test(publicId)) throw httpErr(404, 'Knockout not found');
  const t = await pool.query(
    `SELECT kt.tournament_id, kt.name, kt.status, kt.started_at, kt.finished_at, ph.poolhall_name
       FROM knockout_tournaments kt JOIN poolhall ph ON ph.poolhall_id = kt.poolhall_id
      WHERE kt.public_id = $1 AND kt.status IN ('running','finished')`, [publicId]
  );
  if (!t.rows.length) throw httpErr(404, 'Knockout not found or not started yet');
  const ev = t.rows[0];
  const tiers = await pool.query(
    `SELECT tier_idx, name, status, config FROM knockout_tiers WHERE tournament_id = $1 AND status <> 'setup' ORDER BY tier_idx`,
    [ev.tournament_id]
  );
  const entries = await getEntries(pool, ev.tournament_id);
  const names = shortNames(entries);
  const matches = await getMatchRows(pool, ev.tournament_id);
  const shown = new Set(tiers.rows.map(r => r.tier_idx));
  const records = liveRecords(matches);
  res.json({
    tournament: { name: ev.name, status: ev.status, poolhall_name: ev.poolhall_name, started_at: ev.started_at, finished_at: ev.finished_at },
    tiers: tiers.rows.map(r => {
      const c = normalizeConfig(r.config);
      const rows = matches.filter(m => m.tier_idx === r.tier_idx);
      return {
        tier_idx: r.tier_idx, name: r.name, status: r.status,
        format: c.format, true_double: c.true_double, third_place: c.third_place,
        race: c.race, handicap: c.handicap.enabled, track_games: c.track_games,
        champion_id: rows.length ? K.champion(stateFromRows(rows)) : null
      };
    }),
    players: entries.filter(e => shown.has(e.tier_idx)).map(e => {
      const rec = records.get(e.player_id) || { sets_won: 0, sets_lost: 0 };
      return { player_id: e.player_id, name: names.get(e.player_id), tier_idx: e.tier_idx, draw_position: e.draw_position,
               place: e.place, place_to: e.place_to, sets_won: rec.sets_won, sets_lost: rec.sets_lost };
    }),
    matches: matches.filter(m => shown.has(m.tier_idx)).map(m => ({
      tier_idx: m.tier_idx, code: m.code, bracket: m.bracket, round: m.round, position: m.position,
      p1_id: m.p1_id, p2_id: m.p2_id, p1_bye: m.p1_bye, p2_bye: m.p2_bye, p1_race: m.p1_race, p2_race: m.p2_race,
      winner_id: m.winner_id, loser_id: m.loser_id, p1_games: m.p1_games, p2_games: m.p2_games, is_bye: m.is_bye, status: m.status,
      table_number: m.table_number, winner_to: m.winner_to, winner_to_slot: m.winner_to_slot,
      loser_to: m.loser_to, loser_to_slot: m.loser_to_slot, started_at: m.started_at, finished_at: m.finished_at
    }))
  });
}));

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Player swap — used by routes/player-swap.js (the hall-wide Player Swap page). Added 2026-12-13.
// Replaces one player with another throughout a running or finished event: the entry row and every match slot, winner
// and loser. Races, ratings and results stay exactly as played (Chris, 2026-12-13) — only who played changes.
// On a finished event the lifetime knockout_player_stats contribution moves from the wrong player to the right one.
// Events still in setup aren't offered: their Players tab already has Remove / Add.
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
const swap = {
  label: 'Knockout',

  async listEvents(db, hallId) {
    const r = await db.query(
      `SELECT k.tournament_id AS event_id, k.name, k.status, k.created_at, k.started_at, k.finished_at,
              (SELECT COUNT(*)::int FROM knockout_entries e WHERE e.tournament_id = k.tournament_id) AS player_count
         FROM knockout_tournaments k
        WHERE k.poolhall_id = $1 AND k.status IN ('running', 'finished') AND k.is_one_off = false
        ORDER BY COALESCE(k.finished_at, k.started_at, k.created_at) DESC
        LIMIT 200`,
      [hallId]
    );
    return r.rows;
  },

  async listPlayers(db, hallId, eventId) {
    const t = await getTournament(db, eventId, hallId);
    if (t.is_one_off) throw httpErr(409, 'One Off knockouts use guests and can\'t be swapped');
    const r = await db.query(
      `SELECT e.player_id, p.first_name, p.last_name, p.home_town, p.hall_rating, e.tier_idx, t.name AS tier_name,
              COALESCE(t.name, 'Tier ' || (e.tier_idx + 1)) AS group_label,
              e.place, e.place_to
         FROM knockout_entries e
         JOIN player p ON p.player_id = e.player_id
         JOIN knockout_tiers t ON t.tournament_id = e.tournament_id AND t.tier_idx = e.tier_idx
        WHERE e.tournament_id = $1
        ORDER BY e.tier_idx, p.last_name, p.first_name`,
      [eventId]
    );
    const tiers = await db.query(`SELECT COUNT(*)::int AS n FROM knockout_tiers WHERE tournament_id = $1`, [eventId]);
    return { event: { event_id: t.tournament_id, name: t.name, status: t.status, tier_count: tiers.rows[0].n }, players: r.rows };
  },

  // Runs inside the caller's transaction (client). Returns a summary for the response and the audit row.
  async swapPlayer(client, req, eventId, fromId, toId) {
    if (fromId === toId) throw httpErr(400, 'Pick a different player to swap in');
    const t = await getTournament(client, eventId, req.hallId, { lock: true });
    if (t.is_one_off) throw httpErr(409, 'One Off knockouts use guests and can\'t be swapped');
    if (t.status === 'setup') throw httpErr(409, 'This knockout is still in setup — use Remove / Add on its Players tab');
    // Same lock order as the result routes (event, then tiers), so a swap and a result entry never interleave.
    await client.query(`SELECT tier_idx FROM knockout_tiers WHERE tournament_id = $1 ORDER BY tier_idx FOR UPDATE`, [eventId]);

    const fromR = await client.query(
      `SELECT e.entry_id, e.tier_idx, e.place, e.place_to, e.sets_won, e.sets_lost, p.first_name, p.last_name
         FROM knockout_entries e JOIN player p ON p.player_id = e.player_id
        WHERE e.tournament_id = $1 AND e.player_id = $2`,
      [eventId, fromId]
    );
    if (!fromR.rows.length) throw httpErr(404, 'That player is not in this knockout');
    const from = fromR.rows[0];

    const toR = await client.query(
      `SELECT player_id, first_name, last_name FROM player WHERE player_id = $1 AND poolhall_id = $2 AND deleted_at IS NULL`,
      [toId, req.hallId]
    );
    if (!toR.rows.length) throw httpErr(404, 'Replacement player not found');
    const to = toR.rows[0];
    const dup = await client.query(`SELECT 1 FROM knockout_entries WHERE tournament_id = $1 AND player_id = $2`, [eventId, toId]);
    if (dup.rows.length) throw httpErr(409, `${to.first_name} ${to.last_name} is already in this knockout`);

    await client.query(`UPDATE knockout_entries SET player_id = $3 WHERE tournament_id = $1 AND player_id = $2`, [eventId, fromId, toId]);
    const m = await client.query(
      `UPDATE knockout_matches SET
         p1_id     = CASE WHEN p1_id     = $2 THEN $3 ELSE p1_id     END,
         p2_id     = CASE WHEN p2_id     = $2 THEN $3 ELSE p2_id     END,
         winner_id = CASE WHEN winner_id = $2 THEN $3 ELSE winner_id END,
         loser_id  = CASE WHEN loser_id  = $2 THEN $3 ELSE loser_id  END,
         updated_at = NOW()
       WHERE tournament_id = $1 AND $2 IN (p1_id, p2_id, winner_id, loser_id)`,
      [eventId, fromId, toId]
    );

    let statsMoved = false;
    if (t.status === 'finished' && from.place != null) {
      const title = from.place === 1 ? 1 : 0;
      // Take this event back off the wrong player. best_place is re-read from his remaining finished events
      // (his entry for this one has already moved, so it isn't counted).
      await client.query(
        `UPDATE knockout_player_stats SET
           events_played = GREATEST(events_played - 1, 0),
           titles        = GREATEST(titles - $3, 0),
           sets_won      = GREATEST(sets_won - $4, 0),
           sets_lost     = GREATEST(sets_lost - $5, 0),
           best_place    = (SELECT MIN(e.place) FROM knockout_entries e
                              JOIN knockout_tournaments k ON k.tournament_id = e.tournament_id
                             WHERE e.player_id = $1 AND k.poolhall_id = $2 AND k.status = 'finished'),
           updated_at    = NOW()
         WHERE player_id = $1 AND poolhall_id = $2`,
        [fromId, req.hallId, title, from.sets_won || 0, from.sets_lost || 0]
      );
      await client.query(`DELETE FROM knockout_player_stats WHERE player_id = $1 AND poolhall_id = $2 AND events_played = 0`, [fromId, req.hallId]);
      // …and add it to the right one, the same way Finish does.
      await client.query(
        `INSERT INTO knockout_player_stats (player_id, poolhall_id, events_played, titles, best_place, sets_won, sets_lost, updated_at)
         VALUES ($1, $2, 1, $3, $4, $5, $6, NOW())
         ON CONFLICT (player_id, poolhall_id) DO UPDATE SET
           events_played = knockout_player_stats.events_played + 1,
           titles        = knockout_player_stats.titles + EXCLUDED.titles,
           best_place    = LEAST(knockout_player_stats.best_place, EXCLUDED.best_place),
           sets_won      = knockout_player_stats.sets_won + EXCLUDED.sets_won,
           sets_lost     = knockout_player_stats.sets_lost + EXCLUDED.sets_lost,
           updated_at    = NOW()`,
        [toId, req.hallId, title, from.place, from.sets_won || 0, from.sets_lost || 0]
      );
      statsMoved = true;
    }

    const summary = {
      event_id: eventId, event_name: t.name, event_status: t.status, tier_idx: from.tier_idx,
      from: { player_id: fromId, name: `${from.first_name} ${from.last_name}` },
      to:   { player_id: toId,   name: `${to.first_name} ${to.last_name}` },
      matches_updated: m.rowCount, stats_moved: statsMoved
    };
    await logEventAudit(client, {
      poolhallId: req.hallId, eventType: EVENT_TYPE, eventId, action: 'player_swapped', req, snapshot: t, detail: summary
    });
    return summary;
  }
};

router._swap = swap;

// Exported for tests only.
router._internal = { normalizeConfig, mergeConfig, stateFromRows, payoutFor, shortNames, stableStringify };

module.exports = router;
