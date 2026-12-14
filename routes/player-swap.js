// routes/player-swap.js — Player Swap: replace a wrongly entered player in an event, for any module that supports it.
// v0.1.0 · buildStamp 2026-12-13
// Mounted from server.js with:  app.use(require('./routes/player-swap'));  (after routes/knockout)
// Needs migrations/2026-12-13_player_swap_audit.sql run first (adds the 'player_swapped' audit action).
//
// The page (halladmin/player-swap.html) is the same for every module; each module supplies a small handler object:
//   { label, listEvents(db, hallId), listPlayers(db, hallId, eventId), swapPlayer(client, req, eventId, fromId, toId) }
// swapPlayer runs inside the transaction opened here and does its own locking, checks, stats and audit row.
// Modules so far: Knockout (2026-12-13). Round Robin / Try League / Chip / League Format to follow.
'use strict';

const express = require('express');
const router  = express.Router();

const pool = require('../db');
const { requireAuth, requireHallAuth, requireHallAdmin } = require('../middleware/auth');

const MODULES = {
  knockout: require('./knockout')._swap
};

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

function moduleFor(key) {
  const m = MODULES[key];
  if (!m) throw httpErr(404, 'Player swap is not available for that module yet');
  return m;
}

const intParam = (v, name) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) throw httpErr(400, `Invalid ${name}`);
  return n;
};

// Modules that support swapping (drives the page's module picker).
router.get('/hall/player-swap/modules', requireAuth, requireHallAuth, route(async (req, res) => {
  res.json({ modules: Object.entries(MODULES).map(([key, m]) => ({ key, label: m.label })) });
}));

// Events that can be swapped in (running + finished), newest first.
router.get('/hall/player-swap/:module/events', requireAuth, requireHallAuth, route(async (req, res) => {
  const m = moduleFor(req.params.module);
  res.json({ events: await m.listEvents(pool, req.hallId) });
}));

// Players in one event.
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
