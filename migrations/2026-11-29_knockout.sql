-- migrations/2026-11-29_knockout.sql — Knockout module (single / double elimination), Phase 1.
-- Run on rackup-test first, then prod. Run each numbered step separately in psql (avoids paste-mangling).
-- Every step is inside one transaction: nothing is kept until the COMMIT in step 8.
--
-- Design (see context_knockout.md once written):
--   knockout_tournaments  one event. config = the main settings every new tier starts from.
--   knockout_tiers        one row per tier (always at least tier 0). Its config starts as a copy of the
--                         event's and can then be changed (races, handicap, prize pool, payouts).
--                         Each tier is its own bracket, drawn and locked on its own.
--   knockout_entries      who is in which tier, their draw position, and the rating + races fixed at the draw.
--   knockout_matches      the whole bracket, built when a tier's draw is locked. code = 'W1-3', 'L2-1',
--                         'F1', 'F2' (the 'if' match), 'P1' (3rd place). winner_to / loser_to point at the
--                         next match by code inside the same tier.
--   knockout_event_tags   tags per tier, like round_robin_event_tags per group.
--   knockout_player_stats slim lifetime stats (events, titles, best finish, sets).
--   event_audit_log       new event_type 'knockout'; new actions 'draw_locked', 'draw_swap', 'rolled_back'.

-- ── Step 1: start, and look at what's there now ─────────────────────────────────
BEGIN;

SELECT conname, pg_get_constraintdef(oid)
  FROM pg_constraint
 WHERE conrelid = 'event_audit_log'::regclass AND contype = 'c';

SELECT table_name FROM information_schema.tables
 WHERE table_name LIKE 'knockout%';            -- expect no rows

-- ── Step 2: events ──────────────────────────────────────────────────────────────
CREATE TABLE knockout_tournaments (
  tournament_id  serial PRIMARY KEY,
  poolhall_id    int NOT NULL REFERENCES poolhall(poolhall_id),
  name           varchar(120) NOT NULL,
  status         varchar(20) NOT NULL DEFAULT 'setup'
                 CONSTRAINT chk_ko_tournaments_status CHECK (status IN ('setup','running','finished')),
  config         jsonb NOT NULL DEFAULT '{}'::jsonb,
                 -- { format: 'single'|'double', true_double: true, third_place: false,
                 --   race: { winners: 8, losers: 6 },
                 --   handicap: { enabled: false, basis: 'hall_rating'|'tier', bands: [{min,max,winners,losers}],
                 --               tiers: { A: {winners,losers}, … } },
                 --   track_games: false, use_tables: false, tables: [1,2,…],
                 --   prize_pool: 0, payouts: [{ place, place_to, amount }] }
  public_id      varchar(12) NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  started_at     timestamptz,
  finished_at    timestamptz,
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX knockout_tournaments_public_id_unique ON knockout_tournaments (public_id);
CREATE INDEX knockout_tournaments_hall_idx ON knockout_tournaments (poolhall_id, status);

-- ── Step 3: tiers ───────────────────────────────────────────────────────────────
CREATE TABLE knockout_tiers (
  tournament_id  int NOT NULL REFERENCES knockout_tournaments(tournament_id) ON DELETE CASCADE,
  tier_idx       smallint NOT NULL CONSTRAINT chk_ko_tiers_idx CHECK (tier_idx >= 0),
  name           varchar(60),
  config         jsonb NOT NULL,                -- full copy of the event config, then edited per tier
  status         varchar(20) NOT NULL DEFAULT 'setup'
                 CONSTRAINT chk_ko_tiers_status CHECK (status IN ('setup','running','done')),
  draw_locked_at timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tournament_id, tier_idx)
);

-- ── Step 4: entries ─────────────────────────────────────────────────────────────
CREATE TABLE knockout_entries (
  entry_id       serial PRIMARY KEY,
  tournament_id  int NOT NULL REFERENCES knockout_tournaments(tournament_id) ON DELETE CASCADE,
  player_id      int NOT NULL REFERENCES player(player_id),           -- no cascade, same as chip
  tier_idx       smallint NOT NULL DEFAULT 0,
  draw_position  smallint,                       -- 1-based, set at the random draw; NULL before
  rating_snapshot numeric(4,1),                  -- hall_rating when the draw was locked
  tier_snapshot  char(1),                        -- player.tier when the draw was locked
  race_winners   smallint,                       -- this player's races, fixed at the draw
  race_losers    smallint,
  place          smallint,                       -- finishing place (shared places: place..place_to)
  place_to       smallint,
  payout         numeric(8,2),
  sets_won       smallint NOT NULL DEFAULT 0,
  sets_lost      smallint NOT NULL DEFAULT 0,
  games_won      smallint,                       -- only when track_games was on
  games_lost     smallint,
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tournament_id, player_id),
  FOREIGN KEY (tournament_id, tier_idx) REFERENCES knockout_tiers(tournament_id, tier_idx)
);
CREATE INDEX knockout_entries_player_idx ON knockout_entries (player_id);

-- ── Step 5: matches ─────────────────────────────────────────────────────────────
CREATE TABLE knockout_matches (
  match_id       serial PRIMARY KEY,
  tournament_id  int NOT NULL REFERENCES knockout_tournaments(tournament_id) ON DELETE CASCADE,
  tier_idx       smallint NOT NULL,
  code           varchar(10) NOT NULL,           -- 'W1-3', 'L2-1', 'F1', 'F2', 'P1'
  bracket        char(1) NOT NULL CONSTRAINT chk_ko_matches_bracket CHECK (bracket IN ('W','L','F','P')),
  round          smallint NOT NULL,
  position       smallint NOT NULL,
  p1_id          int REFERENCES player(player_id),
  p2_id          int REFERENCES player(player_id),
  p1_bye         boolean NOT NULL DEFAULT false, -- this side can never be filled
  p2_bye         boolean NOT NULL DEFAULT false,
  p1_race        smallint,                       -- copied from the entry when the player lands here
  p2_race        smallint,
  winner_id      int REFERENCES player(player_id),
  loser_id       int REFERENCES player(player_id),
  p1_games       smallint,
  p2_games       smallint,
  is_bye         boolean NOT NULL DEFAULT false,
  status         varchar(10) NOT NULL DEFAULT 'pending'
                 CONSTRAINT chk_ko_matches_status CHECK (status IN ('pending','ready','playing','done','void')),
  table_number   smallint,
  winner_to      varchar(10),  winner_to_slot smallint,   -- next match (same tier) and side 1/2
  loser_to       varchar(10),  loser_to_slot  smallint,
  started_at     timestamptz,
  finished_at    timestamptz,
  entered_by_user_id int REFERENCES users(user_id),
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tournament_id, tier_idx, code),
  FOREIGN KEY (tournament_id, tier_idx) REFERENCES knockout_tiers(tournament_id, tier_idx) ON DELETE CASCADE
);
CREATE INDEX knockout_matches_status_idx ON knockout_matches (tournament_id, status);

-- ── Step 6: tags and lifetime stats ─────────────────────────────────────────────
CREATE TABLE knockout_event_tags (
  tournament_id  int NOT NULL,
  tier_idx       smallint NOT NULL,
  tag_id         int NOT NULL REFERENCES event_tags(id) ON DELETE RESTRICT,
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tournament_id, tier_idx, tag_id),
  FOREIGN KEY (tournament_id, tier_idx) REFERENCES knockout_tiers(tournament_id, tier_idx) ON DELETE CASCADE
);
CREATE INDEX knockout_event_tags_tag_idx ON knockout_event_tags (tag_id);

CREATE TABLE knockout_player_stats (
  player_id      int NOT NULL REFERENCES player(player_id),
  poolhall_id    int NOT NULL REFERENCES poolhall(poolhall_id),
  events_played  int NOT NULL DEFAULT 0,
  titles         int NOT NULL DEFAULT 0,
  best_place     smallint,
  sets_won       int NOT NULL DEFAULT 0,
  sets_lost      int NOT NULL DEFAULT 0,
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (player_id, poolhall_id)
);

-- ── Step 7: audit log — allow 'knockout' and the new actions ────────────────────
-- Drops whichever CHECK constraints currently cover event_type and action (names differ between
-- databases) and adds them back with the existing values plus the new ones. Compare with step 1.
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT conname FROM pg_constraint
            WHERE conrelid = 'event_audit_log'::regclass AND contype = 'c'
              AND (pg_get_constraintdef(oid) LIKE '%event_type%' OR pg_get_constraintdef(oid) LIKE '%action%')
  LOOP
    EXECUTE format('ALTER TABLE event_audit_log DROP CONSTRAINT %I', r.conname);
  END LOOP;
END $$;

ALTER TABLE event_audit_log ADD CONSTRAINT event_audit_log_event_type_check
  CHECK (event_type IN ('try_league','league','round_robin','chip_tournament','knockout'));
ALTER TABLE event_audit_log ADD CONSTRAINT event_audit_log_action_check
  CHECK (action IN ('created','status_change','finished','deleted','schedule_generated',
                    'score_conflict','score_corrected','draw_locked','draw_swap','rolled_back'));

-- ── Step 8: check, then commit ──────────────────────────────────────────────────
SELECT conname, pg_get_constraintdef(oid)
  FROM pg_constraint
 WHERE conrelid = 'event_audit_log'::regclass AND contype = 'c';
-- Must list every value step 1 showed, plus the new ones. If step 1 showed a value not in the
-- lists above, ROLLBACK and tell Claude — the live database has drifted from context_api.md.

SELECT table_name FROM information_schema.tables WHERE table_name LIKE 'knockout%' ORDER BY 1;
-- expect 6 rows

-- COMMIT;     ← run by hand once the two checks above look right (or ROLLBACK;)
