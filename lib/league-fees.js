// lib/league-fees.js — League fee maths (pure except syncFeeStints, which takes a db client). v0.3.0 · 2027-01-01
// Tests: node --test test/league-fees.test.js
//
// The rules (Chris + the hall's owners, 2026-11-01):
//   * Every captain / regular is charged for every night their team has a real match, played or not. Subs never. Byes are free.
//   * A night costs green fee (the hall's) + prize portion (the pot).
//   * The one-time admin fee goes on a player's first night of play, so a team with a bye on night 1 pays it on night 2, with
//     that night's fee. Only players on a roster at night 1 pay it: someone who joins later doesn't. (Chris, 2027-01-01)
//   * Pro bono players are charged nothing: the hall puts in their prize portion and waives the rest.
//   * Nothing is enforced. Balances are worked out on read from the schedule, the roster spots and the payments.
// All money is integer cents. Dates are 'YYYY-MM-DD' strings, which compare correctly as text.
'use strict';

// Until poolhall.timezone exists. Used for "today" when a roster changes; pages send their own date.
const HALL_TZ = 'America/Toronto';
const hallToday = () => new Intl.DateTimeFormat('en-CA', { timeZone: HALL_TZ }).format(new Date());

const MAX_FEE_CENTS = 100000;
const cents = v => (Number.isInteger(v) && v >= 0 && v <= MAX_FEE_CENTS ? v : 0);

// leagues.config.fees, cleaned up. Missing = fees off.
function readFees(config) {
  const f = (config && config.fees) || {};
  return {
    enabled: f.enabled === true,
    green_fee_cents: cents(f.green_fee_cents),
    prize_cents: cents(f.prize_cents),
    admin_fee_cents: cents(f.admin_fee_cents),
    pro_bono_player_ids: Array.isArray(f.pro_bono_player_ids) ? [...new Set(f.pro_bono_player_ids.filter(Number.isInteger))] : []
  };
}

const covers = (stint, date) => (!stint.from_date || stint.from_date <= date) && (!stint.to_date || date < stint.to_date);

// What each player is charged, oldest first.
// nights: [{ id, night_number, night_date }]   matchups: [{ league_night_id, home_team_id, away_team_id, is_bye }]
// stints: [{ player_id, team_id, from_date, to_date }]
// -> Map player_id -> [{ kind: 'admin' | 'night', night_id, night_number, date, team_id, green, prize, admin, amount, hall_prize }]
function buildCharges(fees, nights, matchups, stints) {
  const playing = new Map();
  for (const m of matchups) {
    if (m.is_bye) continue;
    const set = playing.get(m.league_night_id) || new Set();
    set.add(m.home_team_id).add(m.away_team_id);
    playing.set(m.league_night_id, set);
  }
  const proBono = new Set(fees.pro_bono_player_ids);
  const sorted = [...nights].sort((a, b) => a.night_number - b.night_number);
  const byPlayer = new Map();
  for (const s of stints) byPlayer.set(s.player_id, [...(byPlayer.get(s.player_id) || []), s]);

  const out = new Map();
  for (const [playerId, mine] of byPlayer) {
    const free = proBono.has(playerId);
    const list = [];
    let adminDue = !free && fees.admin_fee_cents > 0 && sorted.length > 0 && mine.some(s => covers(s, sorted[0].night_date));
    for (const n of sorted) {
      const on = playing.get(n.id);
      const spot = on && mine.find(s => on.has(s.team_id) && covers(s, n.night_date)); // one charge a night, whatever the rosters say
      if (!spot) continue;
      const base = { night_id: n.id, night_number: n.night_number, date: n.night_date, team_id: spot.team_id };
      if (adminDue) {
        list.push({ ...base, kind: 'admin', green: 0, prize: 0, admin: fees.admin_fee_cents, amount: fees.admin_fee_cents, hall_prize: 0 });
        adminDue = false;
      }
      const green = free ? 0 : fees.green_fee_cents, prize = free ? 0 : fees.prize_cents;
      list.push({ ...base, kind: 'night', green, prize, admin: 0, amount: green + prize, hall_prize: free ? fees.prize_cents : 0 });
    }
    out.set(playerId, list);
  }
  return out;
}

const signed = e => (e.entry_type === 'refund' ? -e.amount_cents : e.amount_cents);
const sum = (list, f) => list.reduce((a, x) => a + f(x), 0);

// One player's figures. asOf: charges dated up to and including it are due.
function playerAccount(charges, entries, asOf) {
  const paid = sum(entries.filter(e => !e.voided_at), signed);
  const due = sum(charges.filter(c => c.date <= asOf), c => c.amount);
  const season = sum(charges, c => c.amount);

  // Payments settle the oldest charge first. A part-paid night is split green : prize in proportion. Reporting only.
  const got = { green: 0, prize: 0, admin: 0 };
  let left = Math.max(0, paid), paidThrough = null, blocked = false;
  for (const c of charges) {
    const take = Math.min(left, c.amount);
    left -= take;
    if (c.kind === 'admin') got.admin += take;
    else if (c.amount) {
      const prize = Math.floor((take * c.prize) / c.amount);
      got.prize += prize;
      got.green += take - prize;
    }
    if (take < c.amount) blocked = true;
    if (!blocked && c.kind === 'night') paidThrough = c.night_number;
  }
  return { due_cents: due, paid_cents: paid, balance_cents: due - paid, season_cents: season, season_left_cents: season - paid, paid_through: paidThrough, collected: got, extra_cents: left };
}

// Who is late: nights BEFORE today only, so nobody is late for tonight's fee while it is still being collected.
// A night counts as behind if any of it is unpaid once payments have settled the oldest charges first.
function behind(charges, entries, today) {
  let left = Math.max(0, sum(entries.filter(e => !e.voided_at), signed));
  const out = { behind_cents: 0, weeks_behind: 0, behind_since: null };
  const weeks = new Set();
  for (const c of charges) {
    if (c.date >= today) break;
    const short = c.amount - Math.min(left, c.amount);
    left = Math.max(0, left - c.amount);
    if (!short) continue;
    out.behind_cents += short;
    weeks.add(c.night_number);
    out.behind_since = out.behind_since || c.date;
  }
  out.weeks_behind = weeks.size;
  return out;
}

// Season figures for the tiles.
function seasonTotals(chargesByPlayer, accounts) {
  const all = [...chargesByPlayer.values()].flat();
  const acc = [...accounts.values()];
  return {
    to_collect_cents: sum(all, c => c.amount),
    due_cents: sum(acc, a => a.due_cents),
    collected_cents: sum(acc, a => a.paid_cents),
    owing_cents: sum(acc, a => Math.max(0, a.balance_cents)),
    ahead_cents: sum(acc, a => Math.max(0, -a.balance_cents)),
    prize: { season_cents: sum(all, c => c.prize + c.hall_prize), collected_cents: sum(acc, a => a.collected.prize), hall_cents: sum(all, c => c.hall_prize) },
    green: { season_cents: sum(all, c => c.green), collected_cents: sum(acc, a => a.collected.green) },
    admin: { season_cents: sum(all, c => c.admin), collected_cents: sum(acc, a => a.collected.admin) },
    extra_cents: sum(acc, a => a.extra_cents)
  };
}

// One player's row on the phone. entries: the player's own, all nights. nightId: the night on screen.
function nightRow(charges, entries, nightId, asOf) {
  const tonight = sum(charges.filter(c => c.night_id === nightId), c => c.amount);
  const taken = sum(entries.filter(e => !e.voided_at && e.league_night_id === nightId), signed);
  const { balance_cents: balance, season_left_cents } = playerAccount(charges, entries, asOf);
  return {
    tonight_cents: tonight,
    taken_cents: taken,
    balance_cents: balance,
    season_left_cents, // below zero = paid more than the whole season costs
    // The one-tap button: what is left of tonight's fee, never more than they owe.
    quick_cents: Math.max(0, Math.min(balance, tonight - taken)),
    status: balance < 0 ? 'ahead' : balance === 0 ? 'paid' : taken > 0 ? 'partial' : 'owing'
  };
}

// Brings league_fee_stints into line with the roster as it is now. Call it after ANY change to who is on a team or in what
// role, and at activation. Safe to repeat. Drafts are skipped; a league's first sync counts everyone from the season start.
async function syncFeeStints(db, leagueId) {
  const today = hallToday();
  const first = (await db.query(
    `SELECT NOT EXISTS (SELECT 1 FROM league_fee_stints WHERE league_id = l.id) AS first FROM leagues l WHERE l.id = $1 AND l.status <> 'draft'`,
    [leagueId]
  )).rows[0];
  if (!first) return;
  const paying = `SELECT tp.team_id, tp.player_id FROM team_players tp JOIN teams t ON t.id = tp.team_id
                   WHERE t.league_id = $1 AND tp.left_date IS NULL AND tp.role IN ('captain', 'regular')`;
  await db.query(
    `UPDATE league_fee_stints s SET to_date = GREATEST($2::date, s.from_date)
      WHERE s.league_id = $1 AND s.to_date IS NULL AND (s.team_id, s.player_id) NOT IN (${paying})`,
    [leagueId, today]
  );
  await db.query(
    `INSERT INTO league_fee_stints (league_id, team_id, player_id, from_date)
     SELECT $1, x.team_id, x.player_id, $2::date FROM (${paying}) x
      WHERE NOT EXISTS (SELECT 1 FROM league_fee_stints s WHERE s.team_id = x.team_id AND s.player_id = x.player_id AND s.to_date IS NULL)`,
    [leagueId, first.first ? null : today]
  );
  await db.query(`DELETE FROM league_fee_stints WHERE league_id = $1 AND to_date = from_date`, [leagueId]);
}

module.exports = { MAX_FEE_CENTS, hallToday, readFees, buildCharges, playerAccount, behind, seasonTotals, nightRow, syncFeeStints };
