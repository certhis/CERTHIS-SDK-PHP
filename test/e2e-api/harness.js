/**
 * Harnais E2E du SDK PHP : VRAI module d'auth d'API-CERTHIS (core/auth : routeur, authenticate, JWT ES256,
 * OTP, rotation des refresh, jetons de service, introspection) + vraie logique d'identité de valid_sign2 pour /check,
 * sur une base EN MÉMOIRE. Aucun accès réseau sortant, aucune base réelle.
 *   API_DIR=<worktree API-CERTHIS> PORT=… node harness.js
 */
const path = require('path');
const API = process.env.API_DIR;
const express = require(path.join(API, 'node_modules/express'));
const { MemoryStore } = require(path.join(API, 'core/auth/store'));
const configMod = require(path.join(API, 'core/auth/config'));
const { create } = require(path.join(API, 'core/auth'));

const T = { users: [], sessions: [], events: [], nextUser: 100 };
T.users.push({ id: 1, address: '0x00000000000000000000000000000000000000Cc', auth_status: 'active', auth_email: 'operateur@example.com', pseudo: 'op' });
T.users.push({ id: 2, address: '0x00000000000000000000000000000000000000Dd', auth_status: 'locked', auth_email: 'bloque@example.com', pseudo: null });
const eq = (a, b) => (Buffer.isBuffer(a) && Buffer.isBuffer(b) ? a.equals(b) : a === b);

async function db(sql, p = []) {
    const s = sql.replace(/\s+/g, ' ').trim();
    const one = (rows) => rows.slice(0, 1);
    if (s.startsWith('SELECT id, address, auth_status, auth_email FROM users WHERE auth_email')) return one(T.users.filter((u) => u.auth_email === p[0]));
    if (s.startsWith('SELECT id, address, auth_status, auth_email, pseudo')) return one(T.users.filter((u) => u.id === Number(p[0])));
    if (s.startsWith('SELECT id, address, auth_status, auth_email FROM users WHERE LOWER(address)')) return one(T.users.filter((u) => u.address.toLowerCase() === String(p[0]).toLowerCase()));
    if (s.startsWith('INSERT INTO users')) {
        const id = T.nextUser++;
        T.users.push({ id, address: p[0], auth_status: 'active', auth_email: p[2], pseudo: null });
        return { insertId: id, affectedRows: 1 };
    }
    if (s.startsWith('UPDATE users SET last_login_at')) return { affectedRows: 1 };
    if (s.startsWith('SELECT c.id AS collection_index')) return [];
    if (s.startsWith('INSERT INTO auth_event')) { T.events.push({ user_id: p[0], event: p[2], route: p[3] }); return { affectedRows: 1 }; }
    if (s.startsWith('INSERT INTO auth_session')) {
        T.sessions.push({ id: p[0], user_id: p[1], family_id: p[2], refresh_hash: p[3], prev_refresh_hash: null, amr: p[4], user_agent: p[6], created_at: p[7], last_used_at: p[8], revoked_at: null });
        return { affectedRows: 1 };
    }
    if (s.startsWith('SELECT * FROM auth_session WHERE refresh_hash')) return one(T.sessions.filter((r) => eq(r.refresh_hash, p[0])));
    if (s.startsWith('SELECT * FROM auth_session WHERE prev_refresh_hash')) return one(T.sessions.filter((r) => eq(r.prev_refresh_hash, p[0])));
    if (s.startsWith('UPDATE auth_session SET prev_refresh_hash')) {
        const r = T.sessions.find((x) => x.id === p[4] && eq(x.refresh_hash, p[5]) && !x.revoked_at);
        if (!r) return { affectedRows: 0 };
        r.prev_refresh_hash = r.refresh_hash; r.refresh_hash = p[0]; r.last_used_at = p[1];
        return { affectedRows: 1 };
    }
    if (s.startsWith('UPDATE auth_session SET revoked_at')) {
        const r = T.sessions.find((x) => x.id === p[2] && !x.revoked_at);
        if (r) { r.revoked_at = p[0]; r.revoke_reason = p[1]; }
        return { affectedRows: r ? 1 : 0 };
    }
    if (s.startsWith('SELECT id FROM auth_session WHERE family_id')) return T.sessions.filter((r) => r.family_id === p[0] && !r.revoked_at);
    if (s.startsWith('SELECT id FROM auth_session WHERE user_id = ? AND revoked_at')) return T.sessions.filter((r) => r.user_id === Number(p[0]) && !r.revoked_at);
    if (s.startsWith("SELECT id FROM auth_session WHERE user_id = ? AND amr = 'service'")) return T.sessions.filter((r) => r.user_id === p[0] && r.amr === 'service' && r.user_agent === p[1] && !r.revoked_at).reverse().slice(0, 1);
    if (s.startsWith('UPDATE auth_session SET last_used_at')) return { affectedRows: 1 };
    if (s.startsWith('SELECT user_id, revoked_at FROM auth_session')) return one(T.sessions.filter((r) => r.id === p[0]));
    if (s.startsWith('SELECT id, amr, user_agent, created_at, last_used_at FROM auth_session')) return T.sessions.filter((r) => r.user_id === Number(p[0]) && !r.revoked_at);
    if (s.startsWith('SELECT * FROM auth_session WHERE id')) return one(T.sessions.filter((r) => r.id === p[0]));
    console.log('[harness] REQUÊTE NON SIMULÉE', s.slice(0, 160));
    throw new Error('requête non simulée');
}

let lastOtp = {};
const log = (...a) => {
    const line = a.map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).join(' ');
    const m = line.match(/code OTP pour (\S+) : (\d+)/);
    if (m) { lastOtp[m[1]] = m[2]; return console.log('[auth][DEV] code OTP capturé pour le test'); }
    console.log(line);
};

(async () => {
    const cfg = { ...configMod.load(), sessionCacheMs: 0 };
    if (process.env.CLOCK_TOLERANCE) cfg.clockTolerance = Number(process.env.CLOCK_TOLERANCE);
    const auth = create({ db, store: new MemoryStore(), cfg, log });
    await auth.init();
    const app = express();
    app.use(express.json());
    app.use(auth.authenticate);
    app.use(auth.router);
    // GET /check : même logique d'identité que valid_sign2 (core/functions/sign_v2) en web2
    app.get('/check', (req, res) => {
        const id = auth.identityFor({ req });
        const w = String(req.query.wallet || '').toLowerCase();
        const ok = id.mode === 'token' && (!w || w === String(id.auth.address).toLowerCase());
        if (!ok) { console.log('[harness] /check refusé', id.mode); return res.status(400).json({ status: false, message: 'permission denied' }); }
        res.json({ status: true, message: 'good signature', connexion: true });
    });
    // outils du test uniquement
    app.get('/__test/otp', (req, res) => res.json({ code: lastOtp[String(req.query.email).toLowerCase()] || null }));
    app.post('/__test/revoke-user', async (req, res) => res.json({ n: await auth._internals.sessions.revokeUser(Number(req.body.user_id), 'test') }));
    app.post('/__test/lock-user', (req, res) => { const u = T.users.find((x) => x.id === Number(req.body.user_id)); if (u) u.auth_status = 'locked'; res.json({ ok: !!u }); });
    app.get('/__test/state', (req, res) => res.json({ users: T.users.length, sessions: T.sessions.map((s) => ({ amr: s.amr, revoked: !!s.revoked_at, reason: s.revoke_reason || null })), events: T.events.map((e) => e.event) }));
    app.listen(Number(process.env.PORT), '127.0.0.1', () => console.log('[harness] prêt sur', process.env.PORT, 'accessTtl', cfg.accessTtl, 'legacy', cfg.legacySignAllowed));
})();
