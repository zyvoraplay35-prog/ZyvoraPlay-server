const os = require('os');
const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');
const crypto = require('crypto');
const net = require('net');
const tls = require('tls');
const zlib = require('zlib');

const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = path.join(__dirname, 'data');
function ensureDataDir() { try { if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true }); } catch {} }
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const LOGIN_LOGS_JSON = path.join(DATA_DIR, 'login_logs.json');
const GMAIL_LOGS_TXT = path.join(DATA_DIR, 'gmail_giris_kayitlari.txt');
const LAST_CODES_TXT = path.join(DATA_DIR, 'son_dogrulama_kodlari.txt');
const WIPE_MARKER_FILE = path.join(DATA_DIR, '.wipe_epoch');
const ASSISTANTS_FILE = path.join(DATA_DIR, 'assistants.json');
function loadAssistantsDb() {
  try {
    ensureDataDir();
    if (!fs.existsSync(ASSISTANTS_FILE)) return { list: {} };
    const parsed = JSON.parse(fs.readFileSync(ASSISTANTS_FILE, 'utf8'));
    if (parsed && typeof parsed === 'object' && parsed.list && typeof parsed.list === 'object') return parsed;
  } catch {}
  return { list: {} };
}
function saveAssistantsDb(db) {
  try {
    ensureDataDir();
    fs.writeFileSync(ASSISTANTS_FILE, JSON.stringify(db || { list: {} }, null, 2), 'utf8');
  } catch (e) {
    console.warn('[Assistants] Save error:', e.message);
  }
}

const GMAIL_CONFIG_FILE = path.join(__dirname, 'gmail_config.json');
const SERVER_WIPE_EPOCH = 'v41_gmail_auth_20261207_1';
const PORT = process.env.PORT || 3000;

// Zero-dependency .env file loader (works locally & on Render/Railway)
try {
  const envFile = path.join(__dirname, '.env');
  if (fs.existsSync(envFile)) {
    const envLines = fs.readFileSync(envFile, 'utf8').split(/\r?\n/);
    for (const line of envLines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq === -1) continue;
      const k = trimmed.slice(0, eq).trim();
      let v = trimmed.slice(eq + 1).trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1);
      }
      if (k && !process.env[k]) process.env[k] = v;
    }
  }
} catch {}

// ============================================================
//  SUPABASE REST ADAPTER (ZERO-DEPENDENCY, DIAGNOSTIC + AUTO-RETRY)
// ============================================================
let supabaseAuthBroken = false;
const supabaseDiag = {
  keyType: 'none',
  lastReadOk: null,
  lastWriteOk: null,
  lastWriteAt: null,
  lastError: null,
  lastErrorStatus: null,
  writeCount: 0,
  logWriteCount: 0
};

process.on('unhandledRejection', (err) => {
  console.error('[Sunucu] Yakalanan Promise hatasi (sunucu calismaya devam ediyor):', (err && err.message) || err);
});
process.on('uncaughtException', (err) => {
  console.error('[Sunucu] Yakalanan hata (sunucu calismaya devam ediyor):', (err && err.message) || err);
});

function detectSupabaseKeyType(key) {
  const k = String(key || '').trim();
  if (!k) return 'none';
  if (k.startsWith('sb_secret_')) return 'sb_secret';
  if (k.startsWith('sb_publishable_')) return 'sb_publishable_WRONG_KEY';
  if (k.split('.').length === 3) {
    try {
      const payload = JSON.parse(Buffer.from(k.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
      if (payload && payload.role === 'service_role') return 'legacy_service_role';
      if (payload && payload.role === 'anon') return 'legacy_anon_WRONG_KEY';
      return 'jwt_' + String((payload && payload.role) || 'unknown');
    } catch {}
  }
  return 'unknown';
}

let _sbAuthFailedSilenced = false;
function getSupabaseConfig() {
  const url = String(process.env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
  const key = String(process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
  supabaseDiag.keyType = detectSupabaseKeyType(key);
  const enabled = !!(url && key && url.startsWith('http'));
  return { enabled, url, key, keyType: supabaseDiag.keyType };
}

async function sbRequest(table, method = 'GET', query = '', body = null, prefer = '') {
  const cfg = getSupabaseConfig();
  if (!cfg.enabled) return null;
  const endpoint = `${cfg.url}/rest/v1/${table}${query ? (query.startsWith('?') ? query : '?' + query) : ''}`;
  const isNewKey = cfg.key.startsWith('sb_secret_') || cfg.key.startsWith('sb_publishable_');
  const headers = {
    'apikey': cfg.key,
    'Content-Type': 'application/json'
  };
  if (!isNewKey) {
    headers['Authorization'] = `Bearer ${cfg.key}`;
  }
  if (prefer) headers['Prefer'] = prefer;
  const resp = await fetch(endpoint, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined
  });
  const text = await resp.text();
  if (!resp.ok) {
    supabaseDiag.lastError = `Supabase ${resp.status} (${method} ${table}): ${text.slice(0, 260)}`;
    supabaseDiag.lastErrorStatus = resp.status;
    if (method !== 'GET') supabaseDiag.lastWriteOk = false;
    else supabaseDiag.lastReadOk = false;
    if (resp.status === 401 || resp.status === 403) {
      supabaseAuthBroken = true;
      console.error('[Supabase] YETKI HATASI:', supabaseDiag.lastError);
    } else {
      console.error('[Supabase] ISTEK HATASI:', supabaseDiag.lastError);
    }
    const err = new Error(supabaseDiag.lastError);
    err.status = resp.status;
    err.rawBody = text;
    throw err;
  }
  supabaseAuthBroken = false;
  if (method !== 'GET') {
    supabaseDiag.lastWriteOk = true;
    supabaseDiag.lastWriteAt = new Date().toISOString();
  } else {
    supabaseDiag.lastReadOk = true;
  }
  try { return text ? JSON.parse(text) : null; } catch { return null; }
}

async function runSupabaseSelfTest() {
  const cfg = getSupabaseConfig();
  const out = {
    ok: false,
    enabled: cfg.enabled,
    url: cfg.url || '(ayarlanmamis)',
    keyType: cfg.keyType,
    warning: null,
    usersCount: null,
    logsCount: null,
    diag: { ...supabaseDiag }
  };
  if (!cfg.enabled) {
    out.warning = 'SUPABASE_URL veya SUPABASE_SERVICE_ROLE_KEY eksik.';
    return out;
  }
  if (cfg.keyType === 'sb_publishable_WRONG_KEY' || cfg.keyType === 'legacy_anon_WRONG_KEY') {
    out.warning = 'YANLIS ANAHTAR: Publishable/Anon anahtari yerine sb_secret_... veya service_role anahtarini girmelisin! RLS nedeniyle yazma islemleri engellenir.';
  }
  try {
    const users = await sbRequest('zyvora_users', 'GET', 'select=email,player_id,player_name&limit=50');
    const logs = await sbRequest('zyvora_login_logs', 'GET', 'select=id,action,email,player_id,created_at&order=created_at.desc&limit=20');
    out.usersCount = Array.isArray(users) ? users.length : 0;
    out.logsCount = Array.isArray(logs) ? logs.length : 0;
    out.recentUsers = Array.isArray(users) ? users.slice(0, 10) : [];
    out.ok = !out.warning;
    out.diag = { ...supabaseDiag };
  } catch (e) {
    out.error = e.message;
    out.diag = { ...supabaseDiag };
  }
  return out;
}

// ===== V297: IN-MEMORY WRITE-THROUGH USER CACHE (CUTS SUPABASE EGRESS BY >98%) =====
const _sbUserByEmail = new Map();
const _sbUserByToken = new Map();
const _sbUserByPid = new Map();
const _SB_CACHE_TTL_MS = 15 * 60 * 1000;
const _SB_MISS_TTL_MS = 2 * 60 * 1000;
const _SB_CACHE_MAX = 1500;
let _sbQuotaCooldownUntil = 0;

function _sbCachePrune(map) {
  if (map.size <= _SB_CACHE_MAX) return;
  const now = Date.now();
  for (const [k, v] of map.entries()) {
    if (!v || now >= v.exp) map.delete(k);
    if (map.size <= Math.floor(_SB_CACHE_MAX * 0.8)) break;
  }
  while (map.size > _SB_CACHE_MAX) {
    const firstKey = map.keys().next().value;
    if (firstKey === undefined) break;
    map.delete(firstKey);
  }
}

function _sbCacheSetUser(rec) {
  if (!rec || !rec.email) return;
  const exp = Date.now() + _SB_CACHE_TTL_MS;
  const em = String(rec.email).trim().toLowerCase();
  const prev = _sbUserByEmail.get(em);
  if (prev && prev.rec && prev.rec.token && prev.rec.token !== rec.token) {
    _sbUserByToken.delete(String(prev.rec.token));
  }
  _sbUserByEmail.set(em, { rec, exp });
  if (rec.token) _sbUserByToken.set(String(rec.token), { rec, exp });
  const pid = rec.profile && rec.profile.id ? formatAzPlayerId(rec.profile.id) : '';
  if (pid) _sbUserByPid.set(pid, { rec, exp });
  _sbCachePrune(_sbUserByEmail);
  _sbCachePrune(_sbUserByToken);
  _sbCachePrune(_sbUserByPid);
}

function _sbCacheEvictUser(email, playerId) {
  const em = email ? String(email).trim().toLowerCase() : '';
  const pid = playerId ? formatAzPlayerId(playerId) : '';
  let existing = em ? (_sbUserByEmail.get(em)?.rec || null) : null;
  if (!existing && pid) existing = _sbUserByPid.get(pid)?.rec || null;
  if (existing) {
    if (existing.email) _sbUserByEmail.delete(String(existing.email).trim().toLowerCase());
    if (existing.token) _sbUserByToken.delete(String(existing.token));
    const epid = existing.profile && existing.profile.id ? formatAzPlayerId(existing.profile.id) : '';
    if (epid) _sbUserByPid.delete(epid);
  }
  if (em) _sbUserByEmail.delete(em);
  if (pid) _sbUserByPid.delete(pid);
}

function _sbCacheGet(map, key) {
  const hit = map.get(key);
  if (!hit) return undefined;
  if (Date.now() >= hit.exp) { map.delete(key); return undefined; }
  return hit.rec; // may be null (negative cache)
}

function _sbMarkQuotaIfBlocked(err) {
  const st = Number(err && err.status || 0);
  const msg = String((err && err.message) || '').toLowerCase();
  if (st === 402 || st === 429 || st === 503 || msg.includes('quota') || msg.includes('egress') || msg.includes('exceeded')) {
    _sbQuotaCooldownUntil = Date.now() + 60 * 1000;
  }
}

function _sbRowToUserRec(r, fallbackPid = '') {
  const p = (r.profile && typeof r.profile === 'object') ? { ...r.profile } : {};
  const pid = r.player_id || p.id || fallbackPid;
  if (pid) p.id = formatAzPlayerId(pid);
  if (r.player_name && !p.name) p.name = r.player_name;
  if (typeof r.gold === 'number' && !Number.isNaN(r.gold)) p.gold = r.gold;
  if (typeof r.diamonds === 'number' && !Number.isNaN(r.diamonds)) p.diamonds = r.diamonds;
  if (typeof r.xp === 'number' && !Number.isNaN(r.xp)) p.xp = r.xp;
  if (typeof r.vip_level === 'number' && !Number.isNaN(r.vip_level)) p.vipLevel = r.vip_level;
  return { email: r.email, passwordHash: r.password_hash, token: r.token, profile: p };
}

async function storeGetUserByEmail(email) {
  const em = String(email || '').trim().toLowerCase();
  if (!em) return null;
  const cached = _sbCacheGet(_sbUserByEmail, em);
  if (cached !== undefined) return cached;

  const cfg = getSupabaseConfig();
  if (cfg.enabled && Date.now() >= _sbQuotaCooldownUntil) {
    try {
      const rows = await sbRequest('zyvora_users', 'GET', `email=eq.${encodeURIComponent(em)}&select=*&limit=1`);
      if (Array.isArray(rows) && rows[0]) {
        const rec = _sbRowToUserRec(rows[0]);
        _sbCacheSetUser(rec);
        return rec;
      }
      _sbUserByEmail.set(em, { rec: null, exp: Date.now() + _SB_MISS_TTL_MS });
    } catch (e) {
      _sbMarkQuotaIfBlocked(e);
      console.warn('[Store] Supabase okuma hatasi, yerel DB kontrol ediliyor:', e.message);
    }
  }
  const db = loadUsersDb();
  const localRec = db[em] || db[email] || null;
  if (localRec) _sbCacheSetUser(localRec);
  return localRec;
}

async function storeGetUserByToken(token) {
  const tok = String(token || '').trim();
  if (!tok) return null;
  const cached = _sbCacheGet(_sbUserByToken, tok);
  if (cached !== undefined) return cached;

  const cfg = getSupabaseConfig();
  if (cfg.enabled && Date.now() >= _sbQuotaCooldownUntil) {
    try {
      const rows = await sbRequest('zyvora_users', 'GET', `token=eq.${encodeURIComponent(tok)}&select=*&limit=1`);
      if (Array.isArray(rows) && rows[0]) {
        const rec = _sbRowToUserRec(rows[0]);
        _sbCacheSetUser(rec);
        return rec;
      }
      _sbUserByToken.set(tok, { rec: null, exp: Date.now() + _SB_MISS_TTL_MS });
    } catch (e) {
      _sbMarkQuotaIfBlocked(e);
      console.warn('[Store] Supabase token okuma hatasi, yerel DB kontrol ediliyor:', e.message);
    }
  }
  const db = loadUsersDb();
  const localRec = Object.values(db).find(u => u && u.token === tok) || null;
  if (localRec) _sbCacheSetUser(localRec);
  return localRec;
}

async function storeGetUserByPlayerId(rawId) {
  const targetId = formatAzPlayerId(rawId);
  if (!targetId) return null;
  const cached = _sbCacheGet(_sbUserByPid, targetId);
  if (cached !== undefined) return cached;

  const cfg = getSupabaseConfig();
  if (cfg.enabled && Date.now() >= _sbQuotaCooldownUntil) {
    try {
      const rows = await sbRequest('zyvora_users', 'GET', `player_id=eq.${encodeURIComponent(targetId)}&select=*&limit=1`);
      if (Array.isArray(rows) && rows[0]) {
        const rec = _sbRowToUserRec(rows[0], targetId);
        _sbCacheSetUser(rec);
        return rec;
      }
      _sbUserByPid.set(targetId, { rec: null, exp: Date.now() + _SB_MISS_TTL_MS });
    } catch (e) {
      _sbMarkQuotaIfBlocked(e);
      console.warn('[Store] Supabase player_id okuma hatasi, yerel DB kontrol ediliyor:', e.message);
    }
  }
  const db = loadUsersDb();
  for (const rec of Object.values(db)) {
    if (rec && rec.profile && formatAzPlayerId(rec.profile.id) === targetId) {
      _sbCacheSetUser(rec);
      return rec;
    }
  }
  return null;
}

function getServerXpRequiredForLevel(level) {
  const lv = Math.max(1, Math.min(5000, Math.floor(Number(level) || 1)));
  if (lv <= 1) return 0;
  return 75 * (lv - 1) * lv + 50 * (lv - 1);
}

let globalOnlineUsersRef = null;
let globalIoRef = null;


async function storeUpsertUser(rec) {
  // Always persist to local DB & write-through RAM cache
  _sbCacheSetUser(rec);
  const db = loadUsersDb();
  db[rec.email] = rec;
  saveUsersDb(db);

  const cfg = getSupabaseConfig();
  if (cfg.enabled && Date.now() >= _sbQuotaCooldownUntil) {
    const p = rec.profile || {};
    const fullRow = {
      email: rec.email,
      password_hash: rec.passwordHash,
      token: rec.token || '',
      player_id: p.id || '',
      player_name: p.name || 'Oyuncu',
      gold: Number(p.gold || 0),
      diamonds: Number(p.diamonds || 0),
      xp: Number(p.xp || 0),
      vip_level: Number(p.vipLevel || 0),
      profile: p,
      last_login_at: new Date(rec.lastLoginAt || Date.now()).toISOString(),
      updated_at: new Date().toISOString()
    };
    try {
      await sbRequest('zyvora_users', 'POST', 'on_conflict=email', fullRow, 'resolution=merge-duplicates,return=minimal');
      supabaseDiag.writeCount += 1;
      return;
    } catch (e) {
      console.warn('[Store] Supabase tam upsert hatasi, fallback deneniyor:', e.message);
      // Fallback 1: If schema lacks newer columns (diamonds / vip_level), retry with core columns
      if (e.status === 400) {
        try {
          const coreRow = {
            email: rec.email,
            password_hash: rec.passwordHash,
            token: rec.token || '',
            player_id: p.id || '',
            player_name: p.name || 'Oyuncu',
            gold: Number(p.gold || 0),
            xp: Number(p.xp || 0),
            profile: p,
            last_login_at: new Date(rec.lastLoginAt || Date.now()).toISOString(),
            updated_at: new Date().toISOString()
          };
          await sbRequest('zyvora_users', 'POST', 'on_conflict=email', coreRow, 'resolution=merge-duplicates,return=minimal');
          supabaseDiag.writeCount += 1;
          return;
        } catch (e2) {
          console.error('[Store] Supabase core upsert de basarisiz:', e2.message);
        }
      }
      // Fallback 2: If 409 conflict, PATCH existing row directly
      if (e.status === 409) {
        try {
          await sbRequest('zyvora_users', 'PATCH', `email=eq.${encodeURIComponent(rec.email)}`, fullRow, 'return=minimal');
          supabaseDiag.writeCount += 1;
          return;
        } catch (e3) {
          console.error('[Store] Supabase PATCH de basarisiz:', e3.message);
        }
      }
    }
  }
}

async function storeAppendLoginLog(action, email, profile) {
  appendGmailLoginLog(action, email, profile);
  const cfg = getSupabaseConfig();
  if (cfg.enabled) {
    try {
      const dt = formatDateParts(Date.now());
      await sbRequest('zyvora_login_logs', 'POST', '', {
        action,
        email,
        player_name: (profile && profile.name) || 'Oyuncu',
        player_id: (profile && profile.id) || '',
        date_text: dt.date,
        time_text: dt.time
      }, 'return=minimal');
      supabaseDiag.logWriteCount += 1;
    } catch (e) {
      console.error('[Supabase] Login log write error:', e.message);
    }
  }
}

async function storeGetLoginLogs() {
  const cfg = getSupabaseConfig();
  if (cfg.enabled) {
    try {
      const rows = await sbRequest('zyvora_login_logs', 'GET', 'select=*&order=created_at.desc&limit=500');
      if (Array.isArray(rows)) {
        return rows.map(r => ({
          date: r.date_text || '',
          time: r.time_text || '',
          iso: r.created_at || '',
          action: r.action || '',
          email: r.email || '',
          playerName: r.player_name || 'Oyuncu',
          playerId: r.player_id || ''
        }));
      }
    } catch (e) {
      console.error('[Supabase] Logs read error:', e.message);
    }
  }
  return loadLoginLogs();
}

// ============================================================
//  LIVEKIT HD VOICE TOKEN GENERATOR (HS256 JWT - ZERO DEPS)
// ============================================================
const MODERATION_FILE = path.join(DATA_DIR, 'moderation.json');
const ANNOUNCEMENTS_FILE = path.join(DATA_DIR, 'announcements.json');
const ROOMS_FILE = path.join(DATA_DIR, 'rooms.json');
const STAFF_DELETED_ROOMS_FILE = path.join(DATA_DIR, 'staff_deleted_rooms.json');

function loadPermanentDeletedRooms() {
  try {
    if (fs.existsSync(STAFF_DELETED_ROOMS_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(STAFF_DELETED_ROOMS_FILE, 'utf8'));
      if (Array.isArray(parsed)) {
        return Array.from(new Set(parsed.map(x => String(x || '').trim().toUpperCase()).filter(Boolean)));
      }
    }
  } catch {}
  return [];
}

function savePermanentDeletedRooms(list) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const clean = Array.from(new Set((Array.isArray(list) ? list : []).map(x => String(x || '').trim().toUpperCase()).filter(Boolean)));
    const tmp = STAFF_DELETED_ROOMS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(clean, null, 2), 'utf8');
    fs.renameSync(tmp, STAFF_DELETED_ROOMS_FILE);
  } catch (e) {
    console.error('[Rooms] Permanent deleted save error:', e.message);
  }
}

function loadRoomsDb() {
  const permDeleted = loadPermanentDeletedRooms();
  try {
    if (fs.existsSync(ROOMS_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(ROOMS_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        const mergedDeleted = Array.from(new Set([
          ...permDeleted,
          ...(Array.isArray(parsed.deleted) ? parsed.deleted.map(x => String(x || '').trim().toUpperCase()).filter(Boolean) : [])
        ]));
        const rooms = (parsed.rooms && typeof parsed.rooms === 'object') ? parsed.rooms : {};
        mergedDeleted.forEach(rc => { delete rooms[rc]; });
        return { rooms, deleted: mergedDeleted };
      }
    }
  } catch (e) {
    console.error('[Rooms] Load error:', e.message);
  }
  return { rooms: {}, deleted: permDeleted };
}

function saveRoomsDb(db) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const mergedDeleted = Array.from(new Set([
      ...loadPermanentDeletedRooms(),
      ...(Array.isArray(db && db.deleted) ? db.deleted.map(x => String(x || '').trim().toUpperCase()).filter(Boolean) : [])
    ]));
    savePermanentDeletedRooms(mergedDeleted);
    const tmp = ROOMS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify({
      rooms: (db && db.rooms && typeof db.rooms === 'object') ? db.rooms : {},
      deleted: mergedDeleted
    }, null, 2), 'utf8');
    fs.renameSync(tmp, ROOMS_FILE);
  } catch (e) {
    console.error('[Rooms] Save error:', e.message);
  }
}

let serverRoomsDb = loadRoomsDb();
const SYSTEM_ROOM_CODES_SERVER = new Set(['VIP-999', 'SOZ-777', 'DOST-305', 'NARD-101', 'DOM-365']);
function isTemporaryGameRoomServer(rc, meta) {
  const code = String(rc || '').trim().toUpperCase();
  if (/^(GLB|MAF|PMAF|NRD|PNRD|NARD|P-NARD|DOM|P-DOM|D101|P101|D365|P365|UNO|PUNO|P-UNO|DAMA|PDAMA|P-DAMA|PRV|GAME)-/.test(code)) return true;
  if (meta && (meta.isPrivateGameRoom || meta.noQuickMatch || ['mafia', 'nard', 'domino', 'uno', 'dama'].includes(String(meta.gameType || '').toLowerCase()))) return true;
  return false;
}
function isAllowedPersistentVoiceRoomServer(rc, meta) {
  const code = String(rc || '').trim().toUpperCase();
  if (!code) return false;
  if (isTemporaryGameRoomServer(code, meta)) return false;
  if (SYSTEM_ROOM_CODES_SERVER.has(code)) return true;
  if (meta && meta.isSystemRoom === true) return true;
  if (meta && meta.isPrivateVip === true && meta.ownerId) return true;
  if (meta && meta.ownerId && !meta.isPrivateGameRoom) return true;
  return false;
}
// Permanently purge all non-system / non-50K / game rooms on server start
(function purgeStaleGameRoomsOnStart() {
  if (!serverRoomsDb || !serverRoomsDb.rooms) return;
  let changed = false;
  Object.keys(serverRoomsDb.rooms).forEach(rc => {
    const entry = serverRoomsDb.rooms[rc];
    if (!isAllowedPersistentVoiceRoomServer(rc, entry && entry.meta)) {
      delete serverRoomsDb.rooms[rc];
      changed = true;
    }
  });
  if (changed) saveRoomsDb(serverRoomsDb);
})();

function upsertPersistentRoom(rawCode, payload) {
  const rc = String(rawCode || '').trim().toUpperCase();
  if (!rc) return null;
  const incomingMeta = (payload && payload.meta && typeof payload.meta === 'object') ? payload.meta : (payload && typeof payload === 'object' ? payload : {});
  const prevEntry = serverRoomsDb.rooms[rc];
  const prevMeta = (prevEntry && prevEntry.meta) ? prevEntry.meta : {};
  const action = String((payload && payload.action) || '');
  const mergedMeta = {
    ...prevMeta,
    ...incomingMeta,
    code: rc,
    updatedAt: Math.max(Number(prevMeta.updatedAt) || 0, Number(incomingMeta.updatedAt) || Date.now())
  };
  if (prevMeta.ownerId && !incomingMeta.ownerId) {
    mergedMeta.ownerId = prevMeta.ownerId;
    if (prevMeta.ownerName) mergedMeta.ownerName = prevMeta.ownerName;
  }
  if (prevMeta.isPrivateVip) {
    mergedMeta.isPrivateVip = true;
  }
  if (mergedMeta.isPrivateVip || (mergedMeta.ownerId && !mergedMeta.isPrivateGameRoom)) {
    mergedMeta.permanent = true;
  }
  if (action === 'reset_room_stats') {
    mergedMeta.xp = 0;
    mergedMeta.giftHistory = [];
    mergedMeta.statsResetAt = Date.now();
  } else {
    mergedMeta.xp = Math.max(Number(prevMeta.xp) || 0, Number(incomingMeta.xp) || 0);
  }
  if (!isAllowedPersistentVoiceRoomServer(rc, mergedMeta)) {
    if (serverRoomsDb.rooms && serverRoomsDb.rooms[rc]) {
      delete serverRoomsDb.rooms[rc];
      saveRoomsDb(serverRoomsDb);
    }
    return null;
  }
  const entry = { type: 'room_meta', room: rc, meta: mergedMeta, action: action || 'sync' };
  const isStaffDeleted = (serverRoomsDb.deleted || []).includes(rc);
  if (isStaffDeleted && action !== 'create_room') {
    return null;
  }
  serverRoomsDb.rooms[rc] = entry;
  if (action === 'create_room') {
    serverRoomsDb.deleted = (serverRoomsDb.deleted || []).filter(d => String(d).trim().toUpperCase() !== rc);
    savePermanentDeletedRooms(serverRoomsDb.deleted);
    recordRoomDeletionInSupabase(rc, 'room_recreated_perm');
  }
  saveRoomsDb(serverRoomsDb);
  return entry;
}

async function recordRoomDeletionInSupabase(rc, actionName = 'room_deleted_perm') {
  try {
    const cfg = getSupabaseConfig();
    if (!cfg || !cfg.enabled) return;
    await sbRequest('zyvora_login_logs', 'POST', '', {
      action: actionName,
      email: '__system_room_state__',
      player_id: rc,
      player_name: rc,
      created_at: new Date().toISOString()
    });
  } catch (e) {
    console.error('[Rooms] Supabase delete log error:', e.message);
  }
}

async function syncDeletedRoomsFromSupabase() {
  try {
    const cfg = getSupabaseConfig();
    if (!cfg || !cfg.enabled) return;
    const rows = await sbRequest(
      'zyvora_login_logs',
      'GET',
      'action=in.(room_deleted_perm,room_recreated_perm)&select=action,player_id,created_at&order=created_at.asc&limit=500'
    );
    if (!Array.isArray(rows) || rows.length === 0) return;
    const delSet = new Set(Array.isArray(serverRoomsDb.deleted) ? serverRoomsDb.deleted.map(x => String(x || '').trim().toUpperCase()).filter(Boolean) : []);
    for (const row of rows) {
      const rc = String((row && row.player_id) || '').trim().toUpperCase();
      if (!rc) continue;
      if (row.action === 'room_deleted_perm') delSet.add(rc);
      else if (row.action === 'room_recreated_perm') delSet.delete(rc);
    }
    const merged = Array.from(delSet);
    let changed = false;
    merged.forEach(rc => {
      if (serverRoomsDb.rooms[rc]) { delete serverRoomsDb.rooms[rc]; changed = true; }
      if (typeof roomMetas !== 'undefined' && roomMetas && roomMetas.has(rc)) { roomMetas.delete(rc); }
    });
    serverRoomsDb.deleted = merged;
    savePermanentDeletedRooms(merged);
    if (changed) saveRoomsDb(serverRoomsDb);
    console.log(`[Rooms] Supabase permanent deleted rooms synced: ${merged.length}`);
  } catch (e) {
    console.error('[Rooms] Supabase deleted sync error:', e.message);
  }
}

function deletePersistentRoom(rawCode) {
  const rc = String(rawCode || '').trim().toUpperCase();
  if (!rc) return;
  delete serverRoomsDb.rooms[rc];
  if (!Array.isArray(serverRoomsDb.deleted)) serverRoomsDb.deleted = [];
  if (!serverRoomsDb.deleted.includes(rc)) serverRoomsDb.deleted.push(rc);
  savePermanentDeletedRooms(serverRoomsDb.deleted);
  saveRoomsDb(serverRoomsDb);
  recordRoomDeletionInSupabase(rc, 'room_deleted_perm');
}

let globalSocketIoRef = null;

// =========================================================
// V87: Staff Live Activity Tracker & Permanent Account Deletion
// =========================================================
const STAFF_PANEL_SECRET_CODE = 'Leo-Wolf2235-FM';

// ===== V273: SECURITY HELPERS (STAFF HTTP AUTH + RATE LIMITING) =====
const _httpRateLimitMap = new Map();
function getClientIpSafe(req) {
  try {
    const xff = String((req && req.headers && req.headers['x-forwarded-for']) || '').split(',')[0].trim();
    if (xff) return xff.slice(0, 64);
    return String((req && req.socket && req.socket.remoteAddress) || 'unknown').slice(0, 64);
  } catch { return 'unknown'; }
}
function checkHttpRateLimit(req, bucket, maxHits, windowMs) {
  const now = Date.now();
  const key = String(bucket) + '|' + getClientIpSafe(req);
  let rec = _httpRateLimitMap.get(key);
  if (!rec || now >= rec.resetAt) {
    rec = { count: 1, resetAt: now + windowMs };
    _httpRateLimitMap.set(key, rec);
    return { allowed: true, remaining: maxHits - 1 };
  }
  rec.count += 1;
  if (rec.count > maxHits) {
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((rec.resetAt - now) / 1000)) };
  }
  return { allowed: true, remaining: Math.max(0, maxHits - rec.count) };
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of _httpRateLimitMap.entries()) {
    if (!v || now >= v.resetAt) _httpRateLimitMap.delete(k);
  }
}, 5 * 60 * 1000).unref();

async function verifyAuthorizedStaffHttp(req, body) {
  try {
    let parsed = null;
    try { parsed = new URL(req.url || '/', `http://localhost:${PORT}`); } catch {}
    const hTok = String((req.headers && (req.headers['x-zyvora-token'] || req.headers['authorization'])) || '').replace(/^Bearer\s+/i, '').trim();
    const bTok = body && typeof body === 'object' ? String(body.token || '').trim() : '';
    const qTok = parsed ? String(parsed.searchParams.get('token') || '').trim() : '';
    const tok = hTok || bTok || qTok;
    if (!tok) return { ok: false, error: 'Yetkili oturumu doğrulanamadı. Lütfen yeniden giriş yapın.' };

    const user = await storeGetUserByToken(tok);
    const pid = user && user.profile ? String(user.profile.id || '').trim().toUpperCase() : '';
    if (!pid || !isAllowedStaffPanelIdServer(pid)) {
      return { ok: false, error: 'Bu işlem sadece AZ-1 ve AZ-2 yetkili hesaplarına açıktır.' };
    }
    return { ok: true, user, playerId: pid };
  } catch {
    return { ok: false, error: 'Yetki doğrulaması başarısız.' };
  }
}

function isAllowedStaffPanelIdServer(pid) {
  const raw = String(pid || '').trim().toUpperCase();
  if (!raw) return false;
  let fmt = raw;
  try { if (typeof formatAzPlayerId === 'function') fmt = String(formatAzPlayerId(raw) || raw).trim().toUpperCase(); } catch {}
  return raw === 'AZ-1' || raw === 'AZ-2' || raw === '1' || raw === '2' || fmt === 'AZ-1' || fmt === 'AZ-2';
}
const STAFF_ACTIVATIONS_FILE = path.join(DATA_DIR, 'staff_activations.json');
const DELETED_ACCOUNTS_FILE = path.join(DATA_DIR, 'deleted_accounts.json');
const activeStaffLive = new Map(); // key: normPlayerId -> { playerId, playerName, avatar, date, time, ts, socketId }

function loadStaffActivationLogs() {
  try {
    if (fs.existsSync(STAFF_ACTIVATIONS_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(STAFF_ACTIVATIONS_FILE, 'utf8'));
      if (Array.isArray(parsed)) return parsed;
    }
  } catch {}
  return [];
}

function saveStaffActivationLogs(list) {
  try {
    ensureDataDir();
    const tmp = STAFF_ACTIVATIONS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify((list || []).slice(0, 150), null, 2), 'utf8');
    fs.renameSync(tmp, STAFF_ACTIVATIONS_FILE);
  } catch (e) {
    console.error('[StaffLogs] Save error:', e.message);
  }
}

let staffActivationLogs = loadStaffActivationLogs();

function loadDeletedAccountsDb() {
  try {
    if (fs.existsSync(DELETED_ACCOUNTS_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(DELETED_ACCOUNTS_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        return {
          ids: Array.isArray(parsed.ids) ? parsed.ids : [],
          emails: Array.isArray(parsed.emails) ? parsed.emails : []
        };
      }
    }
  } catch {}
  return { ids: [], emails: [] };
}

function saveDeletedAccountsDb(db) {
  try {
    ensureDataDir();
    const tmp = DELETED_ACCOUNTS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db || { ids: [], emails: [] }, null, 2), 'utf8');
    fs.renameSync(tmp, DELETED_ACCOUNTS_FILE);
  } catch (e) {
    console.error('[DeletedAccounts] Save error:', e.message);
  }
}

let deletedAccountsDb = loadDeletedAccountsDb();

function isAccountPermanentlyDeleted(email = '', playerId = '') {
  const em = String(email || '').trim().toLowerCase();
  const pid = playerId ? formatAzPlayerId(playerId) : '';
  if (em && (deletedAccountsDb.emails || []).includes(em)) return true;
  if (pid && (deletedAccountsDb.ids || []).includes(pid)) return true;
  return false;
}

function getStaffActivityPayload() {
  const liveStaff = Array.from(activeStaffLive.values()).sort((a, b) => (b.ts || 0) - (a.ts || 0));
  return {
    liveStaff,
    logs: staffActivationLogs.slice(0, 80),
    latest: staffActivationLogs[0] || null
  };
}

function recordStaffActivation(info = {}, socketId = '', liveOnly = false) {
  const playerId = formatAzPlayerId(info.playerId || info.id || '');
  if (!playerId) return getStaffActivityPayload();
  const playerName = String(info.playerName || info.name || 'Yetkili').trim().slice(0, 30) || 'Yetkili';
  const avatar = String(info.avatar || '🛡️').slice(0, 8);
  const now = Date.now();
  const dt = formatDateParts(now);
  const entry = {
    playerId,
    playerName,
    avatar,
    date: dt.date,
    time: dt.time,
    ts: now,
    socketId: socketId || ''
  };
  const prev = activeStaffLive.get(playerId);
  activeStaffLive.set(playerId, {
    ...entry,
    socketId: socketId || (prev && prev.socketId) || ''
  });
  if (!liveOnly) {
    staffActivationLogs.unshift({
      playerId,
      playerName,
      avatar,
      date: dt.date,
      time: dt.time,
      ts: now
    });
    if (staffActivationLogs.length > 150) staffActivationLogs = staffActivationLogs.slice(0, 150);
    saveStaffActivationLogs(staffActivationLogs);
  }
  const payload = getStaffActivityPayload();
  if (globalSocketIoRef) globalSocketIoRef.emit('staff-activity-update', payload);
  return payload;
}

function recordStaffDeactivation(playerIdRaw = '', socketId = '') {
  const pid = playerIdRaw ? formatAzPlayerId(playerIdRaw) : '';
  let changed = false;
  if (pid && activeStaffLive.has(pid)) {
    activeStaffLive.delete(pid);
    changed = true;
  }
  if (socketId) {
    for (const [k, v] of activeStaffLive.entries()) {
      if (v && v.socketId === socketId) {
        activeStaffLive.delete(k);
        changed = true;
      }
    }
  }
  if (changed && globalSocketIoRef) {
    globalSocketIoRef.emit('staff-activity-update', getStaffActivityPayload());
  }
}

async function permanentlyDeletePlayerAccountById(rawTargetId) {
  const targetId = formatAzPlayerId(rawTargetId);
  if (!targetId) return { ok: false, error: 'Geçerli bir Oyuncu ID girin (Örn: AZ-10005).' };
  let deletedEmail = '';
  let deletedName = '';
  let foundInDb = false;

  // 1. Delete from local users.json
  const db = loadUsersDb();
  for (const [emailKey, rec] of Object.entries(db)) {
    const recId = formatAzPlayerId((rec && rec.profile && rec.profile.id) || '');
    if (recId && recId === targetId) {
      deletedEmail = String(emailKey || (rec && rec.email) || '').trim().toLowerCase();
      deletedName = (rec && rec.profile && rec.profile.name) || deletedName;
      delete db[emailKey];
      foundInDb = true;
    }
  }
  if (foundInDb) saveUsersDb(db);
  _sbCacheEvictUser(deletedEmail, targetId);

  // 2. Delete from Supabase zyvora_users if enabled
  const cfg = getSupabaseConfig();
  if (cfg.enabled) {
    try {
      const rows = await sbRequest('zyvora_users', 'GET', `player_id=eq.${encodeURIComponent(targetId)}&select=email,player_name,player_id`);
      if (Array.isArray(rows) && rows.length > 0) {
        foundInDb = true;
        if (!deletedEmail && rows[0].email) deletedEmail = String(rows[0].email).trim().toLowerCase();
        if (!deletedName && rows[0].player_name) deletedName = String(rows[0].player_name);
        await sbRequest('zyvora_users', 'DELETE', `player_id=eq.${encodeURIComponent(targetId)}`);
      }
    } catch (e) {
      console.error('[Supabase] Delete account error:', e.message);
    }
  }

  // 3. Add to permanent blocklist so login/session is NEVER allowed again
  if (!Array.isArray(deletedAccountsDb.ids)) deletedAccountsDb.ids = [];
  if (!Array.isArray(deletedAccountsDb.emails)) deletedAccountsDb.emails = [];
  if (!deletedAccountsDb.ids.includes(targetId)) deletedAccountsDb.ids.push(targetId);
  if (deletedEmail && !deletedAccountsDb.emails.includes(deletedEmail)) deletedAccountsDb.emails.push(deletedEmail);
  saveDeletedAccountsDb(deletedAccountsDb);

  // 4. Kick online user immediately
  if (globalSocketIoRef) {
    globalSocketIoRef.emit('staff-action', {
      action: 'account_deleted',
      targetId,
      ts: Date.now()
    });
  }
  return { ok: true, targetId, deletedName: deletedName || targetId, deletedEmail, foundInDb };
}

async function handleStaffToolsApi(req, res, pathname) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-zyvora-token, x-zyvora-staff-code, x-evidence-duration, x-evidence-name');
  if (req.method === 'OPTIONS') { res.statusCode = 204; res.end(); return; }

  const cleanPath = String(pathname || '').replace(/\/+$/, '');
  if (req.method === 'GET' && cleanPath === '/api/staff/activity') {
    const authRes = await verifyAuthorizedStaffHttp(req, null);
    if (!authRes.ok) return sendJson(res, 403, { ok: false, error: authRes.error });
    return sendJson(res, 200, { ok: true, ...getStaffActivityPayload() });
  }

  if (req.method === 'GET' && cleanPath === '/api/staff/lookup-player') {
    let parsed;
    try { parsed = new URL(req.url, `http://localhost:${PORT}`); } catch { parsed = null; }
    const authRes = await verifyAuthorizedStaffHttp(req, null);
    if (!authRes.ok) return sendJson(res, 403, { ok: false, error: authRes.error });
    const rawId = parsed ? String(parsed.searchParams.get('id') || '').trim() : '';
    const targetId = formatAzPlayerId(rawId);
    if (!targetId) return sendJson(res, 200, { ok: true, found: false, targetId: '' });

    let onlineMatch = null;
    if (globalOnlineUsersRef) {
      for (const u of globalOnlineUsersRef.values()) {
        if (u && formatAzPlayerId(u.id || u.netId || '') === targetId) {
          onlineMatch = u;
          break;
        }
      }
    }
    const dbRec = await storeGetUserByPlayerId(targetId);
    if (!onlineMatch && !dbRec) {
      return sendJson(res, 200, { ok: true, found: false, targetId });
    }
    const p = (dbRec && dbRec.profile) ? dbRec.profile : {};
    return sendJson(res, 200, {
      ok: true,
      found: true,
      online: Boolean(onlineMatch),
      player: {
        id: targetId,
        name: (onlineMatch && onlineMatch.name) || p.name || targetId,
        avatar: (onlineMatch && onlineMatch.avatar) || p.avatar || '🦁',
        gold: Number(p.gold ?? (onlineMatch && onlineMatch.gold) ?? 0),
        diamonds: Number(p.diamonds ?? (onlineMatch && onlineMatch.diamonds) ?? 0),
        xp: Number(p.xp ?? (onlineMatch && onlineMatch.xp) ?? 0),
        vipLevel: Number(p.vipLevel ?? (onlineMatch && onlineMatch.vipLevel) ?? 0),
        vipExpiresAt: Number(p.vipExpiresAt || 0),
        isAssistant: Boolean(p.isAssistant),
        email: (dbRec && dbRec.email) || ''
      }
    });
  }

  if (req.method === 'GET' && cleanPath === '/api/staff/assistants') {
    const authAsst = await verifyAuthorizedStaffHttp(req, null);
    if (!authAsst.ok) return sendJson(res, 403, { ok: false, error: authAsst.error });
    const map = new Map();
    const aDb = loadAssistantsDb();
    Object.values(aDb.list || {}).forEach((item) => {
      if (!item || !item.id) return;
      const fid = formatAzPlayerId(item.id);
      if (!fid) return;
      map.set(fid, {
        id: fid,
        name: item.name || fid,
        avatar: item.avatar || '🎧',
        grantedBy: item.grantedBy || 'Yetkili',
        grantedAt: Number(item.grantedAt || 0)
      });
    });
    try {
      const uDb = loadUsersDb();
      Object.values((uDb && uDb.users) || {}).forEach((u) => {
        const p = u && u.profile;
        if (p && p.isAssistant) {
          const fid = formatAzPlayerId(p.id || u.playerId || '');
          if (fid) {
            const prev = map.get(fid) || {};
            map.set(fid, {
              id: fid,
              name: p.name || prev.name || fid,
              avatar: p.avatar || prev.avatar || '🎧',
              grantedBy: p.assistantGrantedBy || prev.grantedBy || 'Yetkili',
              grantedAt: Number(p.assistantGrantedAt || prev.grantedAt || 0)
            });
          }
        }
      });
    } catch {}
    if (getSupabaseConfig().enabled) {
      try {
        const rows = await supabaseRequest('GET', 'zyvora_users?select=player_id,profile&limit=500');
        if (Array.isArray(rows)) {
          rows.forEach((r) => {
            const p = r && r.profile;
            if (p && p.isAssistant) {
              const fid = formatAzPlayerId(p.id || r.player_id || '');
              if (fid) {
                const prev = map.get(fid) || {};
                map.set(fid, {
                  id: fid,
                  name: p.name || prev.name || fid,
                  avatar: p.avatar || prev.avatar || '🎧',
                  grantedBy: p.assistantGrantedBy || prev.grantedBy || 'Yetkili',
                  grantedAt: Number(p.assistantGrantedAt || prev.grantedAt || 0)
                });
              }
            }
          });
        }
      } catch {}
    }
    const result = [];
    for (const item of map.values()) {
      let onlineMatch = null;
      if (globalOnlineUsersRef) {
        for (const u of globalOnlineUsersRef.values()) {
          if (u && formatAzPlayerId(u.id || u.netId || '') === item.id) { onlineMatch = u; break; }
        }
      }
      result.push({
        id: item.id,
        name: (onlineMatch && onlineMatch.name) || item.name || item.id,
        avatar: (onlineMatch && onlineMatch.avatar) || item.avatar || '🎧',
        grantedBy: item.grantedBy || 'Yetkili',
        grantedAt: Number(item.grantedAt || 0),
        online: Boolean(onlineMatch)
      });
    }
    result.sort((a, b) => (Number(b.online) - Number(a.online)) || ((b.grantedAt || 0) - (a.grantedAt || 0)));
    return sendJson(res, 200, { ok: true, assistants: result });
  }

  if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Sadece POST desteklenir.' });
  let body;
  try { body = await readJsonBody(req, 128 * 1024); } catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz istek.' }); }

  if (cleanPath === '/api/staff/activate') {
    const authAct = await verifyAuthorizedStaffHttp(req, body);
    if (!authAct.ok) return sendJson(res, 403, { ok: false, error: authAct.error });
    const payload = recordStaffActivation({ ...body, playerId: authAct.playerId }, '', Boolean(body.liveOnly));
    return sendJson(res, 200, { ok: true, ...payload });
  }
  if (cleanPath === '/api/staff/deactivate') {
    const authDeact = await verifyAuthorizedStaffHttp(req, body);
    if (!authDeact.ok) return sendJson(res, 403, { ok: false, error: authDeact.error });
    recordStaffDeactivation(authDeact.playerId || body.playerId || '', '');
    return sendJson(res, 200, { ok: true });
  }
  if (cleanPath === '/api/staff/delete-account') {
    const authDel = await verifyAuthorizedStaffHttp(req, body);
    if (!authDel.ok) return sendJson(res, 403, { ok: false, error: authDel.error });
    const result = await permanentlyDeletePlayerAccountById(body.targetId);
    return sendJson(res, result.ok ? 200 : 400, result);
  }
  if (cleanPath === '/api/staff/adjust-balance') {
    const authAdj = await verifyAuthorizedStaffHttp(req, body);
    if (!authAdj.ok) return sendJson(res, 403, { ok: false, error: authAdj.error });
    const targetId = formatAzPlayerId(body.targetId);
    const action = String(body.action || '').trim();
    const amount = Math.max(0, Math.floor(Number(body.amount) || 0));
    if (!targetId) return sendJson(res, 400, { ok: false, error: 'Geçerli bir oyuncu ID girin.' });

    const rec = await storeGetUserByPlayerId(targetId);
    let onlineMatch = null;
    if (globalOnlineUsersRef) {
      for (const u of globalOnlineUsersRef.values()) {
        if (u && formatAzPlayerId(u.id || u.netId || '') === targetId) { onlineMatch = u; break; }
      }
    }
    if (!rec) {
      return sendJson(res, 404, { ok: false, error: `${targetId} ID'li kayıtlı oyuncu bulunamadı.` });
    }
    const p = (rec.profile && typeof rec.profile === 'object') ? rec.profile : (rec.profile = {});
    p.id = targetId;
    if (action === 'give_gold') { p.gold = Math.max(0, Number(p.gold || 0)) + amount; if (typeof syncMgCacheExternalGold === 'function') syncMgCacheExternalGold(targetId, p.gold); }
    else if (action === 'take_gold') { p.gold = Math.max(0, Number(p.gold || 0) - amount); if (typeof syncMgCacheExternalGold === 'function') syncMgCacheExternalGold(targetId, p.gold); }
    else if (action === 'reset_gold') { p.gold = 0; p.earnedGold = 0; if (typeof syncMgCacheExternalGold === 'function') syncMgCacheExternalGold(targetId, 0); }
    else if (action === 'give_diamonds') p.diamonds = Math.max(0, Number(p.diamonds || 0)) + amount;
    else if (action === 'take_diamonds') p.diamonds = Math.max(0, Number(p.diamonds || 0) - amount);
    else if (action === 'give_xp') p.xp = Math.max(0, Number(p.xp || 0)) + amount;
    else if (action === 'take_xp') p.xp = Math.max(0, Number(p.xp || 0) - amount);
    else if (action === 'set_level') p.xp = getServerXpRequiredForLevel(body.level);
    else if (action === 'give_vip') {
      const lvl = Math.max(1, Math.min(15, Math.floor(Number(body.vipLevel || body.level) || 1)));
      p.isVip = true;
      p.vipLevel = lvl;
      p.vipExpiresAt = Date.now() + 30 * 24 * 60 * 60 * 1000;
    } else if (action === 'remove_vip') {
      p.isVip = false;
      p.vipLevel = 0;
      p.vipExpiresAt = 0;
    } else if (action === 'give_assistant') {
      p.isAssistant = true;
      p.assistantGrantedBy = (body.by && body.by.name) ? String(body.by.name).slice(0, 40) : 'Yetkili';
      p.assistantGrantedAt = Date.now();
      const aDb = loadAssistantsDb();
      aDb.list[targetId] = {
        id: targetId,
        name: p.name || targetId,
        avatar: p.avatar || '🎧',
        grantedBy: p.assistantGrantedBy,
        grantedAt: p.assistantGrantedAt
      };
      saveAssistantsDb(aDb);
    } else if (action === 'remove_assistant') {
      p.isAssistant = false;
      p.assistantGrantedBy = '';
      p.assistantGrantedAt = 0;
      const aDb = loadAssistantsDb();
      if (aDb.list && aDb.list[targetId]) {
        delete aDb.list[targetId];
        saveAssistantsDb(aDb);
      }
    } else if (action === 'give_special_frame') {
      const fid = String(body.frameId || '').trim();
      if (fid !== 'admin_lion' && fid !== 'admin_wolf' && fid !== 'zyvora_yetkili') {
        return sendJson(res, 400, { ok: false, error: 'Geçersiz özel çerçeve ID.' });
      }
      if (!Array.isArray(p.specialFrames)) p.specialFrames = [];
      if (!p.specialFrames.includes(fid)) p.specialFrames.push(fid);
      if (fid === 'zyvora_yetkili') p.equippedVipFrame = fid;
    } else if (action === 'remove_special_frame') {
      const fid = String(body.frameId || '').trim();
      if (!Array.isArray(p.specialFrames)) p.specialFrames = [];
      p.specialFrames = p.specialFrames.filter(x => x !== fid);
      if (p.equippedVipFrame === fid) p.equippedVipFrame = Number(p.vipLevel || 0) > 0 ? Number(p.vipLevel) : 0;
    } else if (action === 'give_entrance') {
      const eid = String(body.entranceId || '').trim().slice(0, 40);
      if (!eid) return sendJson(res, 400, { ok: false, error: 'Geçersiz giriş efekti ID.' });
      if (!Array.isArray(p.ownedEntrances)) p.ownedEntrances = [];
      if (!p.ownedEntrances.includes(eid)) p.ownedEntrances.push(eid);
    } else if (action === 'remove_entrance') {
      const eid = String(body.entranceId || '').trim().slice(0, 40);
      if (!Array.isArray(p.ownedEntrances)) p.ownedEntrances = [];
      p.ownedEntrances = p.ownedEntrances.filter(x => x !== eid);
      if (p.activeEntrance === eid) p.activeEntrance = '';
    } else if (action === 'reset_profile_gifts') {
      p.receivedGifts = {};
      p.giftSenders = {};
      p.giftLastSenders = {};
      p.xp = 0;
      if (onlineMatch && typeof onlineMatch === 'object') {
        onlineMatch.receivedGifts = {};
        onlineMatch.giftSenders = {};
        onlineMatch.giftLastSenders = {};
        onlineMatch.xp = 0;
      }
    } else {
      return sendJson(res, 400, { ok: false, error: 'Desteklenmeyen işlem.' });
    }
    await storeUpsertUser(rec);
    return sendJson(res, 200, {
      ok: true,
      targetId,
      playerName: p.name || targetId,
      online: Boolean(onlineMatch),
      gold: Number(p.gold || 0),
      diamonds: Number(p.diamonds || 0),
      xp: Number(p.xp || 0),
      vipLevel: Number(p.vipLevel || 0),
      vipExpiresAt: Number(p.vipExpiresAt || 0),
      isAssistant: Boolean(p.isAssistant),
      specialFrames: Array.isArray(p.specialFrames) ? p.specialFrames : [],
      ownedEntrances: Array.isArray(p.ownedEntrances) ? p.ownedEntrances : []
    });
  }
  return sendJson(res, 404, { ok: false, error: 'Bulunamadı.' });
}



// =========================================================
// GOOGLE PLAY BILLING 8.3+ URUN KATALOGU & SATIN ALMA DOGRULAMA
// =========================================================
const PLAY_PURCHASES_FILE = path.join(DATA_DIR, 'play_purchases.json');
const GOOGLE_PLAY_CATALOG = {
  starter_vip3_pack: {
    id: 'starter_vip3_pack',
    title: 'Yeni Oyuncuya Özel Avantajlı Paket',
    diamonds: 7500,
    bonusGold: 300000,
    grantVipLevel: 10,
    oneTimeOnly: true,
    priceLabel: '14.99 AZN'
  },
  dia_500:    { id: 'dia_500',    title: '1.000 Elmas Paketi',   diamonds: 1000,   bonusGold: 25000,    grantVipLevel: 0, oneTimeOnly: false, priceLabel: '2.99 AZN'   },
  dia_1200:   { id: 'dia_1200',   title: '2.500 Elmas Paketi',   diamonds: 2500,   bonusGold: 75000,    grantVipLevel: 0, oneTimeOnly: false, priceLabel: '6.49 AZN'   },
  dia_2500:   { id: 'dia_2500',   title: '5.500 Elmas Paketi',   diamonds: 5500,   bonusGold: 200000,   grantVipLevel: 0, oneTimeOnly: false, priceLabel: '12.99 AZN'  },
  dia_5000:   { id: 'dia_5000',   title: '12.000 Elmas Paketi',  diamonds: 12000,  bonusGold: 500000,   grantVipLevel: 0, oneTimeOnly: false, priceLabel: '24.99 AZN'  },
  dia_10000:  { id: 'dia_10000',  title: '25.000 Elmas Paketi',  diamonds: 25000,  bonusGold: 1500000,  grantVipLevel: 0, oneTimeOnly: false, priceLabel: '44.99 AZN'  },
  dia_25000:  { id: 'dia_25000',  title: '60.000 Elmas Paketi',  diamonds: 60000,  bonusGold: 5000000,  grantVipLevel: 0, oneTimeOnly: false, priceLabel: '99.99 AZN'  },
  dia_50000:  { id: 'dia_50000',  title: '125.000 Elmas Paketi', diamonds: 125000, bonusGold: 15000000, grantVipLevel: 0, oneTimeOnly: false, priceLabel: '189.99 AZN' },
  dia_75000:  { id: 'dia_75000',  title: '200.000 Elmas Paketi', diamonds: 200000, bonusGold: 30000000, grantVipLevel: 0, oneTimeOnly: false, priceLabel: '269.99 AZN' },
  dia_100000: { id: 'dia_100000', title: '300.000 Elmas Paketi', diamonds: 300000, bonusGold: 50000000, grantVipLevel: 0, oneTimeOnly: false, priceLabel: '339.99 AZN' }
};

function loadPlayPurchasesDb() {
  try {
    if (fs.existsSync(PLAY_PURCHASES_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(PLAY_PURCHASES_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        if (!parsed.tokens || typeof parsed.tokens !== 'object') parsed.tokens = {};
        if (!Array.isArray(parsed.history)) parsed.history = [];
        return parsed;
      }
    }
  } catch {}
  return { tokens: {}, history: [] };
}

function savePlayPurchasesDb(db) {
  try {
    ensureDataDir();
    fs.writeFileSync(PLAY_PURCHASES_FILE, JSON.stringify(db, null, 2), 'utf8');
  } catch {}
}

let playPurchasesDb = loadPlayPurchasesDb();

async function handleGooglePlayBillingApi(req, res, pathname) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') { res.statusCode = 204; res.end(); return; }

  const cleanPath = String(pathname || '').replace(/\/+$/, '');
  if (req.method === 'GET' && cleanPath === '/api/billing/google-play/catalog') {
    return sendJson(res, 200, { ok: true, products: Object.values(GOOGLE_PLAY_CATALOG) });
  }

  if (req.method === 'POST' && cleanPath === '/api/billing/google-play/complete') {
    let body;
    try { body = await readJsonBody(req, 256 * 1024); } catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz istek.' }); }

    const productId = String(body.productId || '').trim();
    const purchaseToken = String(body.purchaseToken || '').trim();
    const orderId = String(body.orderId || '').trim();
    const authHeader = String(req.headers.authorization || '');
    const token = String(body.token || (authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '')).trim();

    const item = GOOGLE_PLAY_CATALOG[productId];
    if (!item) {
      return sendJson(res, 400, { ok: false, error: 'Tanımsız Google Play ürün kimliği: ' + productId });
    }
    if (!purchaseToken || purchaseToken.length < 10) {
      return sendJson(res, 400, { ok: false, error: 'Geçerli Google Play satın alma jetonu (purchaseToken) gerekli.' });
    }

    const reqPlayerId = String(body.playerId || '').trim();
    const reqPlayerIdUpper = reqPlayerId.toUpperCase();
    const reqEmail = String(body.email || '').trim().toLowerCase();
    let userRec = token ? await storeGetUserByToken(token) : null;
    if ((!userRec || !userRec.profile) && reqPlayerId) {
      userRec = await storeGetUserByPlayerId(reqPlayerId);
      if ((!userRec || !userRec.profile) && reqPlayerIdUpper !== reqPlayerId) {
        userRec = await storeGetUserByPlayerId(reqPlayerIdUpper);
      }
    }
    if ((!userRec || !userRec.profile) && reqEmail && reqEmail.includes('@')) {
      userRec = await storeGetUserByEmail(reqEmail);
    }

    // Idempotent check: if this purchaseToken was already granted, return 200 OK instead of 409 error
    if (playPurchasesDb.tokens[purchaseToken]) {
      const existingRec = playPurchasesDb.tokens[purchaseToken];
      if (!userRec && existingRec.playerId) {
        userRec = await storeGetUserByPlayerId(existingRec.playerId);
      }
      if (!userRec && existingRec.email) {
        userRec = await storeGetUserByEmail(existingRec.email);
      }
      return sendJson(res, 200, {
        ok: true,
        alreadyGranted: true,
        granted: {
          productId: item.id,
          title: item.title,
          diamonds: item.diamonds,
          bonusGold: item.bonusGold,
          grantVipLevel: item.grantVipLevel
        },
        profile: userRec && userRec.profile ? userRec.profile : null
      });
    }

    if (!userRec || !userRec.profile) {
      return sendJson(res, 401, { ok: false, error: 'Satın alma teslimi için aktif oturum bulunamadı.' });
    }

    const p = userRec.profile;
    enforceServerVipExpiration(p);

    if (item.oneTimeOnly && p.starterPackClaimed) {
      // Idempotent handling for restore retries on already-claimed one-time starter pack
      playPurchasesDb.tokens[purchaseToken] = {
        productId,
        orderId,
        playerId: p.id || '',
        email: userRec.email || '',
        at: Date.now()
      };
      savePlayPurchasesDb(playPurchasesDb);
      return sendJson(res, 200, {
        ok: true,
        alreadyGranted: true,
        granted: {
          productId: item.id,
          title: item.title,
          diamonds: item.diamonds,
          bonusGold: item.bonusGold,
          grantVipLevel: item.grantVipLevel
        },
        profile: p
      });
    }

    p.diamonds = Math.max(0, Number(p.diamonds || 0)) + item.diamonds;
    p.gold = Math.max(0, Number(p.gold || 0)) + item.bonusGold;
    if (typeof syncMgCacheExternalGold === 'function' && p.id) syncMgCacheExternalGold(p.id, p.gold);
    if (item.oneTimeOnly) {
      p.starterPackClaimed = true;
    }
    if (item.grantVipLevel > 0) {
      if (Number(p.vipLevel || 0) < item.grantVipLevel) {
        p.vipLevel = item.grantVipLevel;
        p.isVip = true;
        p.vipExpiresAt = Date.now() + VIP_DURATION_MS;
      } else {
        p.isVip = true;
        p.vipExpiresAt = Math.max(Number(p.vipExpiresAt || 0), Date.now()) + VIP_DURATION_MS;
      }
    }

    playPurchasesDb.tokens[purchaseToken] = {
      productId,
      orderId,
      playerId: p.id || '',
      email: userRec.email || '',
      at: Date.now()
    };
    playPurchasesDb.history.unshift({
      productId,
      title: item.title,
      orderId,
      playerId: p.id || '',
      playerName: p.name || 'Oyuncu',
      diamonds: item.diamonds,
      bonusGold: item.bonusGold,
      grantVipLevel: item.grantVipLevel,
      at: Date.now()
    });
    if (playPurchasesDb.history.length > 500) playPurchasesDb.history.length = 500;
    savePlayPurchasesDb(playPurchasesDb);

    await storeUpsertUser(userRec);
    return sendJson(res, 200, {
      ok: true,
      granted: {
        productId: item.id,
        title: item.title,
        diamonds: item.diamonds,
        bonusGold: item.bonusGold,
        grantVipLevel: item.grantVipLevel
      },
      profile: p
    });
  }

  if (req.method === 'POST' && cleanPath === '/api/billing/revenuecat/webhook') {
    const expectedAuth = String(process.env.REVENUECAT_WEBHOOK_AUTH || '').trim();
    if (expectedAuth) {
      const incomingAuth = String(req.headers.authorization || '').trim();
      const normalizedIncoming = incomingAuth.replace(/^Bearer\s+/i, '');
      const normalizedExpected = expectedAuth.replace(/^Bearer\s+/i, '');
      if (!incomingAuth || (incomingAuth !== expectedAuth && normalizedIncoming !== normalizedExpected)) {
        return sendJson(res, 401, { ok: false, error: 'Geçersiz RevenueCat webhook yetkisi.' });
      }
    }

    let body;
    try { body = await readJsonBody(req, 512 * 1024); } catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz JSON.' }); }
    const ev = (body && body.event && typeof body.event === 'object') ? body.event : (body || {});
    const evType = String(ev.type || '').trim().toUpperCase();

    if (evType === 'TEST') {
      console.log('[RevenueCat Webhook] TEST event received OK');
      return sendJson(res, 200, { ok: true, received: 'TEST', message: 'Zyvora Play RevenueCat webhook aktif!' });
    }

    if (evType !== 'NON_RENEWING_PURCHASE' && evType !== 'INITIAL_PURCHASE') {
      return sendJson(res, 200, { ok: true, ignored: true, type: evType || 'UNKNOWN' });
    }

    const productId = String(ev.product_id || '').trim();
    const txId = String(ev.transaction_id || ev.id || '').trim();
    const appUserId = String(ev.app_user_id || '').trim();
    const item = GOOGLE_PLAY_CATALOG[productId];
    if (!item) {
      console.warn('[RevenueCat Webhook] Unknown productId:', productId);
      return sendJson(res, 200, { ok: true, ignored: true, reason: 'unknown_product', productId });
    }

    const rcKey = txId ? `rc:${txId}` : '';
    const alreadyByOrder = txId && Object.values(playPurchasesDb.tokens || {}).some(t => t && t.orderId && t.orderId === txId);
    if ((rcKey && playPurchasesDb.tokens[rcKey]) || alreadyByOrder) {
      return sendJson(res, 200, { ok: true, duplicate: true, transactionId: txId });
    }

    let userRec = null;
    if (appUserId) {
      if (appUserId.includes('@')) {
        userRec = await storeGetUserByEmail(appUserId);
      } else {
        userRec = await storeGetUserByPlayerId(appUserId);
      }
    }
    if (!userRec || !userRec.profile) {
      console.warn('[RevenueCat Webhook] User not found for app_user_id:', appUserId);
      return sendJson(res, 200, { ok: true, pending: true, reason: 'user_not_found', appUserId });
    }

    const p = userRec.profile;
    enforceServerVipExpiration(p);
    if (item.oneTimeOnly && p.starterPackClaimed) {
      return sendJson(res, 200, { ok: true, duplicate: true, reason: 'starter_already_claimed' });
    }

    p.diamonds = Math.max(0, Number(p.diamonds || 0)) + item.diamonds;
    p.gold = Math.max(0, Number(p.gold || 0)) + item.bonusGold;
    if (typeof syncMgCacheExternalGold === 'function' && p.id) syncMgCacheExternalGold(p.id, p.gold);
    if (item.oneTimeOnly) p.starterPackClaimed = true;
    if (item.grantVipLevel > 0) {
      if (Number(p.vipLevel || 0) < item.grantVipLevel) {
        p.vipLevel = item.grantVipLevel;
        p.isVip = true;
        p.vipExpiresAt = Date.now() + VIP_DURATION_MS;
      } else {
        p.isVip = true;
        p.vipExpiresAt = Math.max(Number(p.vipExpiresAt || 0), Date.now()) + VIP_DURATION_MS;
      }
    }

    if (rcKey) {
      playPurchasesDb.tokens[rcKey] = {
        productId,
        orderId: txId,
        playerId: p.id || '',
        email: userRec.email || '',
        source: 'revenuecat_webhook',
        environment: String(ev.environment || ''),
        at: Date.now()
      };
    }
    playPurchasesDb.history.unshift({
      productId,
      title: item.title,
      orderId: txId,
      playerId: p.id || '',
      playerName: p.name || 'Oyuncu',
      diamonds: item.diamonds,
      bonusGold: item.bonusGold,
      grantVipLevel: item.grantVipLevel,
      source: 'revenuecat_webhook',
      at: Date.now()
    });
    if (playPurchasesDb.history.length > 500) playPurchasesDb.history.length = 500;
    savePlayPurchasesDb(playPurchasesDb);
    await storeUpsertUser(userRec);

    console.log(`[RevenueCat Webhook] Credited ${p.id} (${productId}) +${item.diamonds} dia +${item.bonusGold} gold`);
    return sendJson(res, 200, { ok: true, credited: true, playerId: p.id, productId });
  }

  return sendJson(res, 404, { ok: false, error: 'Bulunamadı.' });
}


async function handleRoomsApi(req, res, pathname) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') { res.statusCode = 204; res.end(); return; }

  const cleanPath = String(pathname || '').replace(/\/+$/, '') || '/api/rooms';

  if (req.method === 'GET' && cleanPath === '/api/rooms') {
    return sendJson(res, 200, {
      ok: true,
      rooms: Object.values(serverRoomsDb.rooms || {}).filter(e => e && !isTemporaryGameRoomServer(e.room, e.meta)),
      deleted: serverRoomsDb.deleted || []
    });
  }
  if (req.method === 'POST' && cleanPath === '/api/rooms') {
    let body;
    try { body = await readJsonBody(req, 6 * 1024 * 1024); } catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz istek.' }); }
    const rc = String(body.room || (body.meta && body.meta.code) || '').trim().toUpperCase();
    if (!rc) return sendJson(res, 400, { ok: false, error: 'Oda kodu gerekli.' });
    const entry = upsertPersistentRoom(rc, body);
    if (globalSocketIoRef && entry) {
      globalSocketIoRef.emit('room-meta', entry);
    }
    return sendJson(res, 200, { ok: true, entry });
  }
  if (req.method === 'POST' && cleanPath === '/api/rooms/close-private') {
    let body;
    try { body = await readJsonBody(req, 256 * 1024); } catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz istek.' }); }
    const rc = String(body.room || '').trim().toUpperCase();
    if (!rc) return sendJson(res, 400, { ok: false, error: 'Oda kodu gerekli.' });
    // 50K player-created VIP voice rooms are permanent and CANNOT be closed or deleted by non-staff!
    const existingEntry = serverRoomsDb.rooms[rc];
    const isTempGame = /^(MAF|PMAF|NRD|PNRD|D101|P101|D365|P365|PRV)-/.test(rc) ||
      Boolean(existingEntry && existingEntry.meta && existingEntry.meta.isPrivateGameRoom);
    if (!isTempGame && existingEntry && existingEntry.meta && (existingEntry.meta.isPrivateVip || existingEntry.meta.ownerId)) {
      return sendJson(res, 403, { ok: false, error: '50K sesli sohbet odaları kalıcıdır ve yalnızca yetkili tarafından silinebilir.' });
    }
    delete serverRoomsDb.rooms[rc];
    saveRoomsDb(serverRoomsDb);
    if (globalSocketIoRef) {
      globalSocketIoRef.emit('private-room-closed', { room: rc, ts: Date.now() });
    }
    return sendJson(res, 200, { ok: true, closed: rc });
  }
  if (req.method === 'POST' && cleanPath === '/api/rooms/delete') {
    let body;
    try { body = await readJsonBody(req, 256 * 1024); } catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz istek.' }); }
    const rc = String(body.room || '').trim().toUpperCase();
    if (!rc) return sendJson(res, 400, { ok: false, error: 'Oda kodu gerekli.' });
    if (body.isStaff !== true) {
      return sendJson(res, 403, { ok: false, error: 'Oda silme yetkisi yalnızca yetkililere aittir.' });
    }
    deletePersistentRoom(rc);
    if (globalSocketIoRef) {
      globalSocketIoRef.emit('staff-action', { action: 'delete_room', room: rc, isStaff: true, ts: Date.now() });
    }
    return sendJson(res, 200, { ok: true, deleted: rc });
  }
  return sendJson(res, 404, { ok: false, error: 'Bulunamadı.' });
}

function loadAnnouncementsDb() {
  try {
    if (fs.existsSync(ANNOUNCEMENTS_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(ANNOUNCEMENTS_FILE, 'utf8'));
      if (Array.isArray(parsed)) return parsed;
    }
  } catch {}
  return [];
}

function saveAnnouncementsDb(list) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(ANNOUNCEMENTS_FILE, JSON.stringify(list.slice(0, 100), null, 2), 'utf8');
  } catch (e) {
    console.error('[Announcements] Save error:', e.message);
  }
}

async function handleAnnouncementsApi(req, res, pathname) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') { res.statusCode = 204; res.end(); return; }

  const cleanPath = String(pathname || '').replace(/\/+$/, '') || '/api/announcements';

  if (req.method === 'GET' && cleanPath === '/api/announcements') {
    const items = loadAnnouncementsDb().sort((a, b) => {
      const pinDiff = Number(!!b.pinned) - Number(!!a.pinned);
      if (pinDiff !== 0) return pinDiff;
      return (b.createdAt || 0) - (a.createdAt || 0);
    });
    return sendJson(res, 200, { ok: true, items });
  }
  if (req.method === 'POST' && cleanPath === '/api/announcements') {
    let body;
    try { body = await readJsonBody(req, 12 * 1024 * 1024); } catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz veya çok büyük istek.' }); }
    const title = String(body.title || '').trim().slice(0, 140);
    const text = String(body.body || '').trim().slice(0, 2000);
    const category = ['Yenilikler', 'Etkinlikler', 'Teklifler'].includes(body.category) ? body.category : 'Yenilikler';
    const image = typeof body.image === 'string' ? body.image.slice(0, 3500000) : '';
    const imageFit = body.imageFit === 'contain' ? 'contain' : 'cover';
    const pinned = !!body.pinned;
    if (!title && !text && !image) return sendJson(res, 400, { ok: false, error: 'Başlık, metin veya görsel gerekli.' });
    let poll = null;
    if (body.poll && body.poll.question && Array.isArray(body.poll.options) && body.poll.options.length >= 2) {
      const cleanOpts = body.poll.options
        .map((o, idx) => ({ id: 'opt_' + (idx + 1), text: String(typeof o === 'string' ? o : (o && o.text) || '').trim().slice(0, 80), votes: [] }))
        .filter(o => o.text);
      if (cleanOpts.length >= 2) {
        poll = { question: String(body.poll.question).trim().slice(0, 140), options: cleanOpts.slice(0, 5) };
      }
    }
    const item = {
      id: (body.id && String(body.id).startsWith('ann_')) ? String(body.id).slice(0, 48) : ('ann_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 6)),
      category,
      title,
      body: text,
      image,
      imageFit,
      pinned,
      poll,
      author: String(body.author || 'Zyvora Play').slice(0, 40),
      createdAt: Number(body.createdAt) || Date.now()
    };
    const list = loadAnnouncementsDb().filter(x => x.id !== item.id);
    list.unshift(item);
    saveAnnouncementsDb(list);
    return sendJson(res, 200, { ok: true, item });
  }
  if (req.method === 'POST' && cleanPath === '/api/announcements/vote') {
    let body;
    try { body = await readJsonBody(req); } catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz istek.' }); }
    const annId = String(body.announcementId || '').trim();
    const optId = String(body.optionId || '').trim();
    const voterId = String(body.voterId || '').trim().slice(0, 80);
    if (!annId || !optId || !voterId) return sendJson(res, 400, { ok: false, error: 'Eksik oy bilgisi.' });
    const list = loadAnnouncementsDb();
    const item = list.find(x => x.id === annId);
    if (!item || !item.poll || !Array.isArray(item.poll.options)) return sendJson(res, 404, { ok: false, error: 'Anket bulunamadı.' });
    item.poll.options.forEach(o => {
      if (!Array.isArray(o.votes)) o.votes = [];
      o.votes = o.votes.filter(v => v !== voterId);
      if (o.id === optId) o.votes.push(voterId);
    });
    saveAnnouncementsDb(list);
    return sendJson(res, 200, { ok: true, item });
  }
  if (req.method === 'POST' && cleanPath === '/api/announcements/pin') {
    let body;
    try { body = await readJsonBody(req); } catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz istek.' }); }
    const annId = String(body.id || '').trim();
    const list = loadAnnouncementsDb();
    const item = list.find(x => x.id === annId);
    if (!item) return sendJson(res, 404, { ok: false, error: 'Duyuru bulunamadı.' });
    item.pinned = !item.pinned;
    saveAnnouncementsDb(list);
    return sendJson(res, 200, { ok: true, item });
  }
  if (req.method === 'POST' && cleanPath === '/api/announcements/delete') {
    let body;
    try { body = await readJsonBody(req); } catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz istek.' }); }
    const annId = String(body.id || '').trim();
    const list = loadAnnouncementsDb().filter(x => x.id !== annId);
    saveAnnouncementsDb(list);
    return sendJson(res, 200, { ok: true });
  }
  return sendJson(res, 405, { ok: false, error: 'Method not allowed' });
}

function formatAzPlayerId(raw) {
  const s = String(raw || '').trim().toUpperCase().replace(/\s+/g, '');
  if (!s) return '';
  if (/^AZ-\d{1,10}$/.test(s)) return s;
  if (/^AZ\d{1,10}$/.test(s)) return 'AZ-' + s.slice(2);
  if (/^\d{1,10}$/.test(s)) return 'AZ-' + s;
  return s.startsWith('AZ-') ? s : ('AZ-' + s);
}

function extractNumericPlayerId(raw) {
  const s = String(raw || '').trim().toUpperCase().replace(/^AZ-?/i, '');
  return /^\d{1,10}$/.test(s) ? parseInt(s, 10) : NaN;
}

const RESERVED_CUSTOM_IDS = new Set();
async function storeGetNextSequentialId() {
  let maxId = 0; // Fresh reset: first registered player starts at AZ-1, then AZ-2, AZ-3...
  // Check local users.json
  try {
    const db = loadUsersDb();
    Object.values(db).forEach(u => {
      const n = extractNumericPlayerId(u && u.profile && u.profile.id);
      if (!Number.isNaN(n) && !RESERVED_CUSTOM_IDS.has(n) && n > maxId) maxId = n;
    });
  } catch {}
  // Check Supabase zyvora_users if enabled
  const cfg = getSupabaseConfig();
  if (cfg.enabled) {
    try {
      const rows = await sbRequest('zyvora_users', 'GET', 'select=player_id');
      if (Array.isArray(rows)) {
        rows.forEach(r => {
          const n = extractNumericPlayerId(r && r.player_id);
          if (!Number.isNaN(n) && !RESERVED_CUSTOM_IDS.has(n) && n > maxId) maxId = n;
        });
      }
    } catch (e) {
      console.error('[Auth] Sequential ID Supabase read error:', e.message);
    }
  }
  let nextId = maxId + 1;
  while (RESERVED_CUSTOM_IDS.has(nextId)) nextId++;
  return 'AZ-' + String(nextId);
}

function loadModerationDb() {
  try {
    if (!fs.existsSync(MODERATION_FILE)) return { banned: {}, muted: {} };
    const parsed = JSON.parse(fs.readFileSync(MODERATION_FILE, 'utf8'));
    return {
      banned: (parsed && parsed.banned && typeof parsed.banned === 'object') ? parsed.banned : {},
      muted: (parsed && parsed.muted && typeof parsed.muted === 'object') ? parsed.muted : {}
    };
  } catch {
    return { banned: {}, muted: {} };
  }
}

function saveModerationDb(mdb) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(MODERATION_FILE, JSON.stringify(mdb, null, 2), 'utf8');
  } catch (e) {
    console.error('[Moderation] Save error:', e.message);
  }
}

function pruneAndFormatModeration(mdb) {
  const now = Date.now();
  let changed = false;
  const outBanned = [];
  const outMuted = [];
  Object.keys(mdb.banned).forEach(k => {
    const rec = mdb.banned[k];
    if (!rec || (rec.expiresAt && now >= rec.expiresAt)) {
      delete mdb.banned[k];
      changed = true;
    } else {
      outBanned.push({ ...rec, remainingMs: rec.expiresAt ? Math.max(0, rec.expiresAt - now) : null });
    }
  });
  Object.keys(mdb.muted).forEach(k => {
    const rec = mdb.muted[k];
    if (!rec || (rec.expiresAt && now >= rec.expiresAt)) {
      delete mdb.muted[k];
      changed = true;
    } else {
      outMuted.push({ ...rec, remainingMs: rec.expiresAt ? Math.max(0, rec.expiresAt - now) : null });
    }
  });
  if (changed) saveModerationDb(mdb);
  outBanned.sort((a, b) => (b.at || 0) - (a.at || 0));
  outMuted.sort((a, b) => (b.at || 0) - (a.at || 0));
  return { banned: outBanned, muted: outMuted };
}

async function handleStaffModerationApi(req, res) {
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-zyvora-token, x-zyvora-staff-code, x-evidence-duration, x-evidence-name');
  if (req.method === 'OPTIONS') return sendJson(res, 200, { ok: true });
  const mdb = loadModerationDb();
  if (req.method === 'GET') {
    const authGet = await verifyAuthorizedStaffHttp(req, null);
    if (!authGet.ok) return sendJson(res, 403, { ok: false, error: authGet.error });
    const data = pruneAndFormatModeration(mdb);
    return sendJson(res, 200, { ok: true, ...data });
  }
  if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Desteklenmeyen metod.' });
  let body;
  try { body = await readJsonBody(req); }
  catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz istek.' }); }
  const authPost = await verifyAuthorizedStaffHttp(req, body);
  if (!authPost.ok) return sendJson(res, 403, { ok: false, error: authPost.error });

  const action = String(body.action || '').trim();
  const targetId = String(body.targetId || '').trim().toUpperCase();
  const targetName = String(body.targetName || ('Oyuncu #' + targetId)).trim().slice(0, 30);
  const byName = String(body.byName || 'Yetkili').trim().slice(0, 30);
  const reason = String(body.reason || '').trim().slice(0, 120);
  const expiresAt = body.expiresAt ? Number(body.expiresAt) : null;

  if (!targetId) return sendJson(res, 400, { ok: false, error: 'Hedef ID gerekli.' });

  if (action === 'ban') {
    mdb.banned[targetId] = { targetId, targetName, reason, expiresAt, byName, at: Date.now() };
    saveModerationDb(mdb);
  } else if (action === 'unban') {
    delete mdb.banned[targetId];
    saveModerationDb(mdb);
  } else if (action === 'mute') {
    mdb.muted[targetId] = { targetId, targetName, reason, expiresAt, byName, at: Date.now() };
    saveModerationDb(mdb);
  } else if (action === 'unmute') {
    delete mdb.muted[targetId];
    saveModerationDb(mdb);
  }
  const data = pruneAndFormatModeration(mdb);
  return sendJson(res, 200, { ok: true, ...data });
}

function cleanEnvVal(v) {
  return String(v || '').trim().replace(/^["']+|["']+$/g, '').trim();
}

function getLiveKitConfig() {
  let url = cleanEnvVal(
    process.env.LIVEKIT_URL ||
    process.env.LIVEKIT_WS_URL ||
    process.env.LIVEKIT_HOST ||
    process.env.LIVEKIT_SERVER_URL ||
    process.env.NEXT_PUBLIC_LIVEKIT_URL ||
    process.env.VITE_LIVEKIT_URL ||
    ''
  ).replace(/\/+$/, '');
  if (/^https:\/\//i.test(url)) url = url.replace(/^https:\/\//i, 'wss://');
  else if (/^http:\/\//i.test(url)) url = url.replace(/^http:\/\//i, 'ws://');
  else if (url && !/^wss?:\/\//i.test(url)) url = 'wss://' + url;
  const apiKey = cleanEnvVal(process.env.LIVEKIT_API_KEY || process.env.LIVEKIT_KEY || '');
  const apiSecret = cleanEnvVal(process.env.LIVEKIT_API_SECRET || process.env.LIVEKIT_SECRET || '');
  const missing = [];
  if (!url) missing.push('LIVEKIT_URL');
  if (!apiKey) missing.push('LIVEKIT_API_KEY');
  if (!apiSecret) missing.push('LIVEKIT_API_SECRET');
  let host = '';
  try { if (url) host = new URL(url).host; } catch {}
  return { enabled: missing.length === 0, url, apiKey, apiSecret, missing, host };
}

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function createLiveKitJwt(apiKey, apiSecret, identity, name, roomName, canPublish = true) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'HS256', typ: 'JWT' };
  const payload = {
    iss: apiKey,
    sub: String(identity || 'user_' + now),
    name: String(name || 'Oyuncu'),
    nbf: now - 10,
    exp: now + 6 * 3600,
    jti: crypto.randomBytes(12).toString('hex'),
    video: {
      roomJoin: true,
      room: String(roomName || 'AZER-101'),
      canPublish: !!canPublish,
      canSubscribe: true,
      canPublishData: true
    }
  };
  const headB64 = base64UrlEncode(JSON.stringify(header));
  const bodyB64 = base64UrlEncode(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', apiSecret).update(`${headB64}.${bodyB64}`).digest();
  return `${headB64}.${bodyB64}.${base64UrlEncode(sig)}`;
}

async function handleLiveKitTokenApi(req, res) {
  if (req.method === 'OPTIONS') return sendJson(res, 200, { ok: true });
  if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Sadece POST desteklenir.' });
  const lk = getLiveKitConfig();
  if (!lk.enabled) {
    return sendJson(res, 200, { ok: true, enabled: false, reason: 'missing_env', missing: lk.missing || [] });
  }
  let body;
  try { body = await readJsonBody(req); }
  catch { return sendJson(res, 400, { ok: false, error: 'Geçersiz istek.' }); }

  const _rlLk = checkHttpRateLimit(req, 'livekit_token', 35, 5 * 60 * 1000);
  if (!_rlLk.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla ses bağlantısı isteği. Biraz bekleyin.' });
  const roomName = String(body.room || 'AZER-101').trim().toUpperCase().slice(0, 40);
  const sessionToken = String(body.token || '').trim();
  if (!sessionToken) return sendJson(res, 401, { ok: false, error: 'HD ses için oturum girişi gerekli.' });
  const _lkAuthUser = await storeGetUserByToken(sessionToken).catch(() => null);
  if (!_lkAuthUser || !_lkAuthUser.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum. Lütfen yeniden giriş yapın.' });
  const canPublish = body.canPublish !== false;
  let identity = String(body.playerId || '').trim();
  let displayName = String(body.playerName || 'Oyuncu').trim().slice(0, 30);

  if (sessionToken) {
    try {
      const user = await storeGetUserByToken(sessionToken);
      if (user && user.profile) {
        const emailTag = user.email ? crypto.createHash('sha1').update(String(user.email).toLowerCase()).digest('hex').slice(0, 6) : '';
        identity = (user.profile.id || identity) + (emailTag ? ('_' + emailTag) : '');
        displayName = user.profile.name || displayName;
      }
    } catch {}
  }
  if (!identity) identity = 'AZ-' + Math.floor(10000 + Math.random() * 89999);
  const jwt = createLiveKitJwt(lk.apiKey, lk.apiSecret, identity, displayName, roomName, canPublish);
  return sendJson(res, 200, { ok: true, enabled: true, url: lk.url, token: jwt, room: roomName });
}

const GMAIL_LOG_HEADER =
  '====================================================================================\n' +
  '  ZYVORA PLAY — GMAIL KAYIT VE GIRIS KAYITLARI (TARIH | SAAT | ISLEM | GMAIL | OYUNCU)\n' +
  '====================================================================================\n';

// One-time clean reset of ALL previously saved accounts for v41 Gmail-only start
try {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, '{}', 'utf8');
  if (!fs.existsSync(LOGIN_LOGS_JSON)) fs.writeFileSync(LOGIN_LOGS_JSON, '[]', 'utf8');
  if (!fs.existsSync(GMAIL_LOGS_TXT)) fs.writeFileSync(GMAIL_LOGS_TXT, GMAIL_LOG_HEADER, 'utf8');
  if (!fs.existsSync(WIPE_MARKER_FILE)) fs.writeFileSync(WIPE_MARKER_FILE, SERVER_WIPE_EPOCH, 'utf8');
} catch (e) {
  console.error('[Auth] Clean wipe check error:', e.message);
}

// ============================================================
//  GMAIL ACCOUNT AUTH + 6-DIGIT CODE VERIFICATION + LOGIN LOGS
// ============================================================
const pendingRegistrations = new Map(); // emailLower -> { email, passwordHash, profile, code, expiresAt, attempts, sentAt }
const pendingPasswordResets = new Map(); // emailLower -> { email, code, resetToken, verified, expiresAt, attempts, sentAt }

function loadUsersDb() {
  try {
    if (!fs.existsSync(USERS_FILE)) return {};
    const parsed = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    return (parsed && typeof parsed === 'object') ? parsed : {};
  } catch {
    return {};
  }
}

function saveUsersDb(db) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = USERS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
    fs.renameSync(tmp, USERS_FILE);
  } catch (e) {
    console.error('[Auth] Save error:', e.message);
  }
}

function loadLoginLogs() {
  try {
    if (!fs.existsSync(LOGIN_LOGS_JSON)) return [];
    const parsed = JSON.parse(fs.readFileSync(LOGIN_LOGS_JSON, 'utf8'));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function formatDateParts(ts = Date.now()) {
  const d = new Date(ts);
  const pad = (n) => String(n).padStart(2, '0');
  const date = `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}`;
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return { date, time, iso: d.toISOString() };
}

function appendGmailLoginLog(action, email, profile) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const dt = formatDateParts(Date.now());
    const entry = {
      date: dt.date,
      time: dt.time,
      iso: dt.iso,
      action,
      email,
      playerName: (profile && profile.name) || 'Oyuncu',
      playerId: (profile && profile.id) || ''
    };
    const logs = loadLoginLogs();
    logs.unshift(entry);
    fs.writeFileSync(LOGIN_LOGS_JSON, JSON.stringify(logs.slice(0, 2000), null, 2), 'utf8');
    if (!fs.existsSync(GMAIL_LOGS_TXT)) {
      fs.writeFileSync(GMAIL_LOGS_TXT, GMAIL_LOG_HEADER, 'utf8');
    }
    const line = `[${dt.date} | ${dt.time}] ${action.padEnd(7, ' ')} | ${email} | ${entry.playerName} (${entry.playerId})\n`;
    fs.appendFileSync(GMAIL_LOGS_TXT, line, 'utf8');
  } catch (e) {
    console.error('[Auth] Log write error:', e.message);
  }
}

function getGmailSmtpCredentials() {
  let user = String(process.env.GMAIL_USER || '').trim();
  let pass = String(process.env.GMAIL_APP_PASSWORD || '').replace(/\s+/g, '');
  if (!user || !pass) {
    try {
      if (fs.existsSync(GMAIL_CONFIG_FILE)) {
        const cfg = JSON.parse(fs.readFileSync(GMAIL_CONFIG_FILE, 'utf8'));
        if (!user && cfg.gmailUser) user = String(cfg.gmailUser).trim();
        if (!pass && cfg.gmailAppPassword) pass = String(cfg.gmailAppPassword).replace(/\s+/g, '');
      }
    } catch {}
  }
  return { user, pass };
}

// V235: Mail diagnostics (safe metadata only — never exposes secrets/URLs)
const mailDiag = {
  lastProvider: '',
  lastError: '',
  lastOkAt: 0,
  lastAttemptAt: 0
};

function wrapBase64Lines(b64) {
  return String(b64 || '').replace(/.{1,76}/g, '$&\r\n').replace(/\r\n$/, '');
}

function buildMimeEmail(fromUser, toEmail, subject, htmlBody, plainBody) {
  const b64Subject = '=?UTF-8?B?' + Buffer.from(subject, 'utf8').toString('base64') + '?=';
  const boundary = 'zyvora_' + crypto.randomBytes(12).toString('hex');
  const msgId = `<${crypto.randomBytes(12).toString('hex')}.${Date.now()}@zyvoraplay.com>`;
  const plain = plainBody || String(htmlBody || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  const b64Plain = wrapBase64Lines(Buffer.from(plain, 'utf8').toString('base64'));
  const b64Html = wrapBase64Lines(Buffer.from(htmlBody, 'utf8').toString('base64'));
  return (
    `Date: ${new Date().toUTCString()}\r\n` +
    `Message-ID: ${msgId}\r\n` +
    `From: "Zyvora Play" <${fromUser}>\r\n` +
    `Reply-To: <${fromUser}>\r\n` +
    `To: <${toEmail}>\r\n` +
    `Subject: ${b64Subject}\r\n` +
    `MIME-Version: 1.0\r\n` +
    `Content-Type: multipart/alternative; boundary="${boundary}"\r\n\r\n` +
    `--${boundary}\r\n` +
    `Content-Type: text/plain; charset=UTF-8\r\n` +
    `Content-Transfer-Encoding: base64\r\n\r\n` +
    `${b64Plain}\r\n` +
    `--${boundary}\r\n` +
    `Content-Type: text/html; charset=UTF-8\r\n` +
    `Content-Transfer-Encoding: base64\r\n\r\n` +
    `${b64Html}\r\n` +
    `--${boundary}--\r\n.\r\n`
  );
}

// Zero-dependency RFC 5321/5322 TLS SMTP sender for smtp.gmail.com:465
function sendGmailSmtpRaw(fromUser, appPass, toEmail, subject, htmlBody, plainBody) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host: 'smtp.gmail.com', port: 465, servername: 'smtp.gmail.com', timeout: 15000 });
    sock.setTimeout(15000);
    let buf = '';
    let step = 0;
    let done = false;
    let acceptedAfterData = false;
    const finish = (err) => {
      if (done) return;
      done = true;
      try { sock.end(); } catch {}
      try { sock.destroy(); } catch {}
      if (err) reject(err); else resolve(true);
    };
    sock.setEncoding('utf8');
    sock.on('timeout', () => finish(new Error('SMTP_465_TIMEOUT')));
    sock.on('error', (err) => finish(acceptedAfterData ? null : err));
    sock.on('close', () => {
      if (!done) finish(acceptedAfterData ? null : new Error('SMTP_465_CLOSED_EARLY'));
    });

    const rawMsg = buildMimeEmail(fromUser, toEmail, subject, htmlBody, plainBody);
    const commands = [
      () => `EHLO zyvoraplay.com\r\n`,
      () => `AUTH LOGIN\r\n`,
      () => Buffer.from(fromUser, 'utf8').toString('base64') + '\r\n',
      () => Buffer.from(appPass, 'utf8').toString('base64') + '\r\n',
      () => `MAIL FROM:<${fromUser}>\r\n`,
      () => `RCPT TO:<${toEmail}>\r\n`,
      () => `DATA\r\n`,
      () => rawMsg,
      () => `QUIT\r\n`
    ];

    sock.on('data', (chunk) => {
      buf += chunk;
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() || '';
      for (const line of lines) {
        if (!line || /^\d{3}-/.test(line)) continue;
        const code = parseInt(line.slice(0, 3), 10);
        if (Number.isNaN(code) || code >= 400) {
          return finish(new Error(`SMTP_465_ERROR_${code}: ${line}`));
        }
        if (step === 8 && code >= 200 && code < 300) {
          acceptedAfterData = true;
        }
        if (step < commands.length) {
          const cmd = commands[step++]();
          sock.write(cmd);
        } else {
          return finish(null);
        }
      }
    });
  });
}

// Zero-dependency RFC 5321/5322 STARTTLS SMTP sender for smtp.gmail.com:587 (fallback when port 465 is blocked)
function sendGmailSmtpStartTls(fromUser, appPass, toEmail, subject, htmlBody, plainBody) {
  return new Promise((resolve, reject) => {
    const rawSock = net.connect({ host: 'smtp.gmail.com', port: 587 });
    rawSock.setTimeout(15000);
    let activeSock = rawSock;
    let buf = '';
    let stage = 'greeting'; // greeting -> ehlo1 -> starttls -> ehlo2 -> auth
    let authStep = 0;
    let done = false;
    let acceptedAfterData = false;
    const finish = (err) => {
      if (done) return;
      done = true;
      try { activeSock.end(); } catch {}
      try { activeSock.destroy(); } catch {}
      try { rawSock.destroy(); } catch {}
      if (err) reject(err); else resolve(true);
    };

    const rawMsg = buildMimeEmail(fromUser, toEmail, subject, htmlBody, plainBody);
    const authCommands = [
      () => `AUTH LOGIN\r\n`,
      () => Buffer.from(fromUser, 'utf8').toString('base64') + '\r\n',
      () => Buffer.from(appPass, 'utf8').toString('base64') + '\r\n',
      () => `MAIL FROM:<${fromUser}>\r\n`,
      () => `RCPT TO:<${toEmail}>\r\n`,
      () => `DATA\r\n`,
      () => rawMsg,
      () => `QUIT\r\n`
    ];

    const onData = (chunk) => {
      buf += chunk;
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() || '';
      for (const line of lines) {
        if (!line || /^\d{3}-/.test(line)) continue;
        const code = parseInt(line.slice(0, 3), 10);
        if (Number.isNaN(code) || code >= 400) {
          return finish(new Error(`SMTP_587_ERROR_${code}: ${line}`));
        }
        if (stage === 'greeting') {
          stage = 'ehlo1';
          activeSock.write('EHLO zyvoraplay.com\r\n');
        } else if (stage === 'ehlo1') {
          stage = 'starttls';
          activeSock.write('STARTTLS\r\n');
        } else if (stage === 'starttls') {
          stage = 'ehlo2';
          rawSock.removeAllListeners('data');
          const tlsSock = tls.connect({ socket: rawSock, servername: 'smtp.gmail.com' }, () => {
            tlsSock.write('EHLO zyvoraplay.com\r\n');
          });
          tlsSock.setTimeout(15000);
          tlsSock.setEncoding('utf8');
          tlsSock.on('timeout', () => finish(new Error('SMTP_587_TLS_TIMEOUT')));
          tlsSock.on('error', (err) => finish(acceptedAfterData ? null : err));
          tlsSock.on('close', () => { if (!done) finish(acceptedAfterData ? null : new Error('SMTP_587_CLOSED_EARLY')); });
          tlsSock.on('data', onData);
          activeSock = tlsSock;
          buf = '';
          return;
        } else if (stage === 'ehlo2') {
          stage = 'auth';
          activeSock.write(authCommands[authStep++]());
        } else if (stage === 'auth') {
          if (authStep === 7 && code >= 200 && code < 300) acceptedAfterData = true;
          if (authStep < authCommands.length) {
            activeSock.write(authCommands[authStep++]());
          } else {
            return finish(null);
          }
        }
      }
    };

    rawSock.setEncoding('utf8');
    rawSock.on('timeout', () => finish(new Error('SMTP_587_TIMEOUT')));
    rawSock.on('error', (err) => finish(acceptedAfterData ? null : err));
    rawSock.on('data', onData);
  });
}

async function sendGmailSmtpWithFallback(fromUser, appPass, toEmail, subject, htmlBody, plainBody) {
  try {
    await sendGmailSmtpRaw(fromUser, appPass, toEmail, subject, htmlBody, plainBody);
    mailDiag.lastProvider = 'gmail_smtp_465';
    mailDiag.lastError = '';
    mailDiag.lastOkAt = Date.now();
    return 'gmail_smtp_465';
  } catch (err465) {
    console.warn('[Auth] Gmail SMTP 465 basarisiz, 587 STARTTLS deneniyor:', err465.message);
    try {
      await sendGmailSmtpStartTls(fromUser, appPass, toEmail, subject, htmlBody, plainBody);
      mailDiag.lastProvider = 'gmail_smtp_587';
      mailDiag.lastError = '';
      mailDiag.lastOkAt = Date.now();
      return 'gmail_smtp_587';
    } catch (err587) {
      mailDiag.lastError = `465: ${err465.message} | 587: ${err587.message}`;
      throw new Error(`465(${err465.message}) / 587(${err587.message})`);
    }
  }
}

async function deliverVerificationCode(toEmail, code, playerName) {
  mailDiag.lastAttemptAt = Date.now();
  const { user, pass } = getGmailSmtpCredentials();
  if (!user || !pass) {
    return {
      ok: false,
      error: 'Gmail gönderici ayarı henüz yapılmamış! Sunucuda GMAIL_USER ve GMAIL_APP_PASSWORD tanımlı olmalıdır.'
    };
  }
  try {
    const plainBody = `Merhaba ${String(playerName || 'Oyuncu')}, Zyvora Play hesap doğrulama kodun: ${code}. Bu kod 5 dakika geçerlidir.`;
    const htmlBody = `
      <div style="font-family:'Segoe UI',Arial,sans-serif;max-width:500px;margin:0 auto;background:linear-gradient(160deg,#12092b 0%,#080416 100%);color:#ffffff;padding:28px;border-radius:20px;border:2px solid #a855f7;box-shadow:0 12px 40px rgba(0,0,0,0.6);">
        <div style="text-align:center;margin-bottom:18px;">
          <div style="display:inline-block;width:54px;height:54px;line-height:54px;border-radius:16px;background:linear-gradient(135deg,#a855f7 0%,#ec4899 55%,#f59e0b 100%);color:#ffffff;font-size:28px;font-weight:900;text-align:center;letter-spacing:1px;">Z</div>
          <h1 style="margin:10px 0 2px;font-size:24px;font-weight:900;letter-spacing:0.5px;color:#ffffff;">Zyvora <span style="color:#fbbf24;">Play</span></h1>
          <p style="margin:0;font-size:12px;color:#c4b5fd;font-weight:600;">Resmi Gmail Hesap Doğrulama</p>
        </div>
        <p style="margin:0 0 16px;color:#e2e8f0;font-size:14px;line-height:1.5;">Merhaba <strong>${String(playerName || 'Oyuncu').replace(/</g, '&lt;')}</strong>,<br/><strong>Zyvora Play</strong> hesabını güvenle açmak için 6 haneli doğrulama kodun aşağıdadır:</p>
        <div style="background:#1b0f3e;border:2px solid #fbbf24;border-radius:14px;padding:18px;text-align:center;font-size:36px;font-weight:900;letter-spacing:10px;color:#fde047;">${code}</div>
        <p style="margin:18px 0 0;color:#94a3b8;font-size:12px;text-align:center;">Bu kod <strong>5 dakika</strong> boyunca geçerlidir. Bu işlemi sen yapmadıysan bu e-postayı yok sayabilirsin.</p>
        <div style="margin-top:20px;padding-top:12px;border-top:1px solid rgba(168,85,247,0.3);text-align:center;font-size:11px;color:#a78bfa;font-weight:700;">✦ Zyvora Play • Online Uzun Nərd, Domino &amp; Sesli Odalar ✦</div>
      </div>`;
    const via = await sendGmailSmtpWithFallback(user, pass, toEmail, `Zyvora Play Doğrulama Kodu: ${code}`, htmlBody, plainBody);
    console.log(`[Auth] 6 haneli dogrulama kodu gercek Gmail (${via}) ile gonderildi -> ${toEmail}`);
    return {
      ok: true,
      delivery: via,
      message: `✅ 6 haneli doğrulama kodu ${toEmail} Gmail gelen kutuna gönderildi! (Görmezsen Spam/Gereksiz klasörünü de kontrol et.)`
    };
  } catch (e) {
    console.error('[Auth] Gmail SMTP gonderim hatasi:', e.message);
    const isAuthErr = /535|534|AUTH/i.test(String(e.message || ''));
    return {
      ok: false,
      error: isAuthErr
        ? 'Gmail Uygulama Şifresi kabul edilmedi! Google Hesabı > Güvenlik > Uygulama Şifreleri bölümünden aldığın 16 haneli şifreyi GMAIL_APP_PASSWORD olarak kaydet.'
        : `Gmail e-postası gönderilemedi (${e.message}).`
    };
  }
}

async function deliverPasswordResetCode(toEmail, code, playerName) {
  mailDiag.lastAttemptAt = Date.now();
  const { user, pass } = getGmailSmtpCredentials();
  if (!user || !pass) {
    return {
      ok: false,
      error: 'Gmail gönderici ayarı henüz yapılmamış! Sunucuda GMAIL_USER ve GMAIL_APP_PASSWORD tanımlı olmalıdır.'
    };
  }
  try {
    const plainBody = `Merhaba ${String(playerName || 'Oyuncu')}, Zyvora Play şifre sıfırlama kodun: ${code}. Bu kod 10 dakika geçerlidir.`;
    const htmlBody = `
      <div style="font-family:'Segoe UI',Arial,sans-serif;max-width:500px;margin:0 auto;background:linear-gradient(160deg,#12092b 0%,#080416 100%);color:#ffffff;padding:28px;border-radius:20px;border:2px solid #f59e0b;box-shadow:0 12px 40px rgba(0,0,0,0.6);">
        <div style="text-align:center;margin-bottom:18px;">
          <div style="display:inline-block;width:54px;height:54px;line-height:54px;border-radius:16px;background:linear-gradient(135deg,#f59e0b 0%,#ec4899 55%,#a855f7 100%);color:#ffffff;font-size:28px;font-weight:900;text-align:center;">Z</div>
          <h1 style="margin:10px 0 2px;font-size:24px;font-weight:900;color:#ffffff;">Zyvora <span style="color:#fbbf24;">Play</span></h1>
          <p style="margin:0;font-size:12px;color:#fcd34d;font-weight:700;">Şifre Sıfırlama Doğrulama Kodu</p>
        </div>
        <p style="margin:0 0 16px;color:#e2e8f0;font-size:14px;line-height:1.5;">Merhaba <strong>${String(playerName || 'Oyuncu').replace(/</g, '&lt;')}</strong>,<br/><strong>Zyvora Play</strong> hesabının şifresini sıfırlamak için 6 haneli doğrulama kodun aşağıdadır:</p>
        <div style="background:#1b0f3e;border:2px solid #fbbf24;border-radius:14px;padding:18px;text-align:center;font-size:36px;font-weight:900;letter-spacing:10px;color:#fde047;">${code}</div>
        <p style="margin:18px 0 0;color:#94a3b8;font-size:12px;text-align:center;">Bu kod <strong>10 dakika</strong> boyunca geçerlidir. Şifre sıfırlama talebini sen yapmadıysan bu e-postayı dikkate alma.</p>
        <div style="margin-top:20px;padding-top:12px;border-top:1px solid rgba(245,158,11,0.3);text-align:center;font-size:11px;color:#fcd34d;font-weight:700;">✦ Zyvora Play • Güvenli Hesap Kurtarma ✦</div>
      </div>`;
    const via = await sendGmailSmtpWithFallback(user, pass, toEmail, `Zyvora Play Şifre Sıfırlama Kodu: ${code}`, htmlBody, plainBody);
    console.log(`[Auth] Sifre sifirlama kodu (${via}) gonderildi -> ${toEmail}`);
    return {
      ok: true,
      delivery: via,
      message: `✅ 6 haneli şifre sıfırlama kodu ${toEmail} Gmail gelen kutuna gönderildi! (Spam/Gereksiz klasörünü de kontrol edebilirsin.)`
    };
  } catch (e) {
    console.error('[Auth] Sifre sifirlama mail hatasi:', e.message);
    return {
      ok: false,
      error: `Gmail e-postası gönderilemedi (${e.message}). Lütfen biraz sonra tekrar dene.`
    };
  }
}

async function sendViaHttpsEmailProviders(toEmail, toName, subject, htmlContent) {
  mailDiag.lastAttemptAt = Date.now();
  const plainText = String(htmlContent || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  const httpsErrors = [];

  // 1) Google Apps Script Web App Webhook (100% FREE, sends directly from your Gmail over HTTPS 443 — never blocked on Railway!)
  const webhookUrl = String(process.env.GMAIL_WEBHOOK_URL || '').trim();
  if (webhookUrl && /^https:\/\//i.test(webhookUrl)) {
    const payload = JSON.stringify({
      secret: String(process.env.GMAIL_WEBHOOK_SECRET || 'zyvora_mail_2026'),
      to: toEmail,
      subject,
      html: htmlContent,
      plain: plainText
    });
    for (const ctype of ['application/json', 'text/plain;charset=utf-8']) {
      try {
        const wResp = await fetch(webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': ctype, 'Accept': 'application/json, text/plain, */*' },
          redirect: 'follow',
          signal: AbortSignal.timeout(15000),
          body: payload
        });
        const finalUrl = String(wResp.url || '');
        const wTxt = await wResp.text();
        if (/accounts\.google\.com/i.test(finalUrl) || /ServiceLogin/i.test(wTxt)) {
          const msg = 'GMAIL_WEBHOOK_URL izin hatasi (Apps Script "Herkes/Anyone" olarak yayinlanmamis)';
          console.warn('[Auth]', msg);
          httpsErrors.push(msg);
          break;
        }
        if (wResp.ok && (/"ok"\s*:\s*true/i.test(wTxt) || /\bSENT\b/i.test(wTxt) || /"status"\s*:\s*"ok"/i.test(wTxt))) {
          mailDiag.lastProvider = 'gmail_webhook';
          mailDiag.lastError = '';
          mailDiag.lastOkAt = Date.now();
          console.log(`[Auth] Gmail Apps Script HTTPS ile gercek mail gonderildi -> ${toEmail}`);
          return { ok: true, delivery: 'gmail_webhook', message: `✅ 6 haneli doğrulama kodu ${toEmail} Gmail gelen kutuna gönderildi!` };
        }
        const snippet = wTxt.replace(/\s+/g, ' ').slice(0, 140);
        console.warn(`[Auth] GMAIL_WEBHOOK_URL (${ctype}) yaniti:`, wResp.status, snippet);
        httpsErrors.push(`Webhook HTTP ${wResp.status}: ${snippet}`);
      } catch (e) {
        console.warn(`[Auth] GMAIL_WEBHOOK_URL (${ctype}) hatasi:`, e.message);
        httpsErrors.push(`Webhook err: ${e.message}`);
      }
    }
  }
  // 2) Brevo HTTPS API (port 443)
  const brevoKey = String(process.env.BREVO_API_KEY || '').trim();
  const brevoSender = String(process.env.BREVO_SENDER_EMAIL || getGmailSmtpCredentials().user || '').trim();
  if (brevoKey && brevoSender) {
    try {
      const bResp = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: { 'api-key': brevoKey, 'Content-Type': 'application/json' },
        signal: AbortSignal.timeout(15000),
        body: JSON.stringify({
          sender: { name: 'Zyvora Play', email: brevoSender },
          to: [{ email: toEmail, name: toName || 'Oyuncu' }],
          subject,
          htmlContent,
          textContent: plainText
        })
      });
      if (bResp.ok) {
        mailDiag.lastProvider = 'brevo_https';
        mailDiag.lastError = '';
        mailDiag.lastOkAt = Date.now();
        console.log(`[Auth] Brevo HTTPS ile gercek mail gonderildi -> ${toEmail}`);
        return { ok: true, delivery: 'brevo_https', message: `✅ 6 haneli doğrulama kodu ${toEmail} Gmail gelen kutuna gönderildi!` };
      }
      const bTxt = (await bResp.text()).slice(0, 180);
      console.warn('[Auth] Brevo HTTPS yaniti:', bResp.status, bTxt);
      httpsErrors.push(`Brevo HTTP ${bResp.status}: ${bTxt}`);
    } catch (e) {
      console.warn('[Auth] Brevo HTTPS hatasi:', e.message);
      httpsErrors.push(`Brevo err: ${e.message}`);
    }
  }
  // 3) Resend HTTPS API (port 443)
  const resendKey = String(process.env.RESEND_API_KEY || '').trim();
  const resendFrom = String(process.env.RESEND_FROM || 'Zyvora Play <onboarding@resend.dev>').trim();
  if (resendKey) {
    try {
      const rResp = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${resendKey}`, 'Content-Type': 'application/json' },
        signal: AbortSignal.timeout(15000),
        body: JSON.stringify({ from: resendFrom, to: [toEmail], subject, html: htmlContent, text: plainText })
      });
      if (rResp.ok) {
        mailDiag.lastProvider = 'resend_https';
        mailDiag.lastError = '';
        mailDiag.lastOkAt = Date.now();
        console.log(`[Auth] Resend HTTPS ile gercek mail gonderildi -> ${toEmail}`);
        return { ok: true, delivery: 'resend_https', message: `✅ 6 haneli doğrulama kodu ${toEmail} Gmail gelen kutuna gönderildi!` };
      }
      const rTxt = (await rResp.text()).slice(0, 180);
      console.warn('[Auth] Resend HTTPS yaniti:', rResp.status, rTxt);
      httpsErrors.push(`Resend HTTP ${rResp.status}: ${rTxt}`);
    } catch (e) {
      console.warn('[Auth] Resend HTTPS hatasi:', e.message);
      httpsErrors.push(`Resend err: ${e.message}`);
    }
  }
  if (httpsErrors.length) {
    mailDiag.lastError = httpsErrors.join(' | ').slice(0, 300);
  }
  return null;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  try {
    const [salt, origHex] = String(stored || '').split(':');
    if (!salt || !origHex) return false;
    const derived = crypto.scryptSync(String(password), salt, 64);
    const orig = Buffer.from(origHex, 'hex');
    if (derived.length !== orig.length) return false;
    return crypto.timingSafeEqual(derived, orig);
  } catch {
    return false;
  }
}

function generateSessionToken() {
  return crypto.randomBytes(32).toString('hex');
}

function isValidGmail(email) {
  return /^[a-zA-Z0-9._%+\-]+@gmail\.com$/i.test(String(email || '').trim());
}

function readJsonBody(req, maxBytes = 12 * 1024 * 1024) {
  if (req && req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0) {
    return Promise.resolve(req.body);
  }
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('BODY_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8').trim();
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload) {
  res.statusCode = statusCode;
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(payload));
}

const VIP_DURATION_MS = 30 * 24 * 60 * 60 * 1000;
const NEW_PLAYER_STARTING_GOLD = 1000;


const DAILY_STREAK_REWARDS = [
  { day: 1, gold: 500,  diamonds: 0,   vipLevel: 0, vipHours: 0,  label: '500 Altın' },
  { day: 2, gold: 1000, diamonds: 0,   vipLevel: 0, vipHours: 0,  label: '1.000 Altın' },
  { day: 3, gold: 1500, diamonds: 0,   vipLevel: 0, vipHours: 0,  label: '1.500 Altın' },
  { day: 4, gold: 2500, diamonds: 0,   vipLevel: 0, vipHours: 0,  label: '2.500 Altın' },
  { day: 5, gold: 3500, diamonds: 0,   vipLevel: 0, vipHours: 0,  label: '3.500 Altın' },
  { day: 6, gold: 5000, diamonds: 0,   vipLevel: 0, vipHours: 0,  label: '5.000 Altın' },
  { day: 7, gold: 0,    diamonds: 100, vipLevel: 3, vipHours: 24, label: '1 Günlük VIP 3 + 100 Elmas' }
];
const REFERRAL_REWARD_GOLD = 10000;
const REFERRAL_VOICE_TARGET_SEC = 3600;
const REFERRAL_GAMES_TARGET = 5;
const VALID_REFERRAL_GAMES = new Set(['uzun_nard', 'domino_101', 'domino_365', 'mafia', 'uno', 'dama']);

function getGmt3DateKeys() {
  const now = new Date(Date.now() + 3 * 3600 * 1000);
  const yest = new Date(now.getTime() - 24 * 3600 * 1000);
  const fmt = (d) => `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')}`;
  // ISO weekday: Monday = 1 ... Sunday = 7
  const jsDay = now.getUTCDay();
  const dayOfWeek = jsDay === 0 ? 7 : jsDay;
  const monday = new Date(now.getTime() - (dayOfWeek - 1) * 24 * 3600 * 1000);
  return { todayKey: fmt(now), yesterdayKey: fmt(yest), weekKey: fmt(monday), dayOfWeek };
}

function generateDeterministicRefCode(seedStr) {
  const h = crypto.createHash('sha256').update('ZYVORA_REF_' + String(seedStr || Math.random())).digest('hex').toUpperCase();
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let out = 'ZYV';
  for (let i = 0; i < 5; i++) {
    const byteVal = parseInt(h.slice(i * 2, i * 2 + 2), 16);
    out += alphabet[byteVal % alphabet.length];
  }
  return out;
}


// =========================================================
// V151 CP (Eş) & Yakın Dost Sistemi — Server-Authoritative
// =========================================================
const BOND_COST_CP = 100000;
const BOND_COST_FRIEND = 50000;
const BOND_MAX_FRIENDS = 3;
const BOND_XP_PER_LEVEL = 10000;
const BOND_MAX_LEVEL = 50;
const BOND_FRAME_TIERS = [1, 10, 20, 30, 40, 50];
function getBondFrameTierForLevel(levelRaw) {
  const lv = Math.max(1, Math.min(BOND_MAX_LEVEL, Math.floor(Number(levelRaw) || 1)));
  if (lv >= 50) return 50;
  if (lv >= 40) return 40;
  if (lv >= 30) return 30;
  if (lv >= 20) return 20;
  if (lv >= 10) return 10;
  return 1;
}
function getUnlockedBondFrameTiers(levelRaw) {
  const lv = Math.max(0, Math.min(BOND_MAX_LEVEL, Math.floor(Number(levelRaw) || 0)));
  if (lv <= 0) return [];
  return BOND_FRAME_TIERS.filter(t => lv >= t);
}
const BOND_GIFT_XP_RATIO = 0.30;
const BOND_HOUR_XP = 20;

function calcBondLevelInfo(xpRaw) {
  const xp = Math.max(0, Math.floor(Number(xpRaw) || 0));
  const level = Math.min(BOND_MAX_LEVEL, 1 + Math.floor(xp / BOND_XP_PER_LEVEL));
  const inLevel = level >= BOND_MAX_LEVEL ? BOND_XP_PER_LEVEL : (xp % BOND_XP_PER_LEVEL);
  const pct = level >= BOND_MAX_LEVEL ? 100 : Math.min(100, Math.round((inLevel / BOND_XP_PER_LEVEL) * 100));
  return { xp, level, inLevel, nextXp: BOND_XP_PER_LEVEL, pct };
}

function sanitizeBondEntry(b) {
  if (!b || typeof b !== 'object' || !b.partnerId) return null;
  const voiceSeconds = Math.max(0, Math.floor(Number(b.voiceSeconds) || 0));
  const gameSeconds = Math.max(0, Math.floor(Number(b.gameSeconds) || 0));
  return {
    partnerId: String(b.partnerId).trim().toUpperCase(),
    partnerName: String(b.partnerName || 'Oyuncu').slice(0, 40),
    partnerAvatar: String(b.partnerAvatar || '🎮').slice(0, 12),
    partnerPhoto: (typeof b.partnerPhoto === 'string' && b.partnerPhoto.trim()) ? b.partnerPhoto.slice(0, 350000) : '',
    xp: Math.max(0, Math.floor(Number(b.xp) || 0)),
    createdAt: Number(b.createdAt) || Date.now(),
    voiceSeconds,
    gameSeconds,
    voiceHoursPaid: Math.max(0, Math.floor(Number(b.voiceHoursPaid != null ? b.voiceHoursPaid : Math.floor(voiceSeconds / 3600)) || 0)),
    gameHoursPaid: Math.max(0, Math.floor(Number(b.gameHoursPaid != null ? b.gameHoursPaid : Math.floor(gameSeconds / 3600)) || 0))
  };
}

// V160: Per-user async mutex lock to prevent /api/auth/sync from racing with bond/friend writes
const _userOpLocks = new Map();
async function withUserLocks(rawKeys, fn) {
  const keys = Array.from(new Set(
    (Array.isArray(rawKeys) ? rawKeys : [rawKeys])
      .map(k => String(k || '').trim().toLowerCase())
      .filter(Boolean)
  )).sort();
  if (keys.length === 0) return fn();
  const prevChains = keys.map(k => _userOpLocks.get(k) || Promise.resolve());
  let release;
  const gate = new Promise(res => { release = res; });
  const nextTail = Promise.all(prevChains).catch(() => {}).then(() => gate);
  keys.forEach(k => _userOpLocks.set(k, nextTail));
  await Promise.all(prevChains).catch(() => {});
  try {
    return await fn();
  } finally {
    release();
    keys.forEach(k => {
      if (_userOpLocks.get(k) === nextTail) _userOpLocks.delete(k);
    });
  }
}

// V160/V162: Bounded in-memory tombstone set so a resolved/cancelled bond proposal can NEVER be refunded or accepted twice
const processedBondProposalIds = new Set();
function markBondProposalProcessed(id) {
  if (!id) return;
  processedBondProposalIds.add(id);
  if (processedBondProposalIds.size > 2000) {
    const first = processedBondProposalIds.values().next().value;
    if (first) processedBondProposalIds.delete(first);
  }
}
// V162: Periodic cleanup for expired pending registrations & stale caches (keeps server RAM flat)
setInterval(() => {
  const now = Date.now();
  try {
    for (const [k, v] of pendingRegistrations.entries()) {
      if (!v || now > Number(v.expiresAt || 0) + 60000) pendingRegistrations.delete(k);
    }
  } catch {}
}, 300000).unref();

function ensureProfileBonds(p) {
  if (!p || typeof p !== 'object') return;
  p.cpBond = sanitizeBondEntry(p.cpBond);
  if (!Array.isArray(p.closeFriends)) p.closeFriends = [];
  p.closeFriends = p.closeFriends.map(sanitizeBondEntry).filter(Boolean).slice(0, BOND_MAX_FRIENDS);
  // V164: Server-authoritative CP & Dostluk frame validation + automatic revocation when bond ends
  if (!p.cpBond) {
    p.cpFrameSelection = null;
  } else {
    const cpLv = calcBondLevelInfo(p.cpBond.xp).level;
    const rawCpSel = p.cpFrameSelection;
    if (rawCpSel === 'auto' || rawCpSel === null || rawCpSel === undefined || rawCpSel === '') {
      p.cpFrameSelection = 'auto';
    } else {
      const n = Math.floor(Number(rawCpSel) || 0);
      p.cpFrameSelection = (BOND_FRAME_TIERS.includes(n) && n <= cpLv) ? n : 'auto';
    }
  }
  if (!p.closeFriends || p.closeFriends.length === 0) {
    p.friendFrameSelection = null;
  } else {
    const maxFrLv = p.closeFriends.reduce((mx, f) => Math.max(mx, calcBondLevelInfo(f.xp).level), 1);
    const rawFrSel = p.friendFrameSelection;
    if (rawFrSel === 'auto' || rawFrSel === null || rawFrSel === undefined || rawFrSel === '') {
      p.friendFrameSelection = 'auto';
    } else {
      const n = Math.floor(Number(rawFrSel) || 0);
      p.friendFrameSelection = (BOND_FRAME_TIERS.includes(n) && n <= maxFrLv) ? n : 'auto';
    }
  }
  if (!Array.isArray(p.closedBondProposalIds)) p.closedBondProposalIds = [];
  p.closedBondProposalIds = Array.from(new Set(
    p.closedBondProposalIds.map(id => String(id || '').trim()).filter(Boolean)
  )).slice(-80);
  const closedSet = new Set(p.closedBondProposalIds);
  if (!Array.isArray(p.bondProposals)) p.bondProposals = [];
  const seenPropIds = new Set();
  p.bondProposals = p.bondProposals
    .filter(pr => {
      if (!pr || typeof pr !== 'object' || !pr.id || !pr.fromId || !pr.toId) return false;
      if (pr.type !== 'cp' && pr.type !== 'friend') return false;
      const pid = String(pr.id).trim();
      if (closedSet.has(pid) || processedBondProposalIds.has(pid)) return false;
      if (seenPropIds.has(pid)) return false;
      seenPropIds.add(pid);
      return true;
    })
    .slice(-20);
  if (!Array.isArray(p.pendingFriendRequests)) p.pendingFriendRequests = [];
  const seenFrIds = new Set();
  p.pendingFriendRequests = p.pendingFriendRequests
    .filter(fr => {
      if (!fr || typeof fr !== 'object' || !fr.id) return false;
      const fid = normPlayerIdUpper(fr.id);
      if (!fid || seenFrIds.has(fid)) return false;
      seenFrIds.add(fid);
      return true;
    })
    .map(fr => ({
      id: normPlayerIdUpper(fr.id),
      name: String(fr.name || 'Oyuncu').slice(0, 40),
      avatar: String(fr.avatar || '🎮').slice(0, 12),
      avatarPhoto: String(fr.avatarPhoto || '').slice(0, 350000),
      bio: String(fr.bio || '').slice(0, 140),
      createdAt: Number(fr.createdAt) || Date.now()
    }))
    .slice(-30);
}

function normPlayerIdUpper(id) {
  return String(id || '').trim().toUpperCase();
}

async function findUserRecordByPlayerId(playerId) {
  const target = normPlayerIdUpper(playerId);
  if (!target) return null;
  let rec = await storeGetUserByPlayerId(target);
  if (rec) return rec;
  const bare = target.replace(/^AZ-?/, '');
  if (bare && bare !== target) {
    rec = await storeGetUserByPlayerId('AZ-' + bare);
    if (rec) return rec;
    rec = await storeGetUserByPlayerId(bare);
    if (rec) return rec;
  }
  return null;
}

function findMatchingBondInProfile(p, partnerId) {
  const pid = normPlayerIdUpper(partnerId);
  if (!p || !pid) return null;
  ensureProfileBonds(p);
  if (p.cpBond && normPlayerIdUpper(p.cpBond.partnerId) === pid) return { type: 'cp', bond: p.cpBond };
  const fr = p.closeFriends.find(f => normPlayerIdUpper(f.partnerId) === pid);
  if (fr) return { type: 'friend', bond: fr };
  return null;
}

function enrichBondPublic(bond, userMap) {
  if (!bond) return null;
  const pid = normPlayerIdUpper(bond.partnerId);
  const rec = userMap ? userMap.get(pid) : null;
  const lv = calcBondLevelInfo(bond.xp);
  return {
    ...bond,
    partnerName: (rec && rec.profile && rec.profile.name) ? rec.profile.name : bond.partnerName,
    partnerAvatar: (rec && rec.profile && rec.profile.avatar) ? rec.profile.avatar : bond.partnerAvatar,
    partnerPhoto: (rec && rec.profile && rec.profile.avatarPhoto) ? rec.profile.avatarPhoto : (bond.partnerPhoto || ''),
    level: lv.level,
    inLevel: lv.inLevel,
    nextXp: lv.nextXp,
    pct: lv.pct
  };
}

async function enrichProfileBondsWithPhotos(prof) {
  if (!prof || typeof prof !== 'object') return;
  ensureProfileBonds(prof);
  const ids = new Set();
  if (prof.cpBond && prof.cpBond.partnerId) ids.add(normPlayerIdUpper(prof.cpBond.partnerId));
  (prof.closeFriends || []).forEach(f => { if (f && f.partnerId) ids.add(normPlayerIdUpper(f.partnerId)); });
  if (ids.size === 0) return;
  const userMap = new Map();
  for (const pid of ids) {
    try {
      const pr = await findUserRecordByPlayerId(pid);
      if (pr && pr.profile) userMap.set(pid, pr);
    } catch {}
  }
  if (prof.cpBond && prof.cpBond.partnerId) {
    const pr = userMap.get(normPlayerIdUpper(prof.cpBond.partnerId));
    if (pr && pr.profile) {
      if (pr.profile.name) prof.cpBond.partnerName = pr.profile.name;
      if (pr.profile.avatar) prof.cpBond.partnerAvatar = pr.profile.avatar;
      if (pr.profile.avatarPhoto) prof.cpBond.partnerPhoto = pr.profile.avatarPhoto;
    }
  }
  if (Array.isArray(prof.closeFriends)) {
    prof.closeFriends.forEach(f => {
      if (!f || !f.partnerId) return;
      const pr = userMap.get(normPlayerIdUpper(f.partnerId));
      if (pr && pr.profile) {
        if (pr.profile.name) f.partnerName = pr.profile.name;
        if (pr.profile.avatar) f.partnerAvatar = pr.profile.avatar;
        if (pr.profile.avatarPhoto) f.partnerPhoto = pr.profile.avatarPhoto;
      }
    });
  }
}

function ensureProfileReferralAndStreak(p, emailFallback = '') {
  if (!p || typeof p !== 'object') return false;
  let changed = false;
  if (!p.referralCode || typeof p.referralCode !== 'string' || p.referralCode.length < 5) {
    p.referralCode = generateDeterministicRefCode((p.id || '') + '|' + (p.email || emailFallback || Date.now()));
    changed = true;
  }
  if (typeof p.referredBy !== 'string') { p.referredBy = ''; changed = true; }
  if (typeof p.referredByCode !== 'string') { p.referredByCode = ''; changed = true; }
  if (!p.referralStats || typeof p.referralStats !== 'object') {
    p.referralStats = { invitedCount: 0, completedCount: 0, totalEarnedGold: 0, invitedList: [] };
    changed = true;
  } else {
    if (!Array.isArray(p.referralStats.invitedList)) p.referralStats.invitedList = [];
    p.referralStats.invitedCount = Math.max(0, Math.floor(Number(p.referralStats.invitedCount) || p.referralStats.invitedList.length));
    p.referralStats.completedCount = Math.max(0, Math.floor(Number(p.referralStats.completedCount) || 0));
    p.referralStats.totalEarnedGold = Math.max(0, Math.floor(Number(p.referralStats.totalEarnedGold) || 0));
  }
  if (!p.referralProgress || typeof p.referralProgress !== 'object') {
    p.referralProgress = { voiceSeconds: 0, playedGames: [], rewarded: false, rewardedAt: 0 };
    changed = true;
  } else {
    p.referralProgress.voiceSeconds = Math.max(0, Math.floor(Number(p.referralProgress.voiceSeconds) || 0));
    p.referralProgress.playedGames = Array.isArray(p.referralProgress.playedGames)
      ? Array.from(new Set(p.referralProgress.playedGames.filter(g => VALID_REFERRAL_GAMES.has(String(g)))))
      : [];
    p.referralProgress.rewarded = Boolean(p.referralProgress.rewarded);
    p.referralProgress.rewardedAt = Math.max(0, Math.floor(Number(p.referralProgress.rewardedAt) || 0));
  }
  ensureProfileBonds(p);
  if (!p.loginStreak || typeof p.loginStreak !== 'object') {
    p.loginStreak = { weekKey: '', day: 0, lastClaimDate: '', totalClaims: 0, missedDays: 0 };
    changed = true;
  } else {
    p.loginStreak.weekKey = typeof p.loginStreak.weekKey === 'string' ? p.loginStreak.weekKey.slice(0, 12) : '';
    p.loginStreak.day = Math.max(0, Math.min(7, Math.floor(Number(p.loginStreak.day) || 0)));
    p.loginStreak.lastClaimDate = typeof p.loginStreak.lastClaimDate === 'string' ? p.loginStreak.lastClaimDate.slice(0, 12) : '';
    p.loginStreak.totalClaims = Math.max(0, Math.floor(Number(p.loginStreak.totalClaims) || 0));
    p.loginStreak.missedDays = Math.max(0, Math.min(7, Math.floor(Number(p.loginStreak.missedDays) || 0)));
  }
  return changed;
}

async function storeFindUserByReferralCode(rawCode) {
  const code = String(rawCode || '').trim().toUpperCase();
  if (!code || code.length < 4) return null;
  // 1) Check local accountsDb
  if (accountsDb && accountsDb.users) {
    for (const u of Object.values(accountsDb.users)) {
      if (u && u.profile) {
        ensureProfileReferralAndStreak(u.profile, u.email);
        if (String(u.profile.referralCode || '').toUpperCase() === code) return u;
      }
    }
  }
  // 2) Check Supabase if configured
  if (typeof isSupabaseConfigured === 'function' && isSupabaseConfigured()) {
    try {
      const rows = await supabaseRest('GET', 'zyvora_users?select=*&limit=2000');
      if (Array.isArray(rows)) {
        for (const r of rows) {
          const prof = (r.profile && typeof r.profile === 'object') ? r.profile : {};
          ensureProfileReferralAndStreak(prof, r.email);
          if (String(prof.referralCode || '').toUpperCase() === code) {
            return {
              email: r.email,
              passwordHash: r.password_hash || r.passwordHash || '',
              token: r.token || '',
              createdAt: Number(r.created_at || r.createdAt || Date.now()),
              lastLoginAt: Number(r.last_login_at || r.lastLoginAt || Date.now()),
              profile: prof
            };
          }
        }
      }
    } catch {}
  }
  return null;
}

function enforceServerVipExpiration(p) {
  if (!p || typeof p !== 'object') return false;
  const lv = Math.max(0, Math.min(15, Math.floor(Number(p.vipLevel) || 0)));
  if (lv <= 0) {
    p.vipLevel = 0;
    p.isVip = false;
    p.vipExpiresAt = 0;
    return false;
  }
  let exp = Math.max(0, Math.floor(Number(p.vipExpiresAt) || 0));
  if (!exp) {
    exp = Date.now() + VIP_DURATION_MS;
    p.vipExpiresAt = exp;
    return false;
  }
  if (Date.now() >= exp) {
    p.vipLevel = 0;
    p.isVip = false;
    p.vipExpiresAt = 0;
    if (p.equippedVipFrame !== 'admin_lion' && p.equippedVipFrame !== 'admin_wolf' && p.equippedVipFrame !== 'zyvora_yetkili') p.equippedVipFrame = 0;
    p.equippedVipIcon = 'lion';
    p.equippedChatBubble = 0;
    p.coverPhoto = '';
    p.nameColor = '';
    return true;
  }
  return false;
}

function sanitizeIncomingProfile(p, fallbackName, fallbackAvatar, fallbackBio, existingId, email) {
  const base = (p && typeof p === 'object') ? p : {};
  const id = formatAzPlayerId(existingId || base.id || ('AZ-' + Math.floor(10000 + Math.random() * 89999))).slice(0, 20);
  const name = String(base.name || fallbackName || 'Oyuncu').trim().slice(0, 20) || 'Oyuncu';
  const avatar = String(base.avatar || fallbackAvatar || '🦁').slice(0, 8);
  const bio = String(base.bio !== undefined ? base.bio : (fallbackBio || 'Uzun Nərd & Domino oynuyorum')).trim().slice(0, 60);
  const city = String(base.city || '').trim().slice(0, 30);
  const genderRaw = String(base.gender || '').trim();
  const gender = (genderRaw === 'Kadın' || genderRaw === 'Kadin') ? 'Kadın' : 'Erkek';
  const favGame = String(base.favGame || 'Uzun Nərd').trim().slice(0, 30);
  const vipLevel = Math.max(0, Math.min(15, Math.floor(Number(base.vipLevel) || 0)));
  const sanitized = {
    id,
    email: String(email || base.email || '').trim().toLowerCase(),
    name,
    avatar,
    bio,
    city,
    gender,
    favGame,
    wins: Math.max(0, Math.floor(Number(base.wins) || 0)),
    losses: Math.max(0, Math.floor(Number(base.losses) || 0)),
    xp: Math.max(0, Math.floor(Number(base.xp) || 0)),
    gold: Math.max(0, Math.floor(Number(base.gold) || 0)),
    diamonds: Math.max(0, Math.floor(Number(base.diamonds) || 0)),
    vipLevel,
    isVip: vipLevel > 0,
    vipExpiresAt: vipLevel > 0 ? Math.max(0, Math.floor(Number(base.vipExpiresAt) || (Date.now() + VIP_DURATION_MS))) : 0,
    starterPackClaimed: Boolean(base.starterPackClaimed),
    specialFrames: Array.isArray(base.specialFrames) ? Array.from(new Set(base.specialFrames.filter(x => x === 'admin_lion' || x === 'admin_wolf' || x === 'zyvora_yetkili'))) : [],
    equippedVipFrame: (() => {
      const rawF = base.equippedVipFrame;
      const sf = Array.isArray(base.specialFrames) ? base.specialFrames : [];
      if (rawF === 'admin_lion' || rawF === 'admin_wolf' || rawF === 'zyvora_yetkili') return sf.includes(rawF) ? rawF : (vipLevel > 0 ? vipLevel : 0);
      if (rawF === 'vip15_lion' || rawF === 'vip15_wolf') return vipLevel >= 15 ? rawF : (vipLevel > 0 ? vipLevel : 0);
      return vipLevel > 0 ? Math.max(0, Math.min(vipLevel, Math.floor(Number(rawF) || 0))) : 0;
    })(),
    equippedVipIcon: (vipLevel >= 15 && base.equippedVipIcon === 'wolf') ? 'wolf' : 'lion',
    equippedChatBubble: (() => {
      if (vipLevel <= 0) return 0;
      const rawB = base.equippedChatBubble;
      if (rawB === undefined || rawB === null || rawB === '') return vipLevel;
      if (rawB === 'none' || rawB === 0 || rawB === '0') return 0;
      if (rawB === '15_wolf') return vipLevel >= 15 ? '15_wolf' : vipLevel;
      const n = Math.floor(Number(rawB) || 0);
      return n > 0 ? Math.max(1, Math.min(vipLevel, n)) : 0;
    })(),
    receivedGifts: (base.receivedGifts && typeof base.receivedGifts === 'object') ? base.receivedGifts : {},
    giftLastSenders: (base.giftLastSenders && typeof base.giftLastSenders === 'object') ? base.giftLastSenders : {},
    giftSenders: (base.giftSenders && typeof base.giftSenders === 'object') ? base.giftSenders : {},
    ownedEntrances: Array.isArray(base.ownedEntrances) ? base.ownedEntrances.slice(0, 30) : [],
    activeEntrance: typeof base.activeEntrance === 'string' ? base.activeEntrance.slice(0, 40) : '',
    avatarPhoto: typeof base.avatarPhoto === 'string' ? base.avatarPhoto.slice(0, 2500000) : '',
    coverPhoto: typeof base.coverPhoto === 'string' ? base.coverPhoto.slice(0, 3500000) : '',
    nameColor: typeof base.nameColor === 'string' ? base.nameColor.slice(0, 20) : '',
    referralCode: typeof base.referralCode === 'string' ? base.referralCode.trim().toUpperCase().slice(0, 16) : '',
    referredBy: typeof base.referredBy === 'string' ? base.referredBy.trim().slice(0, 24) : '',
    referredByCode: typeof base.referredByCode === 'string' ? base.referredByCode.trim().toUpperCase().slice(0, 16) : '',
    referralStats: (base.referralStats && typeof base.referralStats === 'object') ? base.referralStats : { invitedCount: 0, completedCount: 0, totalEarnedGold: 0, invitedList: [] },
    referralProgress: (base.referralProgress && typeof base.referralProgress === 'object') ? base.referralProgress : { voiceSeconds: 0, playedGames: [], rewarded: false, rewardedAt: 0 },
    loginStreak: (base.loginStreak && typeof base.loginStreak === 'object') ? base.loginStreak : { day: 0, lastClaimDate: '', totalClaims: 0 }
  };
  ensureProfileReferralAndStreak(sanitized, email);
  enforceServerVipExpiration(sanitized);
  return sanitized;
}


// ============================================================
//  V171: REAL MP3 AI VOICE HOST TTS PROXY (TR / AZ, LRU CACHE)
// ============================================================
const ttsAudioCache = new Map();
const TTS_CACHE_MAX = 250;

async function handleTtsProxyApi(rawLang, rawText, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  const cleanText = String(rawText || '').replace(/[\r\n]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 240);
  if (!cleanText) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'Metin bos.' }));
    return;
  }
  const spokenText = cleanText;
  const cacheKey = `tr|${spokenText}`;
  if (ttsAudioCache.has(cacheKey)) {
    const buf = ttsAudioCache.get(cacheKey);
    res.writeHead(200, {
      'Content-Type': 'audio/mpeg',
      'Content-Length': buf.length,
      'Cache-Control': 'public, max-age=86400'
    });
    res.end(buf);
    return;
  }
  try {
    const ttsUrl = `https://translate.google.com/translate_tts?ie=UTF-8&client=tw-ob&tl=tr&q=${encodeURIComponent(spokenText)}`;
    const resp = await fetch(ttsUrl, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        'Referer': 'https://translate.google.com/'
      }
    });
    if (!resp.ok) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: `TTS upstream ${resp.status}` }));
      return;
    }
    const arrBuf = await resp.arrayBuffer();
    const buf = Buffer.from(arrBuf);
    if (buf.length < 100) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'TTS empty audio' }));
      return;
    }
    if (ttsAudioCache.size >= TTS_CACHE_MAX) {
      const oldestKey = ttsAudioCache.keys().next().value;
      if (oldestKey) ttsAudioCache.delete(oldestKey);
    }
    ttsAudioCache.set(cacheKey, buf); if (ttsAudioCache.size > 80) { const _k = ttsAudioCache.keys().next().value; if (_k) ttsAudioCache.delete(_k); }
    res.writeHead(200, {
      'Content-Type': 'audio/mpeg',
      'Content-Length': buf.length,
      'Cache-Control': 'public, max-age=86400'
    });
    res.end(buf);
  } catch (e) {
    console.error('[TTS Proxy] error:', e.message);
    res.writeHead(500, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'TTS hatasi' }));
  }
}


// V291: Mandatory UGC Report Evidence Store (Photo or max 60s Video)
const REPORT_EVIDENCE_DIR = path.join(__dirname, 'report_evidence');
const reportEvidenceRegistry = new Map(); // evidenceId -> { fileName, mime, kind, durationSec, reporterId, createdAt }
const REPORT_EVIDENCE_MIME_MAP = {
  'image/jpeg': { ext: 'jpg', kind: 'image', maxBytes: 8 * 1024 * 1024 },
  'image/jpg': { ext: 'jpg', kind: 'image', maxBytes: 8 * 1024 * 1024 },
  'image/png': { ext: 'png', kind: 'image', maxBytes: 8 * 1024 * 1024 },
  'image/webp': { ext: 'webp', kind: 'image', maxBytes: 8 * 1024 * 1024 },
  'image/gif': { ext: 'gif', kind: 'image', maxBytes: 8 * 1024 * 1024 },
  'video/mp4': { ext: 'mp4', kind: 'video', maxBytes: 25 * 1024 * 1024 },
  'video/webm': { ext: 'webm', kind: 'video', maxBytes: 25 * 1024 * 1024 },
  'video/quicktime': { ext: 'mov', kind: 'video', maxBytes: 25 * 1024 * 1024 },
  'video/3gpp': { ext: '3gp', kind: 'video', maxBytes: 25 * 1024 * 1024 }
};
const REPORT_EVIDENCE_EXT_MIME = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif',
  mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime', '3gp': 'video/3gpp'
};

function pruneReportEvidenceDisk() {
  try {
    if (!fs.existsSync(REPORT_EVIDENCE_DIR)) return;
    const files = fs.readdirSync(REPORT_EVIDENCE_DIR)
      .filter((f) => /^ev_[a-z0-9_]+\.(jpg|jpeg|png|webp|gif|mp4|webm|mov|3gp)$/i.test(f))
      .map((f) => {
        const full = path.join(REPORT_EVIDENCE_DIR, f);
        let mtime = 0;
        try { mtime = fs.statSync(full).mtimeMs; } catch {}
        return { f, full, mtime };
      })
      .sort((a, b) => a.mtime - b.mtime);
    while (files.length > 150) {
      const oldest = files.shift();
      try { fs.unlinkSync(oldest.full); } catch {}
    }
  } catch {}
}

async function handleReportEvidenceUpload(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  if (req.method === 'OPTIONS') { res.statusCode = 204; res.end(); return; }
  if (req.method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method not allowed' });

  const _rl = checkHttpRateLimit(req, 'ugc_evidence_up', 12, 600000);
  if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla kanıt yükleme denemesi. Lütfen biraz bekleyin.' });

  const token = String(req.headers['x-zyvora-token'] || '').trim();
  if (!token) return sendJson(res, 401, { ok: false, error: 'Kanıt yüklemek için giriş yapmanız gerekir.' });
  const reporter = await storeGetUserByToken(token);
  if (!reporter || !reporter.profile) return sendJson(res, 401, { ok: false, error: 'Oturum doğrulanamadı.' });

  const rawCt = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  const spec = REPORT_EVIDENCE_MIME_MAP[rawCt];
  if (!spec) {
    return sendJson(res, 400, { ok: false, error: 'Yalnızca fotoğraf (JPG, PNG, WEBP, GIF) veya video (MP4, WEBM, MOV) yüklenebilir.' });
  }

  let durationSec = 0;
  if (spec.kind === 'video') {
    durationSec = Number(req.headers['x-evidence-duration'] || 0);
    if (!Number.isFinite(durationSec) || durationSec <= 0) {
      return sendJson(res, 400, { ok: false, error: 'Video süresi doğrulanamadı. Lütfen geçerli bir video seçin.' });
    }
    if (durationSec > 60.5) {
      return sendJson(res, 400, { ok: false, error: 'Kanıt videosu en fazla 1 dakika (60 saniye) olabilir.' });
    }
  }

  const chunks = [];
  let total = 0;
  let aborted = false;
  await new Promise((resolve) => {
    req.on('data', (chunk) => {
      if (aborted) return;
      total += chunk.length;
      if (total > spec.maxBytes) {
        aborted = true;
        sendJson(res, 413, { ok: false, error: spec.kind === 'video' ? 'Video boyutu en fazla 25 MB olabilir.' : 'Fotoğraf boyutu en fazla 8 MB olabilir.' });
        try { req.destroy(); } catch {}
        return resolve();
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve());
    req.on('error', () => { aborted = true; resolve(); });
  });
  if (aborted) return;
  if (total < 128) return sendJson(res, 400, { ok: false, error: 'Geçersiz veya boş kanıt dosyası.' });

  const buf = Buffer.concat(chunks, total);
  try { fs.mkdirSync(REPORT_EVIDENCE_DIR, { recursive: true }); } catch {}
  const evId = 'ev_' + Date.now().toString(36) + '_' + crypto.randomBytes(5).toString('hex');
  const fileName = `${evId}.${spec.ext}`;
  const fullPath = path.join(REPORT_EVIDENCE_DIR, fileName);
  fs.writeFileSync(fullPath, buf);
  pruneReportEvidenceDisk();

  reportEvidenceRegistry.set(evId, {
    id: evId,
    fileName,
    mime: rawCt,
    kind: spec.kind,
    sizeBytes: total,
    durationSec: spec.kind === 'video' ? Math.round(durationSec * 10) / 10 : 0,
    reporterId: formatAzPlayerId(reporter.profile.id) || String(reporter.profile.id || ''),
    createdAt: Date.now()
  });
  if (reportEvidenceRegistry.size > 300) {
    const firstK = reportEvidenceRegistry.keys().next().value;
    if (firstK) reportEvidenceRegistry.delete(firstK);
  }
  return sendJson(res, 200, {
    ok: true,
    evidenceId: evId,
    evidenceType: spec.kind,
    durationSec: spec.kind === 'video' ? Math.round(durationSec * 10) / 10 : 0,
    evidenceUrl: `/api/report-evidence/${fileName}`
  });
}

async function handleReportEvidenceServe(fileName, req, res) {
  const safeName = String(fileName || '').trim();
  if (!/^ev_[a-z0-9_]+\.(jpg|jpeg|png|webp|gif|mp4|webm|mov|3gp)$/i.test(safeName)) {
    res.statusCode = 400;
    res.end('Gecersiz kanit dosyasi.');
    return;
  }
  // V293: Strict authorization — only verified Staff OR the reporter who uploaded this evidence
  let authorized = false;
  try {
    const staffAuth = await verifyAuthorizedStaffHttp(req, null);
    if (staffAuth && staffAuth.ok) authorized = true;
  } catch {}
  if (!authorized) {
    let parsedUrlObj = null;
    try { parsedUrlObj = new URL(req.url, `http://localhost:${PORT}`); } catch {}
    const reqToken = String(req.headers['x-zyvora-token'] || (parsedUrlObj && parsedUrlObj.searchParams.get('token')) || '').trim();
    if (reqToken) {
      const u = await storeGetUserByToken(reqToken);
      const uPid = u && u.profile ? (formatAzPlayerId(u.profile.id) || String(u.profile.id || '')) : '';
      const isAsst = Boolean(u && u.profile && u.profile.isAssistant);
      const evIdKey = safeName.split('.')[0];
      const meta = reportEvidenceRegistry.get(evIdKey);
      if (isAsst || (uPid && meta && meta.reporterId === uPid)) authorized = true;
    }
  }
  if (!authorized) {
    res.statusCode = 403;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ ok: false, error: 'Bu kanıt dosyasına yalnızca yetkili moderatörler erişebilir.' }));
    return;
  }
  const fullPath = path.join(REPORT_EVIDENCE_DIR, safeName);
  if (!fs.existsSync(fullPath)) {
    res.statusCode = 404;
    res.end('Kanit dosyasi bulunamadi.');
    return;
  }
  const ext = safeName.split('.').pop().toLowerCase();
  const mime = REPORT_EVIDENCE_EXT_MIME[ext] || 'application/octet-stream';
  const stat = fs.statSync(fullPath);
  const total = stat.size;
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Disposition', 'inline');
  res.setHeader('Accept-Ranges', 'bytes');
  res.setHeader('Cache-Control', 'private, max-age=3600');

  const range = String(req.headers.range || '');
  if (range && range.startsWith('bytes=')) {
    const parts = range.replace(/bytes=/, '').split('-');
    const start = parseInt(parts[0], 10);
    const end = parts[1] ? parseInt(parts[1], 10) : Math.min(start + 2 * 1024 * 1024 - 1, total - 1);
    if (Number.isNaN(start) || start < 0 || start >= total || end < start || end >= total) {
      res.writeHead(416, { 'Content-Range': `bytes */${total}` });
      res.end();
      return;
    }
    res.writeHead(206, {
      'Content-Range': `bytes ${start}-${end}/${total}`,
      'Content-Length': (end - start) + 1,
      'Content-Type': mime
    });
    fs.createReadStream(fullPath, { start, end }).pipe(res);
    return;
  }
  res.writeHead(200, { 'Content-Length': total, 'Content-Type': mime });
  fs.createReadStream(fullPath).pipe(res);
}

async function handleAuthApi(pathname, req, res) {
  if (req.method === 'OPTIONS') {
    return sendJson(res, 200, { ok: true });
  }
  if (req.method === 'GET' && pathname === '/api/auth/mail-status') {
    const smtp = getGmailSmtpCredentials();
    return sendJson(res, 200, {
      ok: true,
      hasWebhook: Boolean(String(process.env.GMAIL_WEBHOOK_URL || '').trim()),
      hasBrevo: Boolean(String(process.env.BREVO_API_KEY || '').trim()),
      hasResend: Boolean(String(process.env.RESEND_API_KEY || '').trim()),
      hasSmtp: Boolean(smtp.user && smtp.pass),
      lastProvider: mailDiag.lastProvider || null,
      lastError: mailDiag.lastError || null,
      lastOkAt: mailDiag.lastOkAt || 0
    });
  }

  if (req.method === 'GET' && pathname === '/api/auth/logs') {
    const authLogs = await verifyAuthorizedStaffHttp(req, null);
    if (!authLogs.ok) return sendJson(res, 403, { ok: false, error: authLogs.error });
    const logs = await storeGetLoginLogs();
    return sendJson(res, 200, { ok: true, logs, storage: getSupabaseConfig().enabled ? 'supabase' : 'local', logFile: 'data/gmail_giris_kayitlari.txt' });
  }
  if (req.method !== 'POST') {
    return sendJson(res, 405, { ok: false, error: 'Sadece POST desteklenir.' });
  }
  let body;
  try {
    body = await readJsonBody(req);
  } catch (e) {
    return sendJson(res, 400, { ok: false, error: e.message === 'BODY_TOO_LARGE' ? 'Veri boyutu çok büyük.' : 'Geçersiz istek.' });
  }

  if (pathname === '/api/auth/request-code') {
    const _rl = checkHttpRateLimit(req, 'auth_req_code', 6, 600000);
    if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla doğrulama kodu istendi. Lütfen birkaç dakika bekleyin.' });
    if (body.acceptedTerms !== true) {
      return sendJson(res, 400, { ok: false, error: 'Devam etmek için 18+ yaş, Gizlilik Politikası, Hizmet Şartları ve Çocuk Güvenliği Politikasını onaylamalısınız.' });
    }
    const rawEmail = String(body.email || '').trim().toLowerCase();
    const pass = String(body.password || '');
    const displayName = String(body.name || '').trim().slice(0, 20);
    const avatar = String(body.avatar || '🦁').slice(0, 8);
    const avatarPhoto = typeof body.avatarPhoto === 'string' ? body.avatarPhoto.slice(0, 2500000) : '';
    const bio = String(body.bio || 'Uzun Nərd & Domino oynuyorum').trim().slice(0, 60);
    const city = String(body.city || 'Bakü').trim().slice(0, 30);
    const favGame = String(body.favGame || 'Uzun Nərd').trim().slice(0, 30);
    const genderRawReg = String(body.gender || '').trim();
    const gender = (genderRawReg === 'Kadın' || genderRawReg === 'Kadin') ? 'Kadın' : 'Erkek';

    if (!isValidGmail(rawEmail)) {
      return sendJson(res, 400, { ok: false, error: 'Lütfen geçerli bir @gmail.com adresi girin! (Örn: adiniz@gmail.com)' });
    }
    if (displayName.length < 2) {
      return sendJson(res, 400, { ok: false, error: 'Oyuncu adı en az 2 karakter olmalı.' });
    }
    if (pass.length < 6) {
      return sendJson(res, 400, { ok: false, error: 'Özel şifreniz en az 6 karakter olmalı.' });
    }
    if (isAccountPermanentlyDeleted(rawEmail, '')) {
      return sendJson(res, 403, { ok: false, error: '🚫 Bu Gmail adresiyle ilişkili hesap yetkili tarafından kalıcı olarak silinmiştir.' });
    }
    if (await storeGetUserByEmail(rawEmail)) {
      return sendJson(res, 409, { ok: false, error: 'Bu Gmail adresi ile zaten bir hesap kayıtlı! Giriş Yap sekmesinden giriş yapın.' });
    }

    const existingPending = pendingRegistrations.get(rawEmail);
    if (existingPending && (Date.now() - existingPending.sentAt) < 15000) {
      return sendJson(res, 429, { ok: false, error: 'Yeni kod istemek için lütfen birkaç saniye bekleyin.' });
    }

    const code = String(crypto.randomInt(100000, 999999));
    const rawRefCode = String(body.referralCode || '').trim().toUpperCase().slice(0, 16);
    let validInviterId = '';
    let validInviterCode = '';
    if (rawRefCode) {
      const invRec = await storeFindUserByReferralCode(rawRefCode);
      if (invRec && invRec.profile && String(invRec.email || '').toLowerCase() !== rawEmail) {
        validInviterId = invRec.profile.id || '';
        validInviterCode = String(invRec.profile.referralCode || rawRefCode).toUpperCase();
      }
    }
    const draftProfile = sanitizeIncomingProfile(
      { name: displayName, avatar, avatarPhoto, bio, city, gender, favGame, gold: NEW_PLAYER_STARTING_GOLD, starterPackClaimed: false, vipExpiresAt: 0, referredBy: validInviterId, referredByCode: validInviterCode },
      displayName, avatar, bio, '', rawEmail
    );
    pendingRegistrations.set(rawEmail, {
      email: rawEmail,
      passwordHash: hashPassword(pass),
      profile: draftProfile,
      inviterId: validInviterId,
      inviterCode: validInviterCode,
      code,
      expiresAt: Date.now() + 5 * 60 * 1000,
      attempts: 0,
      sentAt: Date.now()
    });

    const regHtml = `<div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;background:#12092b;color:#fff;padding:24px;border-radius:18px;border:2px solid #a855f7;"><h2 style="margin:0 0 10px;color:#fbbf24;">Zyvora Play • Hesap Doğrulama</h2><p>Merhaba <b>${String(displayName).replace(/</g, '&lt;')}</b>,</p><p>Hesabını doğrulamak için 6 haneli kodun:</p><div style="background:#1b0f3e;border:2px solid #fbbf24;border-radius:12px;padding:14px;text-align:center;font-size:32px;font-weight:900;letter-spacing:8px;color:#fde047;">${code}</div><p style="font-size:12px;color:#cbd5e1;margin-top:14px;">Bu kod 5 dakika boyunca geçerlidir.</p></div>`;
    let delivered = await sendViaHttpsEmailProviders(rawEmail, displayName, `Zyvora Play Doğrulama Kodu: ${code}`, regHtml);
    // 2) Gmail SMTP (yerel bilgisayar veya ucretli Render)
    if (!delivered) {
      delivered = await deliverVerificationCode(rawEmail, code, displayName);
    }
    // 3) Güvenlik gereği kod ASLA ekranda gösterilmez — yalnızca gerçek Gmail'e iletilir!
    if (!delivered || !delivered.ok) {
      pendingRegistrations.delete(rawEmail);
      const hasAnyHttps = !!(process.env.GMAIL_WEBHOOK_URL || process.env.BREVO_API_KEY || process.env.RESEND_API_KEY);
      const errMsg = !hasAnyHttps
        ? 'Gmail gönderim servisi Railway Variables içinde henüz tanımlı değil (GMAIL_WEBHOOK_URL eklenmeli).'
        : `Gmail doğrulama kodu gönderilemedi (${(delivered && delivered.error) || 'MAIL_FAILED'}).`;
      console.warn('[Auth] Kayit maili gonderilemedi:', errMsg);
      return sendJson(res, 502, { ok: false, error: errMsg });
    }
    return sendJson(res, 200, {
      ok: true,
      email: rawEmail,
      delivery: delivered.delivery || 'gmail',
      message: delivered.message
    });
  }

  if (pathname === '/api/auth/verify-register') {
    const _rl = checkHttpRateLimit(req, 'auth_ver_reg', 12, 600000);
    if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla deneme yapıldı. Lütfen biraz bekleyin.' });
    const rawEmail = String(body.email || '').trim().toLowerCase();
    const code = String(body.code || '').trim();
    const pending = pendingRegistrations.get(rawEmail);
    if (!pending) {
      return sendJson(res, 400, { ok: false, error: 'Bekleyen doğrulama bulunamadı. Lütfen tekrar kod isteyin.' });
    }
    if (Date.now() > pending.expiresAt) {
      pendingRegistrations.delete(rawEmail);
      return sendJson(res, 400, { ok: false, error: 'Doğrulama kodunun süresi doldu. Lütfen yeni kod isteyin.' });
    }
    if (pending.attempts >= 5) {
      pendingRegistrations.delete(rawEmail);
      return sendJson(res, 429, { ok: false, error: 'Çok fazla hatalı deneme! Lütfen yeni doğrulama kodu isteyin.' });
    }
    if (code !== pending.code) {
      pending.attempts += 1;
      return sendJson(res, 400, { ok: false, error: `Doğrulama kodu hatalı! (Kalan deneme: ${Math.max(0, 5 - pending.attempts)})` });
    }
    if (await storeGetUserByEmail(rawEmail)) {
      pendingRegistrations.delete(rawEmail);
      return sendJson(res, 409, { ok: false, error: 'Bu Gmail zaten kayıtlı.' });
    }

    const seqId = await storeGetNextSequentialId();
    pending.profile.id = seqId;
    pending.profile.referralCode = generateDeterministicRefCode(seqId + '|' + rawEmail);
    ensureProfileReferralAndStreak(pending.profile, rawEmail);
    const token = generateSessionToken();
    await storeUpsertUser({
      email: rawEmail,
      passwordHash: pending.passwordHash,
      token,
      createdAt: Date.now(),
      lastLoginAt: Date.now(),
      profile: pending.profile
    });
    if (pending.inviterId) {
      try {
        const inviterRec = await storeGetUserByPlayerId(pending.inviterId);
        if (inviterRec && inviterRec.profile && inviterRec.profile.id !== seqId) {
          ensureProfileReferralAndStreak(inviterRec.profile, inviterRec.email);
          const list = inviterRec.profile.referralStats.invitedList || [];
          if (!list.some(x => x && x.id === seqId)) {
            list.unshift({ id: seqId, name: pending.profile.name || 'Oyuncu', at: Date.now(), rewarded: false });
            inviterRec.profile.referralStats.invitedList = list.slice(0, 50);
            inviterRec.profile.referralStats.invitedCount = Math.max(list.length, (inviterRec.profile.referralStats.invitedCount || 0) + 1);
            inviterRec.updatedAt = Date.now();
            await storeUpsertUser(inviterRec);
          }
        }
      } catch (e) { console.warn('[Referral] Inviter link err:', e.message); }
    }
    pendingRegistrations.delete(rawEmail);
    await storeAppendLoginLog('KAYIT', rawEmail, pending.profile);
    return sendJson(res, 200, { ok: true, token, email: rawEmail, profile: pending.profile });
  }

  if (pathname === '/api/auth/login') {
    const _rl = checkHttpRateLimit(req, 'auth_login', 15, 300000);
    if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla giriş denemesi yapıldı. Lütfen birkaç dakika bekleyin.' });
    const rawEmail = String(body.email || '').trim().toLowerCase();
    const pass = String(body.password || '');
    if (!isValidGmail(rawEmail) || !pass) {
      return sendJson(res, 401, { ok: false, error: 'Gmail adresi veya şifre hatalı!' });
    }
    if (isAccountPermanentlyDeleted(rawEmail, '')) {
      return sendJson(res, 403, { ok: false, error: '🚫 Bu hesap yetkili tarafından kalıcı olarak silinmiştir. Bu hesaba hiçbir şekilde giriş yapılamaz.' });
    }
    const rec = await storeGetUserByEmail(rawEmail);
    if (!rec || !verifyPassword(pass, rec.passwordHash)) {
      return sendJson(res, 401, { ok: false, error: 'Gmail adresi veya şifre hatalı! Giriş yapılamadı.' });
    }
    ensureProfileReferralAndStreak(rec.profile, rec.email);
    enforceServerVipExpiration(rec.profile);
    rec.token = generateSessionToken();
    ensureProfileBonds(rec.profile);
    rec.lastLoginAt = Date.now();
    await storeUpsertUser(rec);
    await enrichProfileBondsWithPhotos(rec.profile);
    await storeAppendLoginLog('GIRIS', rec.email, rec.profile);
    return sendJson(res, 200, { ok: true, token: rec.token, email: rec.email, profile: rec.profile });
  }

  if (pathname === '/api/auth/forgot/request-code') {
    const _rl = checkHttpRateLimit(req, 'auth_forgot_req', 6, 600000);
    if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla şifre sıfırlama kodu istendi. Lütfen biraz bekleyin.' });
    const rawEmail = String(body.email || '').trim().toLowerCase();
    if (!isValidGmail(rawEmail)) {
      return sendJson(res, 400, { ok: false, error: 'Lütfen geçerli bir @gmail.com adresi girin!' });
    }
    if (isAccountPermanentlyDeleted(rawEmail, '')) {
      return sendJson(res, 403, { ok: false, error: '🚫 Bu hesap kalıcı olarak silinmiştir.' });
    }
    const rec = await storeGetUserByEmail(rawEmail);
    if (!rec) {
      return sendJson(res, 404, { ok: false, error: 'Bu Gmail adresiyle kayıtlı bir hesap bulunamadı!' });
    }
    const prev = pendingPasswordResets.get(rawEmail);
    if (prev && (Date.now() - (prev.sentAt || 0)) < 25000) {
      const waitSec = Math.ceil((25000 - (Date.now() - prev.sentAt)) / 1000);
      return sendJson(res, 429, { ok: false, error: `Yeni kod istemek için ${waitSec} saniye bekle.` });
    }
    const code = String(crypto.randomInt(100000, 999999));
    const pName = (rec.profile && rec.profile.name) || 'Oyuncu';
    pendingPasswordResets.set(rawEmail, {
      email: rawEmail,
      code,
      resetToken: '',
      verified: false,
      expiresAt: Date.now() + 10 * 60 * 1000,
      attempts: 0,
      sentAt: Date.now()
    });

    const resetHtml = `<div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;background:#12092b;color:#fff;padding:24px;border-radius:18px;border:2px solid #f59e0b;"><h2 style="margin:0 0 10px;color:#fbbf24;">Zyvora Play • Şifre Sıfırlama</h2><p>Merhaba <b>${String(pName).replace(/</g, '&lt;')}</b>,</p><p>Şifreni yenilemek için 6 haneli doğrulama kodun:</p><div style="background:#1b0f3e;border:2px solid #fbbf24;border-radius:12px;padding:14px;text-align:center;font-size:32px;font-weight:900;letter-spacing:8px;color:#fde047;">${code}</div><p style="font-size:12px;color:#cbd5e1;margin-top:14px;">Bu kod 10 dakika boyunca geçerlidir.</p></div>`;
    let delivered = await sendViaHttpsEmailProviders(rawEmail, pName, `Zyvora Play Şifre Sıfırlama Kodu: ${code}`, resetHtml);
    // 2) Gmail SMTP (yerel veya SMTP açık sunucu)
    if (!delivered) {
      delivered = await deliverPasswordResetCode(rawEmail, code, pName);
    }
    // 3) Güvenlik gereği kod ASLA ekranda gösterilmez — yalnızca gerçek Gmail'e iletilir!
    if (!delivered || !delivered.ok) {
      pendingPasswordResets.delete(rawEmail);
      const hasAnyHttps = !!(process.env.GMAIL_WEBHOOK_URL || process.env.BREVO_API_KEY || process.env.RESEND_API_KEY);
      const errMsg = !hasAnyHttps
        ? 'Gmail gönderim servisi Railway Variables içinde henüz tanımlı değil (GMAIL_WEBHOOK_URL eklenmeli).'
        : `Gmail e-postası gönderilemedi (${(delivered && delivered.error) || 'MAIL_FAILED'}). GMAIL_WEBHOOK_URL izinlerini kontrol et.`;
      console.warn('[Auth] Forgot mail gonderilemedi:', errMsg);
      return sendJson(res, 502, { ok: false, error: errMsg });
    }
    return sendJson(res, 200, { ok: true, email: rawEmail, delivery: delivered.delivery || 'gmail', message: delivered.message });
  }

  if (pathname === '/api/auth/forgot/verify-code') {
    const _rl = checkHttpRateLimit(req, 'auth_forgot_ver', 12, 600000);
    if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla kod denemesi yapıldı. Lütfen biraz bekleyin.' });
    const rawEmail = String(body.email || '').trim().toLowerCase();
    const code = String(body.code || '').replace(/\D/g, '').trim();
    const entry = pendingPasswordResets.get(rawEmail);
    if (!entry) {
      return sendJson(res, 400, { ok: false, error: 'Aktif şifre sıfırlama kodu bulunamadı. Lütfen tekrar kod iste.' });
    }
    if (Date.now() > entry.expiresAt) {
      pendingPasswordResets.delete(rawEmail);
      return sendJson(res, 400, { ok: false, error: 'Doğrulama kodunun süresi doldu. Lütfen yeni kod iste.' });
    }
    entry.attempts = (entry.attempts || 0) + 1;
    if (entry.attempts > 5) {
      pendingPasswordResets.delete(rawEmail);
      return sendJson(res, 429, { ok: false, error: 'Çok fazla hatalı deneme! Lütfen yeni kod iste.' });
    }
    if (entry.code !== code) {
      return sendJson(res, 400, { ok: false, error: 'Doğrulama kodu hatalı! Lütfen Gmail gelen kutundaki 6 haneli kodu kontrol et.' });
    }
    entry.verified = true;
    entry.resetToken = crypto.randomBytes(24).toString('hex');
    entry.expiresAt = Date.now() + 10 * 60 * 1000;
    return sendJson(res, 200, { ok: true, resetToken: entry.resetToken, message: '✅ Kod doğrulandı! Şimdi yeni şifreni belirleyebilirsin.' });
  }

  if (pathname === '/api/auth/forgot/reset-password') {
    const rawEmail = String(body.email || '').trim().toLowerCase();
    const resetToken = String(body.resetToken || '').trim();
    const newPassword = String(body.newPassword || '');
    const confirmPassword = String(body.confirmPassword || '');
    const entry = pendingPasswordResets.get(rawEmail);
    if (!entry || !entry.verified || !entry.resetToken || entry.resetToken !== resetToken) {
      return sendJson(res, 400, { ok: false, error: 'Doğrulama oturumu geçersiz veya süresi dolmuş. Lütfen tekrar kod iste.' });
    }
    if (Date.now() > entry.expiresAt) {
      pendingPasswordResets.delete(rawEmail);
      return sendJson(res, 400, { ok: false, error: 'Şifre sıfırlama süresi doldu. Lütfen tekrar kod iste.' });
    }
    if (newPassword.length < 6 || newPassword.length > 40) {
      return sendJson(res, 400, { ok: false, error: 'Yeni şifre en az 6, en fazla 40 karakter olmalıdır.' });
    }
    if (newPassword !== confirmPassword) {
      return sendJson(res, 400, { ok: false, error: 'Yeni şifreler eşleşmiyor! Lütfen iki kutuya da aynı şifreyi yaz.' });
    }
    const rec = await storeGetUserByEmail(rawEmail);
    if (!rec) {
      pendingPasswordResets.delete(rawEmail);
      return sendJson(res, 404, { ok: false, error: 'Hesap bulunamadı.' });
    }
    rec.passwordHash = hashPassword(newPassword);
    rec.token = generateSessionToken();
    rec.updatedAt = Date.now();
    await storeUpsertUser(rec);
    await storeAppendLoginLog('SIFRE_Y', rec.email, rec.profile);
    pendingPasswordResets.delete(rawEmail);
    return sendJson(res, 200, { ok: true, email: rec.email, message: '✅ Şifren başarıyla güncellendi! Şimdi yeni şifrenle giriş yapabilirsin.' });
  }

  // V288: Google Play self-service account deletion (in-app token OR web email+password)
  if (pathname === '/api/auth/delete-account') {
    const _rl = checkHttpRateLimit(req, 'auth_delete', 5, 600000);
    if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla deneme yapıldı. Lütfen birkaç dakika sonra tekrar deneyin.' });
    const confirmFlag = body.confirm === true || String(body.confirmText || '').trim().toUpperCase() === 'SİL' || String(body.confirmText || '').trim().toUpperCase() === 'SIL';
    if (!confirmFlag) {
      return sendJson(res, 400, { ok: false, error: 'Hesap silme işlemini onaylamanız gerekiyor.' });
    }
    let entry = null;
    const token = String(body.token || '').trim();
    if (token) {
      entry = await storeGetUserByToken(token);
      if (!entry) return sendJson(res, 401, { ok: false, error: 'Oturum doğrulanamadı. Lütfen tekrar giriş yapın.' });
    } else {
      const rawEmail = String(body.email || '').trim().toLowerCase();
      const pass = String(body.password || '');
      if (!isValidGmail(rawEmail) || !pass) {
        return sendJson(res, 400, { ok: false, error: 'Geçerli Gmail adresi ve şifre girin.' });
      }
      entry = await storeGetUserByEmail(rawEmail);
      if (!entry || !verifyPassword(pass, entry.passwordHash)) {
        return sendJson(res, 401, { ok: false, error: 'Gmail adresi veya şifre hatalı.' });
      }
    }
    const targetId = formatAzPlayerId(entry && entry.profile && entry.profile.id);
    if (!targetId) return sendJson(res, 400, { ok: false, error: 'Hesap kimliği bulunamadı.' });
    const delRes = await permanentlyDeletePlayerAccountById(targetId);
    if (!delRes || !delRes.ok) {
      return sendJson(res, 400, { ok: false, error: (delRes && delRes.error) || 'Hesap silinemedi.' });
    }
    return sendJson(res, 200, { ok: true, message: 'Hesabınız ve ilişkili verileriniz kalıcı olarak silindi.' });
  }

  // V288: Google Play UGC & Child Safety (CSAE) in-app report endpoint
  if (pathname === '/api/auth/report' || pathname === '/api/report') {
    const _rl = checkHttpRateLimit(req, 'ugc_report', 10, 600000);
    if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla şikayet gönderildi. Lütfen biraz bekleyin.' });
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Şikayet göndermek için giriş yapmanız gerekir.' });
    const reporter = await storeGetUserByToken(token);
    if (!reporter || !reporter.profile) {
      return sendJson(res, 401, { ok: false, error: 'Oturum doğrulanamadı.' });
    }
    const ALLOWED_CATS = {
      hakaret: 'Hakaret / Küfür',
      taciz: 'Taciz / Rahatsız Etme',
      spam: 'Spam / Dolandırıcılık',
      uygunsuz_icerik: 'Uygunsuz Profil veya Ses',
      cocuk_guvenligi: 'Çocuk Güvenliği İhlali (CSAE)',
      diger: 'Diğer Kural İhlali'
    };
    const catKey = String(body.category || 'diger').trim().toLowerCase();
    const catLabel = ALLOWED_CATS[catKey] || ALLOWED_CATS.diger;
    const targetId = formatAzPlayerId(body.targetId || '') || String(body.targetId || '').trim().slice(0, 40);
    const targetName = String(body.targetName || 'Bilinmeyen Oyuncu').trim().slice(0, 60);
    const details = String(body.details || '').trim().slice(0, 500);
    const context = String(body.context || 'app').trim().slice(0, 40);
    if (!targetId) return sendJson(res, 400, { ok: false, error: 'Şikayet edilecek oyuncu seçilmedi.' });

    // V291: Mandatory evidence enforcement (photo or <= 60s video uploaded via /api/report-evidence)
    const evidenceId = String(body.evidenceId || '').trim();
    const evMeta = evidenceId ? reportEvidenceRegistry.get(evidenceId) : null;
    const reporterKey = formatAzPlayerId(reporter.profile.id) || String(reporter.profile.id || '');
    if (!evMeta || evMeta.reporterId !== reporterKey) {
      return sendJson(res, 400, { ok: false, error: 'Şikayet oluşturmak için zorunlu kanıt (fotoğraf veya en fazla 1 dakikalık video) yüklemelisiniz.' });
    }
    if (evMeta.kind === 'video' && (!evMeta.durationSec || evMeta.durationSec > 60.5)) {
      return sendJson(res, 400, { ok: false, error: 'Kanıt videosu en fazla 1 dakika (60 saniye) olabilir.' });
    }
    const evidenceUrl = `/api/report-evidence/${evMeta.fileName}`;

    const reportRecord = {
      id: 'RPT-' + Date.now().toString(36).toUpperCase() + '-' + Math.floor(100 + Math.random() * 900),
      createdAt: Date.now(),
      priority: catKey === 'cocuk_guvenligi' ? 'URGENT_CSAE' : 'NORMAL',
      category: catKey,
      categoryLabel: catLabel,
      context,
      reporterId: reporter.profile.id || '',
      reporterName: reporter.profile.name || 'Oyuncu',
      targetId,
      targetName,
      details,
      evidenceId: evMeta.id,
      evidenceType: evMeta.kind,
      evidenceDurationSec: evMeta.durationSec || 0,
      evidenceUrl
    };
    try {
      const rptPath = path.join(__dirname, 'reports.json');
      let list = [];
      try {
        if (fs.existsSync(rptPath)) {
          const parsed = JSON.parse(fs.readFileSync(rptPath, 'utf8'));
          if (Array.isArray(parsed)) list = parsed;
        }
      } catch {}
      list.push(reportRecord);
      if (list.length > 500) list = list.slice(-500);
      fs.writeFileSync(rptPath, JSON.stringify(list, null, 2), 'utf8');
    } catch (e) {
      console.error('[Report] Save error:', e.message);
    }
    try {
      const sbCfg = getSupabaseConfig();
      if (sbCfg && sbCfg.enabled && typeof sbRequest === 'function') {
        sbRequest('zyvora_reports', 'POST', '', {
          id: reportRecord.id,
          created_at: new Date(reportRecord.createdAt).toISOString(),
          priority: reportRecord.priority,
          category: reportRecord.category,
          context: reportRecord.context,
          reporter_id: reportRecord.reporterId,
          target_id: reportRecord.targetId,
          details: reportRecord.details,
          evidence_url: reportRecord.evidenceUrl,
          evidence_type: reportRecord.evidenceType
        }).catch(() => {});
      }
    } catch {}
    // Notify online staff in real time via support-msg channel
    try {
      if (globalIoRef) {
        const prefix = catKey === 'cocuk_guvenligi' ? '🚨 [ACİL CSAE ŞİKAYET]' : '🚩 [ŞİKAYET]';
        globalIoRef.emit('support-msg', {
          ticket: {
            id: reportRecord.id,
            staffOnly: true,
            fromId: reportRecord.reporterId,
            fromName: reportRecord.reporterName,
            subject: `${prefix} ${targetName} (${targetId})`,
            text: `Kategori: ${catLabel} | Alan: ${context} | Kanıt: ${evMeta.kind === 'video' ? 'Video (' + evMeta.durationSec + ' sn)' : 'Fotoğraf'} -> ${evidenceUrl}${details ? ' | Açıklama: ' + details : ''}`,
            ts: reportRecord.createdAt
          }
        });
      }
    } catch {}
    return sendJson(res, 200, { ok: true, reportId: reportRecord.id, message: 'Şikayetiniz alındı ve moderasyon ekibine iletildi.' });
  }

  if (pathname === '/api/auth/session') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const entry = await storeGetUserByToken(token);
    if (!entry) return sendJson(res, 401, { ok: false, error: 'Oturum süresi dolmuş, tekrar giriş yapın.' });
    if (isAccountPermanentlyDeleted(entry.email, entry.profile && entry.profile.id)) {
      return sendJson(res, 403, { ok: false, error: '🚫 Bu hesap yetkili tarafından kalıcı olarak silinmiştir.' });
    }
    ensureProfileBonds(entry.profile);
    const refChanged = ensureProfileReferralAndStreak(entry.profile, entry.email);
    if (enforceServerVipExpiration(entry.profile) || refChanged) {
      entry.updatedAt = Date.now();
      await storeUpsertUser(entry);
    }
    if (typeof getMgCachedGold === 'function' && entry.profile && entry.profile.id) {
      const mgG = getMgCachedGold(entry.profile.id);
      if (typeof mgG === 'number') entry.profile.gold = mgG;
    }
    await enrichProfileBondsWithPhotos(entry.profile);
    return sendJson(res, 200, { ok: true, email: entry.email, profile: entry.profile });
  }

  if (pathname === '/api/auth/sync') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const peekRec = await storeGetUserByToken(token);
    if (!peekRec) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    const lockKey = peekRec.email || (peekRec.profile && peekRec.profile.id) || token;
    return withUserLocks([lockKey], async () => {
      const rec = await storeGetUserByToken(token);
      if (!rec) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
      if (isAccountPermanentlyDeleted(rec.email, rec.profile && rec.profile.id)) {
        return sendJson(res, 403, { ok: false, error: '🚫 Bu hesap kalıcı olarak silinmiştir.' });
      }
      const prevProfile = rec.profile || {};
      ensureProfileReferralAndStreak(prevProfile, rec.email);
      const prevStarterClaimed = Boolean(prevProfile.starterPackClaimed);
      rec.profile = sanitizeIncomingProfile(body.profile, prevProfile.name, prevProfile.avatar, prevProfile.bio, prevProfile.id, rec.email);
      if (prevStarterClaimed) rec.profile.starterPackClaimed = true;
      // Server-authoritative staff special frames (normal users cannot spoof/assign staff frames via client sync!)
      const _prevSf = Array.isArray(prevProfile.specialFrames)
        ? Array.from(new Set(prevProfile.specialFrames.filter(x => x === 'admin_lion' || x === 'admin_wolf' || x === 'zyvora_yetkili')))
        : [];
      rec.profile.specialFrames = _prevSf;
      if ((rec.profile.equippedVipFrame === 'admin_lion' || rec.profile.equippedVipFrame === 'admin_wolf' || rec.profile.equippedVipFrame === 'zyvora_yetkili') && !_prevSf.includes(rec.profile.equippedVipFrame)) {
        rec.profile.equippedVipFrame = rec.profile.vipLevel > 0 ? rec.profile.vipLevel : 0;
      }
      // Server-authoritative referral, streak, bond & friend-request fields (never allow stale client sync to overwrite!)
      rec.profile.referralCode = prevProfile.referralCode || rec.profile.referralCode;
      rec.profile.referredBy = prevProfile.referredBy || rec.profile.referredBy || '';
      rec.profile.referredByCode = prevProfile.referredByCode || rec.profile.referredByCode || '';
      rec.profile.referralStats = prevProfile.referralStats || rec.profile.referralStats;
      rec.profile.referralProgress = prevProfile.referralProgress || rec.profile.referralProgress;
      rec.profile.loginStreak = prevProfile.loginStreak || rec.profile.loginStreak;
      ensureProfileBonds(prevProfile);
      // Monotonic XP guard: player XP never drops due to stale client sync
      rec.profile.xp = Math.max(Number(prevProfile.xp || 0), Number(rec.profile.xp || 0));
      rec.profile.cpBond = prevProfile.cpBond;
      rec.profile.closeFriends = prevProfile.closeFriends;
      rec.profile.cpFrameSelection = prevProfile.cpFrameSelection;
      rec.profile.friendFrameSelection = prevProfile.friendFrameSelection;
      rec.profile.closedBondProposalIds = prevProfile.closedBondProposalIds;
      rec.profile.bondProposals = prevProfile.bondProposals;
      rec.profile.pendingFriendRequests = prevProfile.pendingFriendRequests;
      rec.profile.profileVisitors = Array.isArray(prevProfile.profileVisitors) ? prevProfile.profileVisitors : [];
      rec.profile.profileVisitorsLastSeenAt = Number(prevProfile.profileVisitorsLastSeenAt || 0);
      if (typeof getMgCachedGold === 'function' && rec.profile && rec.profile.id) {
        const mgG = getMgCachedGold(rec.profile.id);
        if (typeof mgG === 'number') {
          rec.profile.gold = mgG;
        } else if (typeof syncMgCacheExternalGold === 'function') {
          syncMgCacheExternalGold(rec.profile.id, rec.profile.gold);
        }
      }
      ensureProfileBonds(rec.profile);
      enforceServerVipExpiration(rec.profile);
      rec.updatedAt = Date.now();
      await storeUpsertUser(rec);
      return sendJson(res, 200, { ok: true });
    });
  }

  if (pathname === '/api/auth/claim-streak') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const rec = await storeGetUserByToken(token);
    if (!rec || !rec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    ensureProfileReferralAndStreak(rec.profile, rec.email);
    enforceServerVipExpiration(rec.profile);
    const { todayKey, weekKey, dayOfWeek } = getGmt3DateKeys();
    const st = rec.profile.loginStreak;
    // Yeni hafta (Pazartesi) basladiysa seri 0'dan baslar
    const sameWeek = st.weekKey === weekKey;
    const prevClaimedThisWeek = sameWeek ? Math.max(0, Math.min(7, Number(st.day) || 0)) : 0;
    if (sameWeek && st.lastClaimDate === todayKey) {
      return sendJson(res, 200, { ok: false, alreadyClaimed: true, error: 'Bugünkü giriş serisi ödülünü zaten aldın!', profile: rec.profile });
    }
    if (prevClaimedThisWeek >= 7) {
      return sendJson(res, 200, { ok: false, alreadyClaimed: true, error: 'Bu haftanın tüm 7 günlük ödüllerini aldın! Pazartesi yeniden başlar.', profile: rec.profile });
    }
    // Hafta icinde kaldigi gunden devam eder (or. Pazartesi aldi, Sali girmedi, Carsamba gelince 2. gun odulunu alir)
    const nextDay = Math.min(7, prevClaimedThisWeek + 1);
    const missedDays = Math.max(0, dayOfWeek - nextDay);
    const reward = DAILY_STREAK_REWARDS[nextDay - 1] || DAILY_STREAK_REWARDS[0];
    if (reward.gold > 0) {
      rec.profile.gold = Math.max(0, Number(rec.profile.gold) || 0) + reward.gold;
      if (typeof syncMgCacheExternalGold === 'function' && rec.profile.id) syncMgCacheExternalGold(rec.profile.id, rec.profile.gold);
    }
    if (reward.diamonds > 0) {
      rec.profile.diamonds = Math.max(0, Number(rec.profile.diamonds) || 0) + reward.diamonds;
    }
    if (reward.vipLevel > 0 && reward.vipHours > 0) {
      const addMs = reward.vipHours * 60 * 60 * 1000;
      const curLv = Math.max(0, Math.floor(Number(rec.profile.vipLevel) || 0));
      if (curLv < reward.vipLevel) {
        rec.profile.vipLevel = reward.vipLevel;
        rec.profile.isVip = true;
        rec.profile.vipExpiresAt = Date.now() + addMs;
        if (!rec.profile.equippedVipFrame || rec.profile.equippedVipFrame === 0) rec.profile.equippedVipFrame = reward.vipLevel;
        if (!rec.profile.equippedChatBubble || rec.profile.equippedChatBubble === 0) rec.profile.equippedChatBubble = reward.vipLevel;
      } else if (curLv === reward.vipLevel) {
        rec.profile.vipExpiresAt = Math.max(Date.now(), Number(rec.profile.vipExpiresAt) || 0) + addMs;
      }
      // If player already has VIP > 3, keep their higher VIP intact while still granting 100 diamonds
    }
    rec.profile.loginStreak = {
      weekKey,
      day: nextDay,
      lastClaimDate: todayKey,
      totalClaims: (Number(st.totalClaims) || 0) + 1,
      missedDays
    };
    rec.updatedAt = Date.now();
    await storeUpsertUser(rec);
    return sendJson(res, 200, { ok: true, claimedDay: nextDay, reward, todayKey, profile: rec.profile });
  }

  if (pathname === '/api/auth/exchange-diamonds') {
    const DIAMOND_TO_GOLD_PACKS = [
      { id: 'd2g_1',  diamonds: 100,   gold: 6000,      title: 'Başlangıç Altın' },
      { id: 'd2g_2',  diamonds: 250,   gold: 15000,     title: 'Bronz Kese' },
      { id: 'd2g_3',  diamonds: 500,   gold: 45000,     title: 'Gümüş Sandık' },
      { id: 'd2g_4',  diamonds: 1000,  gold: 120000,    title: 'Altın Kasa' },
      { id: 'd2g_5',  diamonds: 2000,  gold: 360000,    title: 'VIP Hazine' },
      { id: 'd2g_6',  diamonds: 3500,  gold: 720000,    title: 'Şövalye Kasası' },
      { id: 'd2g_7',  diamonds: 5000,  gold: 1800000,   title: 'Dük Hazinesi' },
      { id: 'd2g_8',  diamonds: 7500,  gold: 2700000,   title: 'Prens Serveti' },
      { id: 'd2g_9',  diamonds: 10000, gold: 4200000,   title: 'Kraliyet Altını' },
      { id: 'd2g_10', diamonds: 15000, gold: 12000000,  title: 'Sultan Hazinesi' },
      { id: 'd2g_11', diamonds: 25000, gold: 30000000,  title: 'Efsanevi Servet' },
      { id: 'd2g_12', diamonds: 50000, gold: 150000000, title: 'İmparator Hazinesi' }
    ];
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı. Lütfen tekrar giriş yap.' });
    const rec = await storeGetUserByToken(token);
    if (!rec || !rec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    const packId = String(body.packId || '').trim();
    const pack = DIAMOND_TO_GOLD_PACKS.find(p => p.id === packId);
    if (!pack) return sendJson(res, 400, { ok: false, error: 'Geçersiz dönüştürme paketi.' });
    const curDiamonds = Math.max(0, Math.floor(Number(rec.profile.diamonds) || 0));
    if (curDiamonds < pack.diamonds) {
      return sendJson(res, 400, {
        ok: false,
        error: `Yetersiz Elmas! Bu paket için ${pack.diamonds.toLocaleString('tr-TR')} Elmas gerekli (Mevcut: ${curDiamonds.toLocaleString('tr-TR')} Elmas).`,
        diamonds: curDiamonds,
        gold: Math.max(0, Math.floor(Number(rec.profile.gold) || 0))
      });
    }
    rec.profile.diamonds = curDiamonds - pack.diamonds;
    rec.profile.gold = Math.max(0, Math.floor(Number(rec.profile.gold) || 0)) + pack.gold;
    if (typeof syncMgCacheExternalGold === 'function' && rec.profile.id) syncMgCacheExternalGold(rec.profile.id, rec.profile.gold);
    rec.updatedAt = Date.now();
    await storeUpsertUser(rec);
    // Sync live connected socket presence if online
    for (const u of users.values()) {
      if (u && u.id && rec.profile.id && String(u.id).toUpperCase() === String(rec.profile.id).toUpperCase()) {
        u.diamonds = rec.profile.diamonds;
        u.gold = rec.profile.gold;
      }
    }
    console.log(`[Shop] Elmas->Altin takasi: ${rec.profile.id} (-${pack.diamonds} Elmas, +${pack.gold} Altin)`);
    return sendJson(res, 200, {
      ok: true,
      pack,
      diamonds: rec.profile.diamonds,
      gold: rec.profile.gold,
      profile: rec.profile
    });
  }

  if (pathname === '/api/auth/referral-status') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const rec = await storeGetUserByToken(token);
    if (!rec || !rec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    const changed = ensureProfileReferralAndStreak(rec.profile, rec.email);
    const vipExp = enforceServerVipExpiration(rec.profile);
    if (changed || vipExp) {
      rec.updatedAt = Date.now();
      await storeUpsertUser(rec);
    }
    const { todayKey, weekKey, dayOfWeek } = getGmt3DateKeys();
    if (rec.profile.loginStreak.weekKey !== weekKey) {
      rec.profile.loginStreak.weekKey = weekKey;
      rec.profile.loginStreak.day = 0;
      rec.profile.loginStreak.lastClaimDate = '';
      rec.profile.loginStreak.missedDays = Math.max(0, dayOfWeek - 1);
      rec.updatedAt = Date.now();
      await storeUpsertUser(rec);
    } else {
      const claimedTodaySrv = rec.profile.loginStreak.lastClaimDate === todayKey;
      const calcMissed = Math.max(0, (dayOfWeek - (claimedTodaySrv ? 0 : 1)) - (Number(rec.profile.loginStreak.day) || 0));
      if (rec.profile.loginStreak.missedDays !== calcMissed) {
        rec.profile.loginStreak.missedDays = calcMissed;
        rec.updatedAt = Date.now();
        await storeUpsertUser(rec);
      }
    }
    return sendJson(res, 200, {
      ok: true,
      todayKey,
      weekKey,
      dayOfWeek,
      referralCode: rec.profile.referralCode,
      referredBy: rec.profile.referredBy,
      referredByCode: rec.profile.referredByCode,
      referralStats: rec.profile.referralStats,
      referralProgress: rec.profile.referralProgress,
      loginStreak: rec.profile.loginStreak,
      gold: rec.profile.gold,
      diamonds: rec.profile.diamonds,
      vipLevel: rec.profile.vipLevel,
      vipExpiresAt: rec.profile.vipExpiresAt
    });
  }

  if (pathname === '/api/auth/referral-progress') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const rec = await storeGetUserByToken(token);
    if (!rec || !rec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    ensureProfileReferralAndStreak(rec.profile, rec.email);
    const prog = rec.profile.referralProgress;
    let dirty = false;
    const addSec = Math.max(0, Math.min(120, Math.floor(Number(body.addVoiceSeconds) || 0)));
    if (addSec > 0 && !prog.rewarded) {
      prog.voiceSeconds = Math.min(REFERRAL_VOICE_TARGET_SEC, (Number(prog.voiceSeconds) || 0) + addSec);
      dirty = true;
    }
    const gameKey = String(body.playedGame || '').trim().toLowerCase();
    if (gameKey && VALID_REFERRAL_GAMES.has(gameKey) && !prog.rewarded) {
      if (!prog.playedGames.includes(gameKey)) {
        prog.playedGames.push(gameKey);
        dirty = true;
      }
    }
    let rewardedNow = false;
    if (rec.profile.referredBy && !prog.rewarded && (prog.voiceSeconds >= REFERRAL_VOICE_TARGET_SEC || prog.playedGames.length >= REFERRAL_GAMES_TARGET)) {
      prog.rewarded = true;
      prog.rewardedAt = Date.now();
      rec.profile.gold = Math.max(0, Number(rec.profile.gold) || 0) + REFERRAL_REWARD_GOLD;
      if (typeof syncMgCacheExternalGold === 'function' && rec.profile.id) syncMgCacheExternalGold(rec.profile.id, rec.profile.gold);
      rewardedNow = true;
      dirty = true;
      // Credit inviter 10,000 Gold as well!
      try {
        const inviter = await storeGetUserByPlayerId(rec.profile.referredBy);
        if (inviter && inviter.profile && inviter.profile.id !== rec.profile.id) {
          ensureProfileReferralAndStreak(inviter.profile, inviter.email);
          inviter.profile.gold = Math.max(0, Number(inviter.profile.gold) || 0) + REFERRAL_REWARD_GOLD;
          if (typeof syncMgCacheExternalGold === 'function' && inviter.profile.id) syncMgCacheExternalGold(inviter.profile.id, inviter.profile.gold);
          inviter.profile.referralStats.completedCount = (Number(inviter.profile.referralStats.completedCount) || 0) + 1;
          inviter.profile.referralStats.totalEarnedGold = (Number(inviter.profile.referralStats.totalEarnedGold) || 0) + REFERRAL_REWARD_GOLD;
          const item = (inviter.profile.referralStats.invitedList || []).find(x => x && x.id === rec.profile.id);
          if (item) item.rewarded = true;
          inviter.updatedAt = Date.now();
          await storeUpsertUser(inviter);
          if (global._zyvoraNotifyReferralReward) {
            global._zyvoraNotifyReferralReward(inviter.profile.id, {
              role: 'inviter',
              friendName: rec.profile.name || 'Arkadaşın',
              goldAdded: REFERRAL_REWARD_GOLD,
              newGold: inviter.profile.gold,
              referralStats: inviter.profile.referralStats
            });
          }
        }
      } catch (e) { console.warn('[Referral] Inviter reward err:', e.message); }
    }
    if (dirty) {
      rec.updatedAt = Date.now();
      await storeUpsertUser(rec);
    }
    return sendJson(res, 200, {
      ok: true,
      rewardedNow,
      goldAdded: rewardedNow ? REFERRAL_REWARD_GOLD : 0,
      gold: rec.profile.gold,
      referralProgress: prog
    });
  }


  // --- V160 ATOMIC CP, YAKIN DOST, FRIEND REQUEST & PUBLIC PROFILE API ---
  if (pathname === '/api/auth/bond-propose') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const peekRec = await storeGetUserByToken(token);
    if (!peekRec || !peekRec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    const type = body.type === 'cp' ? 'cp' : (body.type === 'friend' ? 'friend' : '');
    const targetId = normPlayerIdUpper(body.targetId);
    if (!type || !targetId) return sendJson(res, 400, { ok: false, error: 'Geçersiz teklif bilgisi.' });
    if (normPlayerIdUpper(peekRec.profile.id) === targetId) {
      return sendJson(res, 400, { ok: false, error: 'Kendine teklif gönderemezsin.' });
    }
    const peekTarget = await findUserRecordByPlayerId(targetId);
    if (!peekTarget || !peekTarget.profile) {
      return sendJson(res, 404, { ok: false, error: 'Oyuncu bulunamadı.' });
    }
    return withUserLocks([peekRec.email, peekTarget.email], async () => {
      const rec = await storeGetUserByToken(token);
      if (!rec || !rec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
      const targetRec = await findUserRecordByPlayerId(targetId);
      if (!targetRec || !targetRec.profile) return sendJson(res, 404, { ok: false, error: 'Oyuncu bulunamadı.' });
      ensureProfileBonds(rec.profile);
      ensureProfileBonds(targetRec.profile);
      const myId = normPlayerIdUpper(rec.profile.id);
      const cost = type === 'cp' ? BOND_COST_CP : BOND_COST_FRIEND;
      if (type === 'cp') {
        if (rec.profile.cpBond) return sendJson(res, 400, { ok: false, error: 'Zaten bir CP eşin var! (Limit: 1 CP)' });
        if (targetRec.profile.cpBond) return sendJson(res, 400, { ok: false, error: 'Bu oyuncunun zaten bir CP eşi var!' });
      } else {
        if (rec.profile.closeFriends.length >= BOND_MAX_FRIENDS) return sendJson(res, 400, { ok: false, error: 'En fazla 3 Yakın Dostun olabilir!' });
        if (targetRec.profile.closeFriends.length >= BOND_MAX_FRIENDS) return sendJson(res, 400, { ok: false, error: 'Bu oyuncunun Yakın Dost kotası (3/3) dolu!' });
        if (rec.profile.closeFriends.some(f => normPlayerIdUpper(f.partnerId) === targetId)) {
          return sendJson(res, 400, { ok: false, error: 'Bu oyuncu zaten Yakın Dostun!' });
        }
        if (rec.profile.cpBond && normPlayerIdUpper(rec.profile.cpBond.partnerId) === targetId) {
          return sendJson(res, 400, { ok: false, error: 'CP eşine ayrıca Yakın Dost teklifi gönderilemez.' });
        }
      }
      const dupInMe = rec.profile.bondProposals.find(pr =>
        ((normPlayerIdUpper(pr.fromId) === myId && normPlayerIdUpper(pr.toId) === targetId) ||
         (normPlayerIdUpper(pr.fromId) === targetId && normPlayerIdUpper(pr.toId) === myId)) &&
        pr.type === type
      );
      const dupInTarget = targetRec.profile.bondProposals.find(pr =>
        ((normPlayerIdUpper(pr.fromId) === myId && normPlayerIdUpper(pr.toId) === targetId) ||
         (normPlayerIdUpper(pr.fromId) === targetId && normPlayerIdUpper(pr.toId) === myId)) &&
        pr.type === type
      );
      if (dupInMe || dupInTarget) {
        return sendJson(res, 400, { ok: false, error: 'Bu oyuncuyla zaten bekleyen bir teklif var.' });
      }
      const myGold = Number(rec.profile.gold || 0);
      if (myGold < cost) {
        return sendJson(res, 400, { ok: false, error: `Yetersiz Altın! ${type === 'cp' ? 'CP Teklifi 100.000' : 'Yakın Dost Teklifi 50.000'} Altın gerektirir.` });
      }
      rec.profile.gold = myGold - cost;
      if (typeof syncMgCacheExternalGold === 'function' && rec.profile.id) syncMgCacheExternalGold(rec.profile.id, rec.profile.gold);
      const prop = {
        id: `bp_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
        type,
        cost,
        fromId: myId,
        fromName: String(rec.profile.name || 'Oyuncu').slice(0, 40),
        fromAvatar: String(rec.profile.avatar || '🎮').slice(0, 12),
        fromPhoto: '',
        toId: targetId,
        toName: String(targetRec.profile.name || 'Oyuncu').slice(0, 40),
        toAvatar: String(targetRec.profile.avatar || '🎮').slice(0, 12),
        toPhoto: '',
        createdAt: Date.now()
      };
      rec.profile.bondProposals.push(prop);
      targetRec.profile.bondProposals.push(prop);
      rec.updatedAt = Date.now();
      targetRec.updatedAt = Date.now();
      // V160: Persist to Supabase FIRST before notifying target socket
      await Promise.all([storeUpsertUser(rec), storeUpsertUser(targetRec)]);
      if (global._zyvoraNotifyBondEvent) {
        global._zyvoraNotifyBondEvent(targetId, 'bond-proposal', {
          proposal: prop,
          bondProposals: targetRec.profile.bondProposals
        });
      }
      return sendJson(res, 200, {
        ok: true,
        proposal: prop,
        gold: rec.profile.gold,
        cpBond: rec.profile.cpBond,
        closeFriends: rec.profile.closeFriends,
        bondProposals: rec.profile.bondProposals
      });
    });
  }

  if (pathname === '/api/auth/bond-respond') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const proposalId = String(body.proposalId || '').trim();
    const accept = Boolean(body.accept);
    if (!proposalId) return sendJson(res, 400, { ok: false, error: 'Teklif kimliği eksik.' });
    const peekRec = await storeGetUserByToken(token);
    if (!peekRec || !peekRec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    ensureProfileBonds(peekRec.profile);
    const peekProp = peekRec.profile.bondProposals.find(pr => pr.id === proposalId);
    const peekMyId = normPlayerIdUpper(peekRec.profile.id);
    let otherLockEmail = '';
    if (peekProp) {
      const otherIdPeek = normPlayerIdUpper(peekProp.toId) === peekMyId ? peekProp.fromId : peekProp.toId;
      const peekOther = await findUserRecordByPlayerId(otherIdPeek);
      if (peekOther && peekOther.email) otherLockEmail = peekOther.email;
    }
    return withUserLocks([peekRec.email, otherLockEmail], async () => {
      const rec = await storeGetUserByToken(token);
      if (!rec || !rec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
      ensureProfileBonds(rec.profile);

      // V160: Hard atomic guard — NEVER allow the same proposalId to be processed/refunded twice
      if (processedBondProposalIds.has(proposalId) || rec.profile.closedBondProposalIds.includes(proposalId)) {
        const hadStray = rec.profile.bondProposals.some(pr => pr.id === proposalId);
        if (hadStray) {
          rec.profile.bondProposals = rec.profile.bondProposals.filter(pr => pr.id !== proposalId);
          rec.updatedAt = Date.now();
          await storeUpsertUser(rec);
        }
        return sendJson(res, 200, {
          ok: false,
          alreadyProcessed: true,
          error: 'Bu teklif zaten işleme alındı.',
          gold: rec.profile.gold,
          cpBond: rec.profile.cpBond,
          closeFriends: rec.profile.closeFriends,
          bondProposals: rec.profile.bondProposals
        });
      }

      const prop = rec.profile.bondProposals.find(pr => pr.id === proposalId);
      if (!prop) {
        return sendJson(res, 404, {
          ok: false,
          error: 'Teklif bulunamadı veya zaten iptal edildi.',
          gold: rec.profile.gold,
          cpBond: rec.profile.cpBond,
          closeFriends: rec.profile.closeFriends,
          bondProposals: rec.profile.bondProposals
        });
      }

      const myId = normPlayerIdUpper(rec.profile.id);
      const isTarget = normPlayerIdUpper(prop.toId) === myId;
      const isSender = normPlayerIdUpper(prop.fromId) === myId;
      if (!isTarget && !(isSender && !accept)) {
        return sendJson(res, 403, { ok: false, error: 'Bu teklife yanıt verme yetkin yok.' });
      }

      // Immediately mark proposalId as permanently processed before any async DB write
      markBondProposalProcessed(proposalId);
      rec.profile.closedBondProposalIds.push(proposalId);
      rec.profile.closedBondProposalIds = Array.from(new Set(rec.profile.closedBondProposalIds)).slice(-80);
      rec.profile.bondProposals = rec.profile.bondProposals.filter(pr => pr.id !== proposalId);

      const otherId = isTarget ? prop.fromId : prop.toId;
      const otherRec = await findUserRecordByPlayerId(otherId);
      const senderRec = isSender ? rec : otherRec;
      const targetRec = isTarget ? rec : otherRec;
      if (otherRec && otherRec.profile) {
        ensureProfileBonds(otherRec.profile);
        otherRec.profile.closedBondProposalIds.push(proposalId);
        otherRec.profile.closedBondProposalIds = Array.from(new Set(otherRec.profile.closedBondProposalIds)).slice(-80);
        otherRec.profile.bondProposals = otherRec.profile.bondProposals.filter(pr => pr.id !== proposalId);
      }

      let finalStatus = isSender && !accept ? 'cancelled' : 'rejected';
      let refundedGold = 0;
      let errMsg = '';
      if (accept && senderRec && senderRec.profile && targetRec && targetRec.profile) {
        const sp = senderRec.profile;
        const tp = targetRec.profile;
        const canAccept = prop.type === 'cp'
          ? (!sp.cpBond && !tp.cpBond)
          : (sp.closeFriends.length < BOND_MAX_FRIENDS && tp.closeFriends.length < BOND_MAX_FRIENDS && !sp.closeFriends.some(f => normPlayerIdUpper(f.partnerId) === normPlayerIdUpper(tp.id)));
        if (!canAccept) {
          errMsg = prop.type === 'cp' ? 'Taraflardan birinin zaten CP eşi var! Altın iade edildi.' : 'Yakın Dost kotası (3/3) dolmuş veya zaten dostsunuz! Altın iade edildi.';
        } else {
          const nowTs = Date.now();
          const bondForSender = {
            partnerId: normPlayerIdUpper(tp.id),
            partnerName: String(tp.name || 'Oyuncu').slice(0, 40),
            partnerAvatar: String(tp.avatar || '🎮').slice(0, 12),
            partnerPhoto: '',
            xp: 0, createdAt: nowTs, voiceSeconds: 0, gameSeconds: 0, voiceHoursPaid: 0, gameHoursPaid: 0
          };
          const bondForTarget = {
            partnerId: normPlayerIdUpper(sp.id),
            partnerName: String(sp.name || 'Oyuncu').slice(0, 40),
            partnerAvatar: String(sp.avatar || '🎮').slice(0, 12),
            partnerPhoto: '',
            xp: 0, createdAt: nowTs, voiceSeconds: 0, gameSeconds: 0, voiceHoursPaid: 0, gameHoursPaid: 0
          };
          if (prop.type === 'cp') {
            sp.closeFriends = sp.closeFriends.filter(f => normPlayerIdUpper(f.partnerId) !== normPlayerIdUpper(tp.id));
            tp.closeFriends = tp.closeFriends.filter(f => normPlayerIdUpper(f.partnerId) !== normPlayerIdUpper(sp.id));
            sp.cpBond = bondForSender;
            tp.cpBond = bondForTarget;
          } else {
            sp.closeFriends.push(bondForSender);
            tp.closeFriends.push(bondForTarget);
          }
          finalStatus = 'accepted';
        }
      }

      if (finalStatus !== 'accepted') {
        refundedGold = Number(prop.cost) || (prop.type === 'cp' ? BOND_COST_CP : BOND_COST_FRIEND);
        if (senderRec && senderRec.profile) {
          senderRec.profile.gold = Number(senderRec.profile.gold || 0) + refundedGold;
          if (typeof syncMgCacheExternalGold === 'function' && senderRec.profile.id) syncMgCacheExternalGold(senderRec.profile.id, senderRec.profile.gold);
        }
      }

      rec.updatedAt = Date.now();
      if (otherRec) {
        otherRec.updatedAt = Date.now();
        // V160: Save BOTH users to Supabase BEFORE emitting socket events
        await Promise.all([storeUpsertUser(rec), storeUpsertUser(otherRec)]);
        if (global._zyvoraNotifyBondEvent && otherRec.profile) {
          global._zyvoraNotifyBondEvent(otherRec.profile.id, 'bond-update', {
            status: finalStatus,
            type: prop.type,
            actorName: rec.profile.name || 'Oyuncu',
            refundedGold: (otherRec === senderRec) ? refundedGold : 0,
            gold: otherRec.profile.gold,
            cpBond: otherRec.profile.cpBond,
            closeFriends: otherRec.profile.closeFriends,
            bondProposals: otherRec.profile.bondProposals
          });
        }
      } else {
        await storeUpsertUser(rec);
      }
      return sendJson(res, 200, {
        ok: !errMsg,
        error: errMsg || undefined,
        status: finalStatus,
        type: prop.type,
        refundedGold: (rec === senderRec) ? refundedGold : 0,
        gold: rec.profile.gold,
        cpBond: rec.profile.cpBond,
        closeFriends: rec.profile.closeFriends,
        bondProposals: rec.profile.bondProposals
      });
    });
  }

  if (pathname === '/api/auth/bond-break') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const peekRec = await storeGetUserByToken(token);
    if (!peekRec || !peekRec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    ensureProfileBonds(peekRec.profile);
    const partnerId = normPlayerIdUpper(body.partnerId);
    const type = body.type === 'cp' ? 'cp' : 'friend';
    const targetLookupId = (type === 'cp' && peekRec.profile.cpBond) ? normPlayerIdUpper(peekRec.profile.cpBond.partnerId) : partnerId;
    const peekOther = targetLookupId ? await findUserRecordByPlayerId(targetLookupId) : null;
    return withUserLocks([peekRec.email, peekOther ? peekOther.email : ''], async () => {
      const rec = await storeGetUserByToken(token);
      if (!rec || !rec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
      ensureProfileBonds(rec.profile);
      const myId = normPlayerIdUpper(rec.profile.id);
      if (type === 'cp') {
        if (!rec.profile.cpBond || (partnerId && normPlayerIdUpper(rec.profile.cpBond.partnerId) !== partnerId)) {
          return sendJson(res, 400, { ok: false, error: 'Aktif CP bağı bulunamadı.' });
        }
        const pId = normPlayerIdUpper(rec.profile.cpBond.partnerId);
        rec.profile.cpBond = null;
        const otherRec = await findUserRecordByPlayerId(pId);
        rec.updatedAt = Date.now();
        if (otherRec && otherRec.profile) {
          ensureProfileBonds(otherRec.profile);
          if (otherRec.profile.cpBond && normPlayerIdUpper(otherRec.profile.cpBond.partnerId) === myId) {
            otherRec.profile.cpBond = null;
          }
          otherRec.updatedAt = Date.now();
          await Promise.all([storeUpsertUser(rec), storeUpsertUser(otherRec)]);
          if (global._zyvoraNotifyBondEvent) {
            global._zyvoraNotifyBondEvent(pId, 'bond-update', {
              status: 'broken', type: 'cp', actorName: rec.profile.name || 'Oyuncu',
              cpBond: otherRec.profile.cpBond, closeFriends: otherRec.profile.closeFriends, bondProposals: otherRec.profile.bondProposals
            });
          }
        } else {
          await storeUpsertUser(rec);
        }
      } else {
        const beforeLen = rec.profile.closeFriends.length;
        rec.profile.closeFriends = rec.profile.closeFriends.filter(f => normPlayerIdUpper(f.partnerId) !== partnerId);
        if (rec.profile.closeFriends.length === beforeLen) {
          return sendJson(res, 400, { ok: false, error: 'Yakın Dost bağı bulunamadı.' });
        }
        const otherRec = await findUserRecordByPlayerId(partnerId);
        rec.updatedAt = Date.now();
        if (otherRec && otherRec.profile) {
          ensureProfileBonds(otherRec.profile);
          otherRec.profile.closeFriends = otherRec.profile.closeFriends.filter(f => normPlayerIdUpper(f.partnerId) !== myId);
          otherRec.updatedAt = Date.now();
          await Promise.all([storeUpsertUser(rec), storeUpsertUser(otherRec)]);
          if (global._zyvoraNotifyBondEvent) {
            global._zyvoraNotifyBondEvent(partnerId, 'bond-update', {
              status: 'broken', type: 'friend', actorName: rec.profile.name || 'Oyuncu',
              cpBond: otherRec.profile.cpBond, closeFriends: otherRec.profile.closeFriends, bondProposals: otherRec.profile.bondProposals
            });
          }
        } else {
          await storeUpsertUser(rec);
        }
      }
      return sendJson(res, 200, {
        ok: true,
        cpBond: rec.profile.cpBond,
        closeFriends: rec.profile.closeFriends,
        bondProposals: rec.profile.bondProposals
      });
    });
  }

  if (pathname === '/api/auth/bond-xp') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const peekRec = await storeGetUserByToken(token);
    if (!peekRec || !peekRec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    const partnerId = normPlayerIdUpper(body.partnerId);
    const peekOther = partnerId ? await findUserRecordByPlayerId(partnerId) : null;
    return withUserLocks([peekRec.email, peekOther ? peekOther.email : ''], async () => {
      const rec = await storeGetUserByToken(token);
      if (!rec || !rec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
      ensureProfileBonds(rec.profile);
      const matchMe = findMatchingBondInProfile(rec.profile, partnerId);
      if (!matchMe) return sendJson(res, 200, { ok: true, bonded: false });

      const otherRec = await findUserRecordByPlayerId(partnerId);
      const matchOther = (otherRec && otherRec.profile) ? findMatchingBondInProfile(otherRec.profile, rec.profile.id) : null;

      const giftRawXp = Math.max(0, Math.floor(Number(body.giftRawXp) || 0));
      const addVoiceSeconds = Math.min(180, Math.max(0, Math.floor(Number(body.addVoiceSeconds) || 0)));
      const addGameSeconds = Math.min(180, Math.max(0, Math.floor(Number(body.addGameSeconds) || 0)));

      let xpGain = 0;
      if (giftRawXp > 0) {
        xpGain += Math.max(1, Math.round(giftRawXp * BOND_GIFT_XP_RATIO));
      }

      const bMe = matchMe.bond;
      const prevLevel = calcBondLevelInfo(bMe.xp).level;
      if (addVoiceSeconds > 0) {
        bMe.voiceSeconds = (bMe.voiceSeconds || 0) + addVoiceSeconds;
        const vHours = Math.floor(bMe.voiceSeconds / 3600);
        const paid = Number(bMe.voiceHoursPaid || 0);
        if (vHours > paid) {
          xpGain += (vHours - paid) * BOND_HOUR_XP;
          bMe.voiceHoursPaid = vHours;
        }
      }
      if (addGameSeconds > 0) {
        bMe.gameSeconds = (bMe.gameSeconds || 0) + addGameSeconds;
        const gHours = Math.floor(bMe.gameSeconds / 3600);
        const paid = Number(bMe.gameHoursPaid || 0);
        if (gHours > paid) {
          xpGain += (gHours - paid) * BOND_HOUR_XP;
          bMe.gameHoursPaid = gHours;
        }
      }
      if (xpGain > 0) bMe.xp = (bMe.xp || 0) + xpGain;
      const newLevel = calcBondLevelInfo(bMe.xp).level;

      const maxXp = matchOther ? Math.max(Number(bMe.xp || 0), Number(matchOther.bond.xp || 0)) : Number(bMe.xp || 0);
      bMe.xp = maxXp;
      const finalLevel = calcBondLevelInfo(bMe.xp).level;
      rec.updatedAt = Date.now();
      if (matchOther) {
        matchOther.bond.xp = maxXp;
        matchOther.bond.voiceSeconds = Math.max(Number(bMe.voiceSeconds || 0), Number(matchOther.bond.voiceSeconds || 0));
        matchOther.bond.gameSeconds = Math.max(Number(bMe.gameSeconds || 0), Number(matchOther.bond.gameSeconds || 0));
        bMe.voiceSeconds = matchOther.bond.voiceSeconds;
        bMe.gameSeconds = matchOther.bond.gameSeconds;
        matchOther.bond.voiceHoursPaid = Math.max(Number(bMe.voiceHoursPaid || 0), Number(matchOther.bond.voiceHoursPaid || 0));
        matchOther.bond.gameHoursPaid = Math.max(Number(bMe.gameHoursPaid || 0), Number(matchOther.bond.gameHoursPaid || 0));
        bMe.voiceHoursPaid = matchOther.bond.voiceHoursPaid;
        bMe.gameHoursPaid = matchOther.bond.gameHoursPaid;
        otherRec.updatedAt = Date.now();
        await Promise.all([storeUpsertUser(rec), storeUpsertUser(otherRec)]);
        if (xpGain > 0 && global._zyvoraNotifyBondEvent) {
          global._zyvoraNotifyBondEvent(partnerId, 'bond-update', {
            status: 'xp', type: matchMe.type, xpGain, leveledUp: finalLevel > prevLevel, newLevel: finalLevel,
            cpBond: otherRec.profile.cpBond, closeFriends: otherRec.profile.closeFriends, bondProposals: otherRec.profile.bondProposals
          });
        }
      } else {
        await storeUpsertUser(rec);
      }
      return sendJson(res, 200, {
        ok: true,
        bonded: true,
        type: matchMe.type,
        xpGain,
        leveledUp: newLevel > prevLevel,
        newLevel,
        cpBond: rec.profile.cpBond,
        closeFriends: rec.profile.closeFriends
      });
    });
  }

  // V160: Persistent Friend Requests (Online + Offline delivery to Lobby Notifications)
  if (pathname === '/api/auth/friend-request') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const targetId = normPlayerIdUpper(body.targetId);
    if (!targetId) return sendJson(res, 400, { ok: false, error: 'Hedef oyuncu ID gerekli.' });
    const peekRec = await storeGetUserByToken(token);
    if (!peekRec || !peekRec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    const myId = normPlayerIdUpper(peekRec.profile.id);
    if (myId === targetId) return sendJson(res, 400, { ok: false, error: 'Kendine arkadaşlık isteği gönderemezsin.' });
    const peekTarget = await findUserRecordByPlayerId(targetId);
    if (!peekTarget || !peekTarget.profile) return sendJson(res, 404, { ok: false, error: 'Oyuncu bulunamadı.' });
    return withUserLocks([peekTarget.email], async () => {
      const targetRec = await findUserRecordByPlayerId(targetId);
      if (!targetRec || !targetRec.profile) return sendJson(res, 404, { ok: false, error: 'Oyuncu bulunamadı.' });
      ensureProfileBonds(targetRec.profile);
      const fromObj = {
        id: myId,
        name: String(peekRec.profile.name || 'Oyuncu').slice(0, 40),
        avatar: String(peekRec.profile.avatar || '🎮').slice(0, 12),
        avatarPhoto: '',
        bio: String(peekRec.profile.bio || '').slice(0, 140),
        createdAt: Date.now()
      };
      const exists = targetRec.profile.pendingFriendRequests.some(r => normPlayerIdUpper(r.id) === myId);
      if (!exists) {
        targetRec.profile.pendingFriendRequests.unshift(fromObj);
        targetRec.profile.pendingFriendRequests = targetRec.profile.pendingFriendRequests.slice(0, 30);
        targetRec.updatedAt = Date.now();
        await storeUpsertUser(targetRec);
      }
      if (global._zyvoraNotifyBondEvent) {
        global._zyvoraNotifyBondEvent(targetId, 'friend-request', {
          fromProfile: fromObj,
          pendingFriendRequests: targetRec.profile.pendingFriendRequests
        });
      }
      return sendJson(res, 200, { ok: true, alreadyPending: exists });
    });
  }

  if (pathname === '/api/auth/friend-respond') {
    const token = String(body.token || '').trim();
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    const fromId = normPlayerIdUpper(body.fromId);
    const accept = Boolean(body.accept);
    if (!fromId) return sendJson(res, 400, { ok: false, error: 'İstek sahibi ID gerekli.' });
    const peekRec = await storeGetUserByToken(token);
    if (!peekRec || !peekRec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    return withUserLocks([peekRec.email], async () => {
      const rec = await storeGetUserByToken(token);
      if (!rec || !rec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
      ensureProfileBonds(rec.profile);
      rec.profile.pendingFriendRequests = rec.profile.pendingFriendRequests.filter(r => normPlayerIdUpper(r.id) !== fromId);
      rec.updatedAt = Date.now();
      await storeUpsertUser(rec);
      if (accept && global._zyvoraNotifyBondEvent) {
        global._zyvoraNotifyBondEvent(fromId, 'friend-accepted', {
          byProfile: {
            id: normPlayerIdUpper(rec.profile.id),
            name: String(rec.profile.name || 'Oyuncu').slice(0, 40),
            avatar: String(rec.profile.avatar || '🎮').slice(0, 12),
            bio: String(rec.profile.bio || '').slice(0, 140)
          }
        });
      }
      return sendJson(res, 200, {
        ok: true,
        accepted: accept,
        pendingFriendRequests: rec.profile.pendingFriendRequests
      });
    });
  }

  if (pathname === '/api/auth/bond-profile') {
    const playerId = normPlayerIdUpper(body.playerId);
    if (!playerId) return sendJson(res, 400, { ok: false, error: 'playerId gerekli.' });
    const targetRec = await findUserRecordByPlayerId(playerId);
    if (!targetRec || !targetRec.profile) return sendJson(res, 200, { ok: true, cpBond: null, closeFriends: [] });
    ensureProfileBonds(targetRec.profile);
    const userMap = new Map();
    const partnerIds = new Set();
    if (targetRec.profile.cpBond && targetRec.profile.cpBond.partnerId) partnerIds.add(normPlayerIdUpper(targetRec.profile.cpBond.partnerId));
    (targetRec.profile.closeFriends || []).forEach(f => { if (f && f.partnerId) partnerIds.add(normPlayerIdUpper(f.partnerId)); });
    for (const pid of partnerIds) {
      try {
        const pr = await findUserRecordByPlayerId(pid);
        if (pr && pr.profile) userMap.set(pid, pr);
      } catch {}
    }
    return sendJson(res, 200, {
      ok: true,
      cpBond: enrichBondPublic(targetRec.profile.cpBond, userMap),
      closeFriends: targetRec.profile.closeFriends.map(f => enrichBondPublic(f, userMap))
    });
  }

  // V164: Server-validated CP & Dostluk Frame Selection (cannot spoof level or equip locked frames)
  if (pathname === '/api/auth/bond-frame-select') {
    const token = String(body.token || '').trim();
    const type = String(body.type || '').trim().toLowerCase();
    const rawTier = body.tier;
    if (!token) return sendJson(res, 401, { ok: false, error: 'Oturum bulunamadı.' });
    if (type !== 'cp' && type !== 'friend') {
      return sendJson(res, 400, { ok: false, error: 'Geçersiz çerçeve kategorisi.' });
    }
    const peekRec = await storeGetUserByToken(token);
    if (!peekRec || !peekRec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
    const lockKey = peekRec.email || peekRec.profile.id || token;
    return withUserLocks([lockKey], async () => {
      const rec = await storeGetUserByToken(token);
      if (!rec || !rec.profile) return sendJson(res, 401, { ok: false, error: 'Geçersiz oturum.' });
      ensureProfileBonds(rec.profile);

      if (type === 'cp') {
        if (!rec.profile.cpBond) {
          return sendJson(res, 403, { ok: false, error: 'Aktif bir CP bağın olmadan CP çerçevesi seçemezsin.' });
        }
        const cpLv = calcBondLevelInfo(rec.profile.cpBond.xp).level;
        const unlocked = getUnlockedBondFrameTiers(cpLv);
        if (rawTier === 'auto' || rawTier === null || rawTier === undefined || rawTier === '') {
          rec.profile.cpFrameSelection = 'auto';
        } else {
          const tierNum = Math.floor(Number(rawTier) || 0);
          if (!BOND_FRAME_TIERS.includes(tierNum) || tierNum > cpLv) {
            return sendJson(res, 403, { ok: false, error: `Bu CP çerçevesi Lv.${tierNum} seviyesinde açılır (Mevcut: Lv.${cpLv}).` });
          }
          rec.profile.cpFrameSelection = tierNum;
        }
        rec.updatedAt = Date.now();
        await storeUpsertUser(rec);
        const activeTier = rec.profile.cpFrameSelection === 'auto' ? getBondFrameTierForLevel(cpLv) : rec.profile.cpFrameSelection;
        if (globalOnlineUsersRef) {
          for (const u of globalOnlineUsersRef.values()) {
            if (u && normPlayerIdUpper(u.id) === normPlayerIdUpper(rec.profile.id)) {
              u.cpFrameSelection = rec.profile.cpFrameSelection;
              u.friendFrameSelection = rec.profile.friendFrameSelection;
            }
          }
        }
        try {
          if (globalSocketIoRef) {
            globalSocketIoRef.emit('bond-frame-updated', {
              playerId: normPlayerIdUpper(rec.profile.id),
              type: 'cp',
              cpFrameSelection: rec.profile.cpFrameSelection,
              friendFrameSelection: rec.profile.friendFrameSelection,
              activeTier,
              level: cpLv
            });
          }
        } catch {}
        return sendJson(res, 200, {
          ok: true,
          type: 'cp',
          level: cpLv,
          unlockedTiers: unlocked,
          cpFrameSelection: rec.profile.cpFrameSelection,
          friendFrameSelection: rec.profile.friendFrameSelection,
          activeTier
        });
      } else {
        if (!rec.profile.closeFriends || rec.profile.closeFriends.length === 0) {
          return sendJson(res, 403, { ok: false, error: 'Aktif bir Yakın Dost bağın olmadan Dostluk çerçevesi seçemezsin.' });
        }
        const maxFrLv = rec.profile.closeFriends.reduce((mx, f) => Math.max(mx, calcBondLevelInfo(f.xp).level), 1);
        const unlocked = getUnlockedBondFrameTiers(maxFrLv);
        if (rawTier === 'auto' || rawTier === null || rawTier === undefined || rawTier === '') {
          rec.profile.friendFrameSelection = 'auto';
        } else {
          const tierNum = Math.floor(Number(rawTier) || 0);
          if (!BOND_FRAME_TIERS.includes(tierNum) || tierNum > maxFrLv) {
            return sendJson(res, 403, { ok: false, error: `Bu Dostluk çerçevesi Lv.${tierNum} seviyesinde açılır (Mevcut: Lv.${maxFrLv}).` });
          }
          rec.profile.friendFrameSelection = tierNum;
        }
        rec.updatedAt = Date.now();
        await storeUpsertUser(rec);
        const activeTier = rec.profile.friendFrameSelection === 'auto' ? getBondFrameTierForLevel(maxFrLv) : rec.profile.friendFrameSelection;
        if (globalOnlineUsersRef) {
          for (const u of globalOnlineUsersRef.values()) {
            if (u && normPlayerIdUpper(u.id) === normPlayerIdUpper(rec.profile.id)) {
              u.cpFrameSelection = rec.profile.cpFrameSelection;
              u.friendFrameSelection = rec.profile.friendFrameSelection;
            }
          }
        }
        try {
          if (globalSocketIoRef) {
            globalSocketIoRef.emit('bond-frame-updated', {
              playerId: normPlayerIdUpper(rec.profile.id),
              type: 'friend',
              cpFrameSelection: rec.profile.cpFrameSelection,
              friendFrameSelection: rec.profile.friendFrameSelection,
              activeTier,
              level: maxFrLv
            });
          }
        } catch {}
        return sendJson(res, 200, {
          ok: true,
          type: 'friend',
          level: maxFrLv,
          unlockedTiers: unlocked,
          cpFrameSelection: rec.profile.cpFrameSelection,
          friendFrameSelection: rec.profile.friendFrameSelection,
          activeTier
        });
      }
    });
  }

  // V160: Full Live Public Profile (for clicking CP / Close Friends / any player even when offline)
  if (pathname === '/api/auth/public-profile') {
    const playerId = normPlayerIdUpper(body.playerId);
    if (!playerId) return sendJson(res, 400, { ok: false, error: 'playerId gerekli.' });
    const targetRec = await findUserRecordByPlayerId(playerId);
    if (!targetRec || !targetRec.profile) return sendJson(res, 404, { ok: false, error: 'Oyuncu bulunamadı.' });
    const tp = targetRec.profile;
    ensureProfileBonds(tp);
    const userMap = new Map();
    const partnerIds = new Set();
    if (tp.cpBond && tp.cpBond.partnerId) partnerIds.add(normPlayerIdUpper(tp.cpBond.partnerId));
    (tp.closeFriends || []).forEach(f => { if (f && f.partnerId) partnerIds.add(normPlayerIdUpper(f.partnerId)); });
    for (const pid of partnerIds) {
      try {
        const pr = await findUserRecordByPlayerId(pid);
        if (pr && pr.profile) userMap.set(pid, pr);
      } catch {}
    }
    let liveMatch = null;
    if (globalOnlineUsersRef) {
      for (const u of globalOnlineUsersRef.values()) {
        if (u && normPlayerIdUpper(u.id) === normPlayerIdUpper(tp.id)) {
          liveMatch = u;
          break;
        }
      }
    }
    const vipLv = Math.max(0, Math.min(15, Math.floor(Number(tp.vipLevel) || 0)));
    try {
      const viewerId = normPlayerIdUpper(body.viewerId || '');
      if (viewerId && viewerId !== playerId) {
        if (!global.__zyProfileVisitCooldown) global.__zyProfileVisitCooldown = new Map();
        const cdKey = `${viewerId}->${playerId}`;
        const nowMs = Date.now();
        const lastVisitMs = global.__zyProfileVisitCooldown.get(cdKey) || 0;
        if (nowMs - lastVisitMs >= 15000) {
          global.__zyProfileVisitCooldown.set(cdKey, nowMs);
          if (global.__zyProfileVisitCooldown.size > 2000) {
            const firstK = global.__zyProfileVisitCooldown.keys().next().value;
            if (firstK) global.__zyProfileVisitCooldown.delete(firstK);
          }
          let vName = String(body.viewerName || 'Oyuncu').slice(0, 32);
          let vAvatar = String(body.viewerAvatar || '🎮').slice(0, 12);
          let vPhoto = String(body.viewerAvatarPhoto || '');
          let vVip = Math.max(0, Math.min(15, Math.floor(Number(body.viewerVipLevel) || 0)));
          try {
            const vRec = await findUserRecordByPlayerId(viewerId);
            if (vRec && vRec.profile) {
              vName = String(vRec.profile.name || vName);
              vAvatar = String(vRec.profile.avatar || vAvatar);
              vPhoto = String(vRec.profile.avatarPhoto || vPhoto);
              vVip = Math.max(0, Math.min(15, Math.floor(Number(vRec.profile.vipLevel) || vVip)));
            }
          } catch {}
          if (!Array.isArray(tp.profileVisitors)) tp.profileVisitors = [];
          const existingIdx = tp.profileVisitors.findIndex(v => v && normPlayerIdUpper(v.id) === viewerId);
          const prevCount = existingIdx >= 0 ? Math.max(1, Number(tp.profileVisitors[existingIdx].visitCount || 1)) : 0;
          const entry = {
            id: viewerId,
            name: vName,
            avatar: vAvatar,
            avatarPhoto: vPhoto,
            vipLevel: vVip,
            visitedAt: nowMs,
            visitCount: prevCount + 1
          };
          if (existingIdx >= 0) tp.profileVisitors.splice(existingIdx, 1);
          tp.profileVisitors.unshift(entry);
          if (tp.profileVisitors.length > 20) tp.profileVisitors.length = 20;
          targetRec.updatedAt = nowMs;
          await storeUpsertUser(targetRec).catch(() => {});
          const lastSeenAt = Number(tp.profileVisitorsLastSeenAt || 0);
          const unseenCount = tp.profileVisitors.filter(v => v && Number(v.visitedAt || 0) > lastSeenAt).length;
          if (globalOnlineUsersRef && globalIoRef) {
            const emitPayload = vipLv >= 5
              ? { ...entry, unseenCount, totalCount: tp.profileVisitors.length, vipLocked: false }
              : { unseenCount, totalCount: tp.profileVisitors.length, vipLocked: true, visitedAt: nowMs };
            for (const [sid, u] of globalOnlineUsersRef.entries()) {
              if (u && normPlayerIdUpper(u.id) === playerId) {
                globalIoRef.to(sid).emit('profile-visited', emitPayload);
              }
            }
          }
        }
      }
    } catch {}
    return sendJson(res, 200, {
      ok: true,
      profile: {
        id: normPlayerIdUpper(tp.id),
        name: String(tp.name || 'Oyuncu'),
        avatar: String(tp.avatar || '🎮'),
        avatarPhoto: String(tp.avatarPhoto || ''),
        coverPhoto: vipLv >= 8 ? String(tp.coverPhoto || '') : '',
        nameColor: vipLv >= 10 ? String(tp.nameColor || '') : '',
        bio: String(tp.bio || ''),
        wins: Number(tp.wins || 0),
        losses: Number(tp.losses || 0),
        xp: Number(tp.xp || 0),
        vipLevel: vipLv,
        equippedVipFrame: tp.equippedVipFrame !== undefined ? tp.equippedVipFrame : vipLv,
        equippedVipIcon: tp.equippedVipIcon,
        specialFrames: Array.isArray(tp.specialFrames) ? tp.specialFrames : [],
        founderBadgeActive: Boolean(liveMatch && liveMatch.founderBadgeActive),
        receivedGifts: (tp.receivedGifts && typeof tp.receivedGifts === 'object') ? tp.receivedGifts : {},
        giftLastSenders: (tp.giftLastSenders && typeof tp.giftLastSenders === 'object') ? tp.giftLastSenders : {},
        giftSenders: (tp.giftSenders && typeof tp.giftSenders === 'object') ? tp.giftSenders : {},
        cpBond: enrichBondPublic(tp.cpBond, userMap),
        closeFriends: tp.closeFriends.map(f => enrichBondPublic(f, userMap)),
        cpFrameSelection: tp.cpFrameSelection ?? null,
        friendFrameSelection: tp.friendFrameSelection ?? null,
        isOnline: Boolean(liveMatch),
        room: (liveMatch && liveMatch.room) ? liveMatch.room : ''
      }
    });
  }

  if (pathname === '/api/auth/profile-visitors-count') {
    const playerId = normPlayerIdUpper(body.playerId || '');
    if (!playerId) return sendJson(res, 400, { ok: false, error: 'playerId gerekli.' });
    const rec = await findUserRecordByPlayerId(playerId);
    if (!rec || !rec.profile) return sendJson(res, 404, { ok: false, error: 'Oyuncu bulunamadı.' });
    const tp = rec.profile;
    const vipLv = Math.max(0, Math.min(15, Math.floor(Number(tp.vipLevel) || 0)));
    const list = Array.isArray(tp.profileVisitors) ? tp.profileVisitors : [];
    const lastSeenAt = Number(tp.profileVisitorsLastSeenAt || 0);
    const unseenCount = list.filter(v => v && Number(v.visitedAt || 0) > lastSeenAt).length;
    return sendJson(res, 200, { ok: true, vipLevel: vipLv, unseenCount, totalCount: list.length });
  }

  if (pathname === '/api/auth/profile-visitors') {
    const playerId = normPlayerIdUpper(body.playerId || '');
    if (!playerId) return sendJson(res, 400, { ok: false, error: 'playerId gerekli.' });
    const rec = await findUserRecordByPlayerId(playerId);
    if (!rec || !rec.profile) return sendJson(res, 404, { ok: false, error: 'Oyuncu bulunamadı.' });
    const tp = rec.profile;
    const vipLv = Math.max(0, Math.min(15, Math.floor(Number(tp.vipLevel) || 0)));
    const rawAll = Array.isArray(tp.profileVisitors) ? tp.profileVisitors : [];
    const lastSeenAt = Number(tp.profileVisitorsLastSeenAt || 0);
    const unseenCount = rawAll.filter(v => v && Number(v.visitedAt || 0) > lastSeenAt).length;
    if (vipLv < 5) {
      return sendJson(res, 403, { ok: false, vipRequired: 5, vipLevel: vipLv, unseenCount, totalCount: rawAll.length, error: 'Profil ziyaretçileri VIP 5 ve üzeri üyeler içindir.' });
    }
    tp.profileVisitorsLastSeenAt = Date.now();
    storeUpsertUser(rec).catch(() => {});
    const rawList = rawAll.slice(0, 20);
    const onlineByPid = new Map();
    if (globalOnlineUsersRef) {
      for (const u of globalOnlineUsersRef.values()) {
        if (u && u.id) onlineByPid.set(normPlayerIdUpper(u.id), u);
      }
    }
    const visitors = [];
    for (const v of rawList) {
      if (!v || !v.id) continue;
      const vid = normPlayerIdUpper(v.id);
      const liveU = onlineByPid.get(vid);
      let vName = v.name || 'Oyuncu';
      let vAvatar = v.avatar || '🎮';
      let vPhoto = v.avatarPhoto || '';
      let vVip = Number(v.vipLevel || 0);
      if (liveU) {
        if (liveU.name) vName = liveU.name;
        if (liveU.avatar) vAvatar = liveU.avatar;
        if (liveU.avatarPhoto) vPhoto = liveU.avatarPhoto;
        if (typeof liveU.vipLevel === 'number') vVip = liveU.vipLevel;
      }
      visitors.push({
        id: vid,
        name: vName,
        avatar: vAvatar,
        avatarPhoto: vPhoto,
        vipLevel: Math.max(0, Math.min(15, Math.floor(vVip || 0))),
        visitedAt: Number(v.visitedAt || Date.now()),
        visitCount: Math.max(1, Number(v.visitCount || 1)),
        isOnline: Boolean(liveU)
      });
    }
    const totalViews = visitors.reduce((acc, x) => acc + (x.visitCount || 1), 0);
    return sendJson(res, 200, { ok: true, vipLevel: vipLv, totalViews, visitors });
  }

  return sendJson(res, 404, { ok: false, error: 'Bilinmeyen auth uç noktası.' });
}

// =========================================================
// V37 Ultra-Pro Live Server-Side YouTube Search & Stream Engine
// Uses Node.js native fetch() (auto gzip/brotli/redirects) +
// 3-Tier Live Search (youtubei JSON -> YouTube HTML -> DuckDuckGo YT)
// =========================================================
async function safeFetch(urlStr, opts = {}, timeoutMs = 7000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(urlStr, { ...opts, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

function extractVideosFromYtJson(json) {
  const out = [];
  const seen = new Set();
  const walk = (node) => {
    if (!node || typeof node !== 'object' || out.length >= 24) return;
    if (node.videoRenderer && node.videoRenderer.videoId) {
      const vr = node.videoRenderer;
      const vid = String(vr.videoId).trim();
      if (/^[a-zA-Z0-9_-]{11}$/.test(vid) && !seen.has(vid)) {
        seen.add(vid);
        const title = (vr.title && (vr.title.simpleText || (vr.title.runs && vr.title.runs.map(r => r.text).join('')))) || 'YouTube Videosu';
        const author = (vr.ownerText && vr.ownerText.runs && vr.ownerText.runs[0] && vr.ownerText.runs[0].text) ||
                       (vr.longBylineText && vr.longBylineText.runs && vr.longBylineText.runs[0] && vr.longBylineText.runs[0].text) || 'YouTube';
        const duration = (vr.lengthText && vr.lengthText.simpleText) || 'CANLI';
        const views = (vr.shortViewCountText && (vr.shortViewCountText.simpleText || (vr.shortViewCountText.runs && vr.shortViewCountText.runs.map(r => r.text).join('')))) || '';
        out.push({
          videoId: vid,
          title,
          author,
          duration,
          views,
          thumbnail: `https://i.ytimg.com/vi/${vid}/mqdefault.jpg`
        });
      }
      return;
    }
    if (Array.isArray(node)) { for (const x of node) walk(x); }
    else { for (const k of Object.keys(node)) walk(node[k]); }
  };
  walk(json);
  return out;
}

function extractJsonObjectAfter(text, marker) {
  const idx = text.indexOf(marker);
  if (idx === -1) return null;
  const start = text.indexOf('{', idx + marker.length);
  if (start === -1) return null;
  let depth = 0, inStr = false, esc = false;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (inStr) {
      if (esc) { esc = false; }
      else if (ch === '\\') { esc = true; }
      else if (ch === '"') { inStr = false; }
    } else {
      if (ch === '"') { inStr = true; }
      else if (ch === '{') { depth++; }
      else if (ch === '}') {
        depth--;
        if (depth === 0) {
          try { return JSON.parse(text.slice(start, i + 1)); } catch { return null; }
        }
      }
    }
  }
  return null;
}


// ============================================================
//  REAL-LIFE GIFT AUDIO PROXY & CACHE (/api/sfx-proxy)
// ============================================================
const sfxMemoryCache = new Map();
const SFX_SOURCE_MAP = {
  'lone_wolf_howl.mp3': 'https://archive.org/download/SSE_Library_ANIMALS/ANMLWdog_Wolf%20howls%20with%20reverb_CS_USC.mp3',
  'fierce_lion_roar_1.mp3': 'https://archive.org/download/SSE_Library_ANIMALS/ANMLWcat_Lion%20roars%20%26%20snarls%201_CS_USC.mp3',
  'fierce_lion_roar_2.mp3': 'https://archive.org/download/SSE_Library_ANIMALS/ANMLWcat_Lion%20snarls%20%26%20roars%202_CS_USC.mp3',
  'Wolf_howls.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/Wolf_howls.ogg',
  'Rallying.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/Rallying.ogg',
  'Lion_raring-sound1TamilNadu178.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/Lion_raring-sound1TamilNadu178.ogg',
  'Golden_eagle.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/Golden_eagle.ogg',
  'Buteo_jamaicensis_-_Red-tailed_Hawk_-_XC71575.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/Buteo_jamaicensis_-_Red-tailed_Hawk_-_XC71575.ogg',
  'Lamborghini_Aventador_SV_-_engine_and_exhaust_sound_(YouTube_rhVwG9PpGgQ).opus': 'https://commons.wikimedia.org/wiki/Special:FilePath/Lamborghini_Aventador_SV_-_engine_and_exhaust_sound_(YouTube_rhVwG9PpGgQ).opus',
  'Lamborghini_Huracan_Performante_-_engine_and_exhaust_sound_(YouTube_mgrAYKhz5gM).opus': 'https://commons.wikimedia.org/wiki/Special:FilePath/Lamborghini_Huracan_Performante_-_engine_and_exhaust_sound_(YouTube_mgrAYKhz5gM).opus',
  'Bugatti_Chiron_-_engine_and_exhaust_sound_(YouTube_BtBU0O3j_ZE).opus': 'https://commons.wikimedia.org/wiki/Special:FilePath/Bugatti_Chiron_-_engine_and_exhaust_sound_(YouTube_BtBU0O3j_ZE).opus',
  'WWS_MotorcycleTOMOSColibrispecialD-3.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/WWS_MotorcycleTOMOSColibrispecialD-3.ogg',
  'Cruise_ship_Albatros_ship_horn.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/Cruise_ship_Albatros_ship_horn.ogg',
  'Fireworks.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/Fireworks.ogg',
  'Apollo_8_liftoff.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/Apollo_8_liftoff.ogg',
  'Thunder.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/Thunder.ogg',
  'Campfire_sound_ambience.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/Campfire_sound_ambience.ogg',
  '02._B3-flat-trumpet.ogg': 'https://commons.wikimedia.org/wiki/Special:FilePath/02._B3-flat-trumpet.ogg'
};

async function handleSfxProxyApi(filename, res) {
  const sendErr = (code, msg) => {
    res.writeHead(code, { 'Content-Type': 'text/plain', 'Access-Control-Allow-Origin': '*' });
    res.end(msg);
  };
  const upstreamUrl = Object.prototype.hasOwnProperty.call(SFX_SOURCE_MAP, filename) ? SFX_SOURCE_MAP[filename] : '';
  if (!filename || !upstreamUrl) {
    return sendErr(400, 'Invalid audio file');
  }
  const mime = filename.endsWith('.opus') ? 'audio/ogg; codecs=opus' : filename.endsWith('.mp3') ? 'audio/mpeg' : 'audio/ogg';
  const cached = sfxMemoryCache.get(filename);
  if (cached) {
    res.writeHead(200, {
      'Content-Type': mime,
      'Content-Length': cached.length,
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'public, max-age=86400',
      'Access-Control-Allow-Origin': '*'
    });
    res.end(cached);
    return;
  }
  try {
    const resp = await fetch(upstreamUrl, {
      redirect: 'follow',
      headers: {
        'User-Agent': 'ZyvoraPlayGameRoom/1.0 (https://localhost:3000; audio-cache)'
      }
    });
    if (!resp.ok) return sendErr(502, 'Upstream audio error ' + resp.status);
    const ab = await resp.arrayBuffer();
    const buf = Buffer.from(ab);
    if (buf.length > 0 && buf.length < 12 * 1024 * 1024) {
      sfxMemoryCache.set(filename, buf);
    }
    res.writeHead(200, {
      'Content-Type': mime,
      'Content-Length': buf.length,
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'public, max-age=86400',
      'Access-Control-Allow-Origin': '*'
    });
    res.end(buf);
  } catch (e) {
    sendErr(502, 'Audio fetch failed');
  }
}

// Warm up all real gift audio files into RAM on startup so client gets <1ms instant playback!
async function warmupSfxCache() {
  const files = Object.keys(SFX_SOURCE_MAP);
  for (let i = 0; i < files.length; i += 3) {
    const batch = files.slice(i, i + 3);
    await Promise.all(batch.map(async (fn) => {
      if (sfxMemoryCache.has(fn)) return;
      try {
        const url = SFX_SOURCE_MAP[fn];
        const resp = await fetch(url, {
          redirect: 'follow',
          headers: { 'User-Agent': 'ZyvoraPlayGameRoom/1.0 (https://localhost:3000; audio-warmup)' }
        });
        if (!resp.ok) return;
        const buf = Buffer.from(await resp.arrayBuffer());
        if (buf.length > 0 && buf.length < 12 * 1024 * 1024) {
          sfxMemoryCache.set(fn, buf);
        }
      } catch {}
    }));
  }
}
setTimeout(() => { warmupSfxCache().catch(() => {}); }, 800);


async function handleYtSearchApi(q, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (!q) { res.end(JSON.stringify({ items: [] })); return; }

  const commonHeaders = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36',
    'Accept-Language': 'tr-TR,tr;q=0.9,az;q=0.8,en;q=0.7'
  };

  // Tier 1: Official YouTube Innertube JSON Search API (Zero GDPR consent wall, 250ms!)
  try {
    const r = await safeFetch('https://www.youtube.com/youtubei/v1/search?prettyPrint=false', {
      method: 'POST',
      headers: {
        ...commonHeaders,
        'Content-Type': 'application/json',
        'Origin': 'https://www.youtube.com',
        'Referer': 'https://www.youtube.com/',
        'X-YouTube-Client-Name': '1',
        'X-YouTube-Client-Version': '2.20250101.00.00'
      },
      body: JSON.stringify({
        context: {
          client: {
            clientName: 'WEB',
            clientVersion: '2.20250101.00.00',
            hl: 'tr',
            gl: 'TR'
          }
        },
        query: q,
        params: 'EgIQAQ%3D%3D'
      })
    }, 6500);
    if (r.ok) {
      const data = await r.json();
      const items = extractVideosFromYtJson(data);
      if (items.length > 0) {
        console.log(`[YT-SEARCH] "${q}" -> ${items.length} video (youtubei)`);
        res.end(JSON.stringify({ items, source: 'youtubei' }));
        return;
      }
    }
  } catch (e) {
    console.log('[YT-SEARCH] youtubei err:', e && e.message);
  }

  // Tier 2: YouTube Web Search HTML with SOCS/CONSENT cookies
  try {
    const r = await safeFetch(`https://www.youtube.com/results?search_query=${encodeURIComponent(q)}&sp=EgIQAQ%253D%253D`, {
      headers: {
        ...commonHeaders,
        'Cookie': 'CONSENT=YES+cb.20230531-04-p0.tr+FX+908; SOCS=CAESEwgDEgk0ODE3Nzk3MjQaAmVuIAEaBgiA_LyaBg'
      }
    }, 6500);
    if (r.ok) {
      const htmlText = await r.text();
      const json = extractJsonObjectAfter(htmlText, 'var ytInitialData =') ||
                   extractJsonObjectAfter(htmlText, 'window["ytInitialData"] =') ||
                   extractJsonObjectAfter(htmlText, 'ytInitialData =');
      const items = json ? extractVideosFromYtJson(json) : [];
      if (items.length > 0) {
        console.log(`[YT-SEARCH] "${q}" -> ${items.length} video (html)`);
        res.end(JSON.stringify({ items, source: 'html' }));
        return;
      }
    }
  } catch (e) {
    console.log('[YT-SEARCH] html err:', e && e.message);
  }

  // Tier 3: DuckDuckGo HTML fallback for YouTube videos
  try {
    const r = await safeFetch(`https://html.duckduckgo.com/html/?q=${encodeURIComponent('site:youtube.com/watch ' + q)}`, {
      headers: commonHeaders
    }, 6500);
    if (r.ok) {
      const txt = await r.text();
      const items = [];
      const seen = new Set();
      const linkRe = /<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
      let m;
      while ((m = linkRe.exec(txt)) !== null && items.length < 18) {
        let href = m[1];
        try {
          const ud = new URL(href.startsWith('//') ? 'https:' + href : href);
          if (ud.searchParams.get('uddg')) href = decodeURIComponent(ud.searchParams.get('uddg'));
        } catch {}
        const vm = href.match(/(?:v=|youtu\.be\/)([a-zA-Z0-9_-]{11})/);
        if (vm && !seen.has(vm[1])) {
          seen.add(vm[1]);
          const title = m[2].replace(/<[^>]+>/g, '').replace(/\s*-\s*YouTube\s*$/i, '').trim() || 'YouTube Videosu';
          items.push({
            videoId: vm[1],
            title,
            author: 'YouTube',
            duration: '',
            thumbnail: `https://i.ytimg.com/vi/${vm[1]}/mqdefault.jpg`
          });
        }
      }
      if (items.length > 0) {
        console.log(`[YT-SEARCH] "${q}" -> ${items.length} video (ddg)`);
        res.end(JSON.stringify({ items, source: 'ddg' }));
        return;
      }
    }
  } catch {}

  res.statusCode = 502;
  res.end(JSON.stringify({ items: [], error: 'search_failed' }));
}

async function handleYtStreamApi(vid, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (!/^[a-zA-Z0-9_-]{11}$/.test(vid)) {
    res.statusCode = 400;
    res.end(JSON.stringify({ error: 'bad_id' }));
    return;
  }

  const clients = [
    {
      clientName: 'ANDROID',
      clientVersion: '19.44.38',
      androidSdkVersion: 34,
      hl: 'tr',
      gl: 'TR',
      xName: '3',
      ua: 'com.google.android.youtube/19.44.38 (Linux; U; Android 14) gzip'
    },
    {
      clientName: 'IOS',
      clientVersion: '19.45.4',
      deviceModel: 'iPhone16,2',
      hl: 'tr',
      gl: 'TR',
      xName: '5',
      ua: 'com.google.ios.youtube/19.45.4 (iPhone16,2; U; CPU iOS 17_5_1 like Mac OS X;)'
    }
  ];

  for (const c of clients) {
    try {
      const r = await safeFetch('https://www.youtube.com/youtubei/v1/player?prettyPrint=false', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': c.ua,
          'X-YouTube-Client-Name': c.xName,
          'X-YouTube-Client-Version': c.clientVersion
        },
        body: JSON.stringify({
          videoId: vid,
          context: { client: { clientName: c.clientName, clientVersion: c.clientVersion, hl: c.hl, gl: c.gl, androidSdkVersion: c.androidSdkVersion, deviceModel: c.deviceModel } },
          contentCheckOk: true,
          racyCheckOk: true
        })
      }, 6500);
      if (!r.ok) continue;
      const data = await r.json();
      const sd = data && data.streamingData;
      const formats = (sd && Array.isArray(sd.formats)) ? sd.formats : [];
      const best = formats.find(f => f && f.url && String(f.mimeType || '').includes('video/mp4')) || formats.find(f => f && f.url);
      if (best && best.url) {
        const title = (data.videoDetails && data.videoDetails.title) || '';
        const author = (data.videoDetails && data.videoDetails.author) || '';
        res.end(JSON.stringify({ url: best.url, title, author, source: c.clientName }));
        return;
      }
      if (sd && sd.hlsManifestUrl) {
        res.end(JSON.stringify({ url: sd.hlsManifestUrl, source: c.clientName + '_hls' }));
        return;
      }
    } catch {}
  }

  res.statusCode = 404;
  res.end(JSON.stringify({ error: 'no_direct_stream' }));
}

async function runOneTimeAccountResetV60() {
  // Devre disi: Render her yeniden basladiginda Supabase zyvora_users ve zyvora_login_logs tablolarini silmemesi icin kaldirildi.
  return;
}

function printStartupBanner(modeLabel) {
  runOneTimeAccountResetV60().catch(() => {});
  console.log('========================================================');
  console.log(`Zyvora Play sunucu hazir (${modeLabel}): http://localhost:${PORT}`);
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === 'IPv4' && !net.internal) {
        console.log(`Telefon (ayni Wi-Fi) girisi: http://${net.address}:${PORT}`);
      }
    }
  }
  console.log('========================================================');
}

// Try full Express + Socket.IO mode if node_modules exist; otherwise run instant Zero-Dependency Native HTTP Server!
let express = null;
let SocketIOServer = null;
try {
  express = require('express');
  SocketIOServer = require('socket.io').Server;
} catch {}

if (express && SocketIOServer) {
  const app = express();
  const server = http.createServer(app);
  const io = new SocketIOServer(server, {
      maxHttpBufferSize: 8 * 1024 * 1024,
      cors: { origin: '*' },
      perMessageDeflate: { threshold: 1024 }
  });
  globalIoRef = io;

  // V159: Pre-compressed Gzip + ETag 304 cache for index.html (~90% Render bandwidth reduction)
  let _zyIndexRaw = null;
  let _zyIndexGz = null;
  let _zyIndexEtag = '';
  try {
    _zyIndexRaw = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'));
    _zyIndexGz = zlib.gzipSync(_zyIndexRaw, { level: 9 });
    _zyIndexEtag = '"' + crypto.createHash('md5').update(_zyIndexRaw).digest('hex') + '"';
    console.log(`[Bandwidth] index.html gzip hazir: ${(_zyIndexRaw.length / 1024).toFixed(0)} KB -> ${(_zyIndexGz.length / 1024).toFixed(0)} KB`);
  } catch (e) {
    console.warn('[Bandwidth] index.html onbelleklenemedi:', e.message);
  }

  app.use((req, res, next) => {
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // V288: Google Play public legal & account deletion pages
  const _legalRouteMap = {
    '/privacy': 'privacy.html',
    '/gizlilik': 'privacy.html',
    '/terms': 'terms.html',
    '/hizmet-sartlari': 'terms.html',
    '/child-safety': 'child-safety.html',
    '/cocuk-guvenligi': 'child-safety.html',
    '/delete-account': 'delete-account.html',
    '/hesap-sil': 'delete-account.html'
  };
  app.get(Object.keys(_legalRouteMap), (req, res) => {
    const fname = _legalRouteMap[req.path];
    const fpath = path.join(PUBLIC_DIR, fname);
    if (!fs.existsSync(fpath)) return res.status(404).send('Sayfa bulunamadı.');
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, must-revalidate');
    return res.sendFile(fpath);
  });

  app.get(['/', '/index.html'], (req, res, next) => {
    if (!_zyIndexRaw) return next();
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, must-revalidate');
    res.setHeader('ETag', _zyIndexEtag);
    res.setHeader('Vary', 'Accept-Encoding');
    if (req.headers['if-none-match'] === _zyIndexEtag) {
      return res.status(304).end();
    }
    const ae = String(req.headers['accept-encoding'] || '');
    if (_zyIndexGz && ae.includes('gzip')) {
      res.setHeader('Content-Encoding', 'gzip');
      res.setHeader('Content-Length', _zyIndexGz.length);
      return res.end(_zyIndexGz);
    }
    res.setHeader('Content-Length', _zyIndexRaw.length);
    return res.end(_zyIndexRaw);
  });

  app.use(express.static(PUBLIC_DIR, {
    index: false,
    maxAge: '30d',
    immutable: true,
    setHeaders: (res, filePath) => {
      if (filePath.endsWith('.html')) {
        res.setHeader('Cache-Control', 'no-cache, must-revalidate');
      } else {
        res.setHeader('Cache-Control', 'public, max-age=2592000, immutable');
      }
    }
  }));

  app.get('/api/ping', (req, res) => {
    const gm = getGmailSmtpCredentials();
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.json({
      ok: true,
      server: 'Zyvora Play',
      mode: 'socketio',
      supabase: getSupabaseConfig().enabled,
      supabaseKeyType: supabaseDiag.keyType,
      supabaseLastError: supabaseDiag.lastError,
      livekit: getLiveKitConfig().enabled,
      livekitDiag: (() => { const lk = getLiveKitConfig(); return { enabled: lk.enabled, missing: lk.missing, host: lk.host }; })(),
      gmailSmtp: !!(gm.user && gm.pass)
    });
  });

  // V286: Safe global security headers (preserves microphone & LiveKit WebRTC)
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), geolocation=()');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-zyvora-token, x-zyvora-staff-code, x-evidence-duration, x-evidence-name');
    next();
  });

  app.get('/api/supabase/test', async (req, res) => {
    const authSb = await verifyAuthorizedStaffHttp(req, null);
    if (!authSb.ok) return sendJson(res, 403, { ok: false, error: authSb.error });
    const report = await runSupabaseSelfTest();
    res.json(report);
  });

  app.use('/api/billing/google-play', (req, res) => {
    const p = req.originalUrl.split('?')[0];
    handleGooglePlayBillingApi(req, res, p).catch((e) => { console.error('[PlayBilling]', e.message); sendJson(res, 500, { ok: false, error: 'Satın alma doğrulama hatası.' }); });
  });

  app.use('/api/billing/revenuecat', (req, res) => {
    const p = req.originalUrl.split('?')[0];
    handleGooglePlayBillingApi(req, res, p).catch((e) => { console.error('[RevenueCat]', e.message); sendJson(res, 500, { ok: false, error: 'RevenueCat webhook hatası.' }); });
  });

  app.use('/api/livekit/token', (req, res) => {
    handleLiveKitTokenApi(req, res);
  });

  app.use('/api/staff/moderation', (req, res) => {
    handleStaffModerationApi(req, res);
  });
  app.use('/api/staff', (req, res) => {
    const p = req.originalUrl.split('?')[0];
    handleStaffToolsApi(req, res, p).catch(() => sendJson(res, 500, { ok: false, error: 'Sunucu hatası.' }));
  });

  app.use('/api/announcements', (req, res) => {
    const p = req.originalUrl.split('?')[0];
    handleAnnouncementsApi(req, res, p).catch(() => sendJson(res, 500, { ok: false, error: 'Sunucu hatası.' }));
  });

  app.use('/api/rooms', (req, res) => {
    const p = req.originalUrl.split('?')[0];
    handleRoomsApi(req, res, p).catch(() => sendJson(res, 500, { ok: false, error: 'Sunucu hatası.' }));
  });

  app.post('/api/room-music/upload', (req, res) => handleRoomMusicUploadHttp(req, res));
  app.options('/api/room-music/upload', (req, res) => handleRoomMusicUploadHttp(req, res));
  app.get('/api/room-music/stream/:room/:sid', (req, res) => handleRoomMusicStreamHttp(req, res, req.path));
  app.get('/api/yt-search', (req, res) => {
    const _rl = checkHttpRateLimit(req, 'yt_search', 25, 60000);
    if (!_rl.allowed) return sendJson(res, 429, { items: [], error: 'Çok fazla arama isteği. Lütfen biraz bekleyin.' });
    handleYtSearchApi(String(req.query.q || '').trim(), res);
  });

  app.get('/api/sfx-proxy', (req, res) => {
    const _rl = checkHttpRateLimit(req, 'sfx_proxy', 60, 60000);
    if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla ses efekti isteği.' });
    handleSfxProxyApi(String(req.query.file || '').trim(), res);
  });

  app.get('/api/tts', (req, res) => {
    const _rl = checkHttpRateLimit(req, 'tts_proxy', 30, 60000);
    if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok fazla TTS isteği.' });
    handleTtsProxyApi(req.query.lang, req.query.text, res);
  });

  app.post('/api/report-evidence', (req, res) => {
    handleReportEvidenceUpload(req, res).catch((e) => { console.error('[EvidenceUp]', e.message); sendJson(res, 500, { ok: false, error: 'Kanıt yüklenemedi.' }); });
  });
  app.get('/api/report-evidence/:file', (req, res) => {
    handleReportEvidenceServe(req.params.file, req, res).catch(() => { try { res.statusCode = 500; res.end('Hata'); } catch {} });
  });

  app.post('/api/report', (req, res) => {
    handleAuthApi('/api/report', req, res).catch((e) => { console.error('[Report]', e.message); sendJson(res, 500, { ok: false, error: 'Şikayet gönderilemedi.' }); });
  });

  app.use('/api/auth', (req, res) => {
    const fullPath = '/api/auth' + (req.path || '');
    handleAuthApi(fullPath, req, res).catch((e) => { console.error('[Auth]', e.message); sendJson(res, 500, { ok: false, error: 'Giris sirasinda sunucu hatasi olustu.' }); });
  });

  const onlineUsers = new Map();
  globalOnlineUsersRef = onlineUsers;
  const bannedUsers = new Map();
  const unbannedUsers = new Map();
  const mutedUsers = new Map();
  globalSocketIoRef = io;
  const roomMetas = new Map();
  // V284: Direct HTTP Range-Streaming Room Music Store (Zero Drift / Zero Stutter)
  const roomMusicFiles = new Map(); // key: `${room}:${sessionId}` -> { buf, mime, updatedAt }
  const roomMusicStates = new Map(); // key: room -> { playing, sessionId, streamUrl, trackName, djName, senderId, offsetSec, sentAt }
  const MAX_ROOM_MUSIC_BYTES = 12 * 1024 * 1024;
  const ROOM_MUSIC_TTL_MS = 45 * 60 * 1000;
  const ALLOWED_MUSIC_MIMES = new Set([
    'audio/mpeg', 'audio/mp3', 'audio/mp4', 'audio/x-m4a', 'audio/m4a',
    'audio/ogg', 'audio/wav', 'audio/x-wav', 'audio/webm', 'audio/aac', 'audio/flac'
  ]);
  function pruneExpiredRoomMusic() {
    const now = Date.now();
    for (const [k, v] of roomMusicFiles.entries()) {
      if (!v || (now - (v.updatedAt || 0)) > ROOM_MUSIC_TTL_MS) roomMusicFiles.delete(k);
    }
  }
  function handleRoomMusicUploadHttp(req, res) {
    try {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
      const _rl = checkHttpRateLimit(req, 'room_music_upload', 15, 60000);
      if (!_rl.allowed) return sendJson(res, 429, { ok: false, error: 'Çok hızlı şarkı yüklüyorsunuz. Lütfen biraz bekleyin.' });
      pruneExpiredRoomMusic();
      const u = new URL(req.originalUrl || req.url, 'http://localhost');
      const room = String(u.searchParams.get('room') || '').trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '').slice(0, 32);
      const sid = String(u.searchParams.get('sessionId') || Date.now()).replace(/[^0-9A-Za-z_-]/g, '').slice(0, 32);
      if (!room || !sid) return sendJson(res, 400, { ok: false, error: 'Eksik oda veya oturum bilgisi.' });
      const rawMime = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      const mime = ALLOWED_MUSIC_MIMES.has(rawMime) ? rawMime : 'audio/mpeg';
      const chunks = [];
      let total = 0;
      let aborted = false;
      req.on('data', (c) => {
        if (aborted) return;
        total += c.length;
        if (total > MAX_ROOM_MUSIC_BYTES) {
          aborted = true;
          sendJson(res, 413, { ok: false, error: 'Şarkı dosyası en fazla 12 MB olabilir.' });
          try { req.destroy(); } catch {}
          return;
        }
        chunks.push(c);
      });
      req.on('end', () => {
        if (aborted) return;
        const buf = Buffer.concat(chunks);
        if (!buf || buf.length < 128) return sendJson(res, 400, { ok: false, error: 'Boş veya geçersiz ses dosyası.' });
        for (const k of Array.from(roomMusicFiles.keys())) {
          if (k.startsWith(room + ':')) roomMusicFiles.delete(k);
        }
        const key = room + ':' + sid;
        roomMusicFiles.set(key, { buf, mime, updatedAt: Date.now() });
        while (roomMusicFiles.size > 10) {
          const oldest = roomMusicFiles.keys().next().value;
          if (!oldest) break;
          roomMusicFiles.delete(oldest);
        }
        sendJson(res, 200, { ok: true, streamUrl: `/api/room-music/stream/${encodeURIComponent(room)}/${encodeURIComponent(sid)}`, size: buf.length });
      });
      req.on('error', () => { if (!aborted) sendJson(res, 500, { ok: false, error: 'Yükleme hatası.' }); });
    } catch (e) {
      sendJson(res, 500, { ok: false, error: 'Müzik yüklenemedi.' });
    }
  }
  function handleRoomMusicStreamHttp(req, res, pathname) {
    try {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Disposition', 'inline');
      pruneExpiredRoomMusic();
      const parts = String(pathname || '').split('/').filter(Boolean);
      const room = decodeURIComponent(parts[3] || '').trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '');
      const sid = decodeURIComponent(parts[4] || '').trim().replace(/[^0-9A-Za-z_-]/g, '');
      const item = roomMusicFiles.get(room + ':' + sid);
      if (!item || !item.buf) { res.writeHead(404); res.end('Not found'); return; }
      const safeMime = ALLOWED_MUSIC_MIMES.has(item.mime) ? item.mime : 'audio/mpeg';
      const total = item.buf.length;
      const range = req.headers.range;
      res.setHeader('Content-Type', safeMime);
      res.setHeader('Accept-Ranges', 'bytes');
      res.setHeader('Cache-Control', 'public, max-age=1800');
      if (range) {
        const m = /bytes=(\d*)-(\d*)/.exec(range);
        const start = m && m[1] ? parseInt(m[1], 10) : 0;
        const end = m && m[2] ? Math.min(parseInt(m[2], 10), total - 1) : total - 1;
        if (start >= total || start > end) {
          res.writeHead(416, { 'Content-Range': `bytes */${total}` });
          res.end();
          return;
        }
        const slice = item.buf.subarray(start, end + 1);
        res.writeHead(206, {
          'Content-Range': `bytes ${start}-${end}/${total}`,
          'Content-Length': slice.length
        });
        res.end(slice);
      } else {
        res.writeHead(200, { 'Content-Length': total });
        res.end(item.buf);
      }
    } catch {
      try { res.writeHead(500); res.end(); } catch {}
    }
  }
const supportTicketStates = new Map();
  Object.entries(serverRoomsDb.rooms || {}).forEach(([rc, entry]) => {
    if (entry && entry.meta) roomMetas.set(rc, entry);
  });
  const roomYoutubes = new Map();
  const normId = (id) => String(id || '').trim().toUpperCase();

  global._zyvoraNotifyBondEvent = (targetPlayerId, eventName, payload) => {
    try {
      findSocketsByUserId(targetPlayerId, '', '').forEach(sid => {
        io.to(sid).emit(eventName, payload);
      });
    } catch {}
  };
  global._zyvoraNotifyReferralReward = (targetPlayerId, payload) => {
    try {
      findSocketsByUserId(targetPlayerId, '', '').forEach(sid => {
        io.to(sid).emit('referral-reward', payload);
      });
    } catch {}
  };
  function findSocketsByUserId(userId, excludeSocketId = null, targetNetId = null) {
    const out = [];
    const want = normId(userId);
    const wantBare = want.replace(/^AZ-?/, '');
    for (const [sid, u] of onlineUsers.entries()) {
      if (excludeSocketId && sid === excludeSocketId) continue;
      if (targetNetId && u.netId && u.netId === targetNetId) return [sid];
      const uid = normId(u.id);
      if (uid === want || (wantBare && uid.replace(/^AZ-?/, '') === wantBare)) out.push(sid);
    }
    return out;
  }

  const openGameTables = new Map();
const activeUnoStates = new Map();
const activeNardStates = new Map();
const activeDominoStates = new Map();
const socketVerifiedIds = new Map();
const socketStaffVerified = new Map();
const activeDamaStates = new Map();
  // Authoritative Server-Side Quick Match Queue (uno, dama, nard, domino)
  const quickMatchQueue = []; // [{ socketId, game, ruleMode, stake, player: {id, name, avatar}, ts }]
  function removeFromQuickMatchQueue(sockId) {
    for (let i = quickMatchQueue.length - 1; i >= 0; i--) {
      if (quickMatchQueue[i].socketId === sockId) quickMatchQueue.splice(i, 1);
    }
  }
  // Authoritative Mafia Room Roster (so players in the same Mafia room ALWAYS see each other on seats!)
  const mafiaRoomPlayers = new Map(); // normRoom -> Map<normUserId, { id, name, avatar, avatarPhoto, socketId }>
  function broadcastMafiaRoster(room) {
    const rc = normId(room);
    const m = mafiaRoomPlayers.get(rc);
    const players = m ? Array.from(m.values()).map(p => ({ id: p.id, name: p.name, avatar: p.avatar || '🕵️', avatarPhoto: p.avatarPhoto || '' })) : [];
    io.to(room).emit('mafia-roster', { room, players });
  }
  function removeSocketFromMafiaRooms(sockId) {
    for (const [rc, m] of mafiaRoomPlayers.entries()) {
      const removed = [];
      for (const [uid, p] of m.entries()) {
        if (p.socketId === sockId) {
          removed.push({ id: uid, name: p.name || 'Oyuncu' });
          m.delete(uid);
        }
      }
      if (removed.length > 0) {
        if (m.size === 0) {
          mafiaRoomPlayers.delete(rc);
        } else {
          broadcastMafiaRoster(rc);
          removed.forEach(rp => {
            io.to(rc).emit('mafia-player-left', {
              room: rc,
              playerId: rp.id,
              playerName: rp.name,
              abrupt: true
            });
          });
        }
      }
    }
  }
  // Authoritative Voice-Room Active Game Tracker (so late joiners immediately see Join/Watch banner!)
  const roomLiveGamesServer = new Map(); // normRoom -> { room, game, ruleMode, players: [{id,name}], updatedAt } // roomCode -> { room, game, mode, variant, ruleMode, stake, maxPlayers, seats: [{id,name,avatar,socketId}], started, updatedAt }
  function getOpenGameTablesList() {
    const now = Date.now();
    const list = [];
    for (const [rc, tbl] of openGameTables.entries()) {
      if (!tbl || tbl.ended || !Array.isArray(tbl.seats) || (now - (tbl.updatedAt || 0) > 30 * 60 * 1000)) {
        openGameTables.delete(rc);
        continue;
      }
      // Prune disconnected sockets automatically so empty rooms disappear immediately
      tbl.seats = tbl.seats.filter(s => s && (!s.socketId || io.sockets.sockets.has(s.socketId)));
      if (tbl.seats.length === 0) {
        openGameTables.delete(rc);
        continue;
      }
      const maxP = Number(tbl.maxPlayers || (tbl.game === 'mafia' ? 15 : 2));
      list.push({
        room: tbl.room,
        game: tbl.game,
        mode: tbl.mode || 'solo',
        variant: tbl.variant || 'classic',
        ruleMode: tbl.ruleMode || '101',
        stake: Number(tbl.stake || 0),
        maxPlayers: maxP,
        started: !!tbl.started,
        isFull: tbl.seats.length >= maxP,
        isQuickMatch: !!tbl.isQuickMatch,
        hasPassword: !!(tbl.password && String(tbl.password).trim()),
        seats: tbl.seats.map(s => ({ id: s.id, name: s.name, avatar: s.avatar || '🦁', isBot: false })),
        updatedAt: tbl.updatedAt
      });
    }
    return list;
  }
  function broadcastOpenGameTables() {
    io.emit('open-game-tables', getOpenGameTablesList());
  }
  function removeSocketFromGameTables(sockId) {
    let changed = false;
    for (const [rc, tbl] of openGameTables.entries()) {
      const before = tbl.seats.length;
      tbl.seats = tbl.seats.filter(s => s.socketId !== sockId);
      if (tbl.seats.length !== before) {
        changed = true;
        if (tbl.seats.length === 0) {
          openGameTables.delete(rc);
        } else {
          tbl.updatedAt = Date.now();
          const cleanSeats = tbl.seats.map(s => ({ id: s.id, name: s.name, avatar: s.avatar || '🦁', isBot: false }));
          if (tbl.game === 'uno') io.to(tbl.room).emit('uno-sync', { room: tbl.room, type: 'lobby', lobby: { room: tbl.room, mode: tbl.mode, maxPlayers: tbl.maxPlayers, stake: tbl.stake, seats: cleanSeats } });
          if (tbl.game === 'dama') io.to(tbl.room).emit('dama-sync', { room: tbl.room, type: 'lobby', lobby: { room: tbl.room, variant: tbl.variant, stake: tbl.stake, seats: cleanSeats } });
        }
      }
    }
    if (changed) broadcastOpenGameTables();
  }


  io.on('connection', (socket) => {
    socket.on('register-user', async (user) => {
      if (!user || typeof user !== 'object') return;
      const incomingToken = String(user.authToken || '').trim();
      const safeUser = { ...user };
      delete safeUser.authToken;
      if (incomingToken) {
        try {
          const authRec = await storeGetUserByToken(incomingToken);
          const verifiedPid = authRec && authRec.profile ? formatAzPlayerId(authRec.profile.id || '') : '';
          if (verifiedPid) {
            socketVerifiedIds.set(socket.id, verifiedPid);
            socketStaffVerified.set(socket.id, isAllowedStaffPanelIdServer(verifiedPid));
          }
        } catch {}
      }
      const isVerifiedStaff = socketStaffVerified.get(socket.id) === true;
      const verifiedSocketPid = socketVerifiedIds.get(socket.id) || '';
      if (verifiedSocketPid) {
        safeUser.id = verifiedSocketPid;
      } else if (safeUser.id && isAllowedStaffPanelIdServer(formatAzPlayerId(safeUser.id))) {
        // Block unauthenticated impersonation of AZ-1 / AZ-2 staff IDs
        safeUser.founderBadgeActive = false;
        return;
      }
      if (!isVerifiedStaff) {
        safeUser.founderBadgeActive = false;
      }
      user = safeUser;
      const prev = onlineUsers.get(socket.id);
      const prevTargetRoom = prev ? (prev.listenRoom || prev.room) : '';
      const nextTargetRoom = user ? (user.listenRoom || user.room) : '';
      if (prevTargetRoom && prevTargetRoom !== nextTargetRoom) {
        socket.leave(prevTargetRoom);
        const prevRc = normId(prevTargetRoom);
        const prevEntry = roomMetas.get(prevRc);
        if (isTemporaryGameRoomServer(prevRc, prevEntry && prevEntry.meta)) {
          const othersLeft = Array.from(onlineUsers.entries()).some(([sid, u]) => sid !== socket.id && u && normId(u.room) === prevRc);
          if (!othersLeft) {
            roomMetas.delete(prevRc);
            roomYoutubes.delete(prevRc);
            delete serverRoomsDb.rooms[prevRc];
            saveRoomsDb(serverRoomsDb);
            io.emit('private-room-closed', { room: prevRc, ts: Date.now() });
          }
        }
      }
      if (nextTargetRoom) {
        socket.join(nextTargetRoom);
        const activeMus = roomMusicStates.get(String(nextTargetRoom).trim().toUpperCase());
        if (activeMus && activeMus.playing && activeMus.streamUrl) {
          socket.emit('music-state', activeMus);
        }
      }
      if (user && user.id) {
        const cleanUid = formatAzPlayerId(user.id);
        user = { ...user, id: cleanUid, lastSeen: Date.now() };
        for (const [sid, existing] of onlineUsers.entries()) {
          if (sid !== socket.id && existing && existing.id && formatAzPlayerId(existing.id) === cleanUid) {
            onlineUsers.delete(sid);
          }
        }
      }
      onlineUsers.set(socket.id, user);
      if (user && user.id) {
        const uid = normId(user.id);
        const b = bannedUsers.get(uid);
        if (b) {
          if (b.expiresAt && Date.now() >= b.expiresAt) {
            bannedUsers.delete(uid);
            socket.emit('staff-action', { action: 'unban', targetId: uid, ts: Date.now() });
          } else socket.emit('staff-action', b);
        } else if (unbannedUsers.has(uid)) {
          socket.emit('staff-action', unbannedUsers.get(uid));
        }
        const m = mutedUsers.get(uid);
        if (m) {
          if (m.expiresAt && Date.now() >= m.expiresAt) mutedUsers.delete(uid);
          else socket.emit('staff-action', m);
        }
      }
      // V162 Performance: Only push full roomMetas & open-game-tables on first connect or room switch
      const _roomChanged = !socket._hasSentInitialMeta || (socket._lastPresRoom !== (nextTargetRoom || ''));
      if (_roomChanged) {
        socket._hasSentInitialMeta = true;
        socket._lastPresRoom = nextTargetRoom || '';
        roomMetas.forEach((rm) => socket.emit('room-meta', rm));
        socket.emit('open-game-tables', getOpenGameTablesList());
        if (nextTargetRoom) {
          const activeYt = roomYoutubes.get(normId(nextTargetRoom));
          if (activeYt && activeYt.active) socket.emit('youtube-state', activeYt);
        }
      }
      // V162 Performance: Broadcast online-directory immediately on state change, otherwise throttle heartbeats
      const _uSig = `${user.id}|${user.name}|${user.room}|${user.voiceSeat}|${user.mic?1:0}|${user.vipLevel||0}|${user.equippedVipFrame||''}|${(user.specialFrames||[]).join(',')}|${user.invisible?1:0}|${user.cpPartnerId||''}|${user.cpLevel||0}|${(user.closeFriendIds||[]).join(',')}`;
      const _sigChanged = (socket._lastPresSig !== _uSig);
      socket._lastPresSig = _uSig;
      const _nowDir = Date.now();
      if (_sigChanged || !global._lastOnlineDirBroadcastAt || (_nowDir - global._lastOnlineDirBroadcastAt) >= 4000) {
        global._lastOnlineDirBroadcastAt = _nowDir;
        const _dedupDir = Array.from(new Map(Array.from(onlineUsers.values()).filter(u => u && !u.invisible).map(u => [formatAzPlayerId(u.id || u.netId || ''), u])).values());
        io.emit('online-directory', _dedupDir);
      }
      if (user && user.room) {
        const lg = roomLiveGamesServer.get(normId(user.room));
        if (lg && (Date.now() - (lg.updatedAt || 0) < 180000)) {
          socket.emit('room-live-game', lg);
        }
      }
    });

    socket.on('friend_request', (d) => {
      if (!d || !onlineUsers.has(socket.id) || !d.toId) return;
      findSocketsByUserId(d.toId, socket.id, d.toNetId).forEach(sid => io.to(sid).emit('friend-request', { fromProfile: d.from, _senderSid: d._senderSid }));
    });
    socket.on('friend_accept', (d) => {
      if (!d || !onlineUsers.has(socket.id) || !d.toId) return;
      findSocketsByUserId(d.toId, socket.id, d.toNetId).forEach(sid => io.to(sid).emit('friend-accepted', { byProfile: d.by, _senderSid: d._senderSid }));
    });
    socket.on('dm_read', (d) => {
      if (!d || !onlineUsers.has(socket.id)) return;
      socket.broadcast.emit('dm_read', d);
    });
    socket.on('private_dm', (d) => {
      if (!d || !onlineUsers.has(socket.id) || !d.toId) return;
      const safeText = typeof d.text === 'string' ? d.text.slice(0, 1000) : '';
      findSocketsByUserId(d.toId, socket.id, d.toNetId).forEach(sid => io.to(sid).emit('private-dm', {
        from: d.from, text: safeText, gift: d.gift, replyTo: d.replyTo, ts: d.ts || Date.now(), _senderSid: d._senderSid, _mid: d._mid
      }));
    });
    socket.on('room_invite', (d) => {
      if (!d || !onlineUsers.has(socket.id) || !d.toId || !d.room) return;
      findSocketsByUserId(d.toId, socket.id, d.toNetId).forEach(sid => io.to(sid).emit('room-invite', {
        room: String(d.room).slice(0, 40), game: String(d.game || '').slice(0, 32), from: d.from, _senderSid: d._senderSid
      }));
    });
    socket.on('nard_sync', (d) => {
      if (!d || !d.room || !d.state || d.isSpectator) return;
      const room = String(d.room).trim().toUpperCase();
      const rc = normId(room);
      socket.join(room);
      const cached = activeNardStates.get(rc);
      const st = d.state;
      const incProgress = Number(st.rollSeq || 0) > 0 || Number(st.stateSeq || 0) > 0 || (st.turnCount && (Number(st.turnCount[1] || 0) > 0 || Number(st.turnCount[2] || 0) > 0));
      if (cached && cached.state && !cached.state.winner && !d.forceRematch && !st.isRematch) {
        const cSt = cached.state;
        const cProgress = Number(cSt.rollSeq || 0) > 0 || Number(cSt.stateSeq || 0) > 0 || (cSt.turnCount && (Number(cSt.turnCount[1] || 0) > 0 || Number(cSt.turnCount[2] || 0) > 0));
        if (cProgress && !incProgress && (!cSt.matchId || !st.matchId || cSt.matchId !== st.matchId)) {
          socket.emit('game-sync', { game: 'nard', room, state: cSt, _senderId: cached._senderId, _senderSid: cached._senderSid, _mid: 'srv_snap_' + Date.now() });
          return;
        }
      }
      activeNardStates.set(rc, { room, state: st, _senderId: d._senderId, _senderSid: d._senderSid, updatedAt: Date.now() });
      if (activeNardStates.size > 250) { const k = activeNardStates.keys().next().value; if (k) activeNardStates.delete(k); }
      socket.to(room).emit('game-sync', { game: 'nard', room, state: st, _senderId: d._senderId, _senderSid: d._senderSid, _mid: d._mid });
    });
    socket.on('mafia_join', (d) => {
      if (!d || !d.room) return;
      socket.join(d.room);
      const rc = normId(d.room);
      if (d.player && d.player.id) {
        if (!mafiaRoomPlayers.has(rc)) mafiaRoomPlayers.set(rc, new Map());
        const uid = formatAzPlayerId(d.player.id);
        mafiaRoomPlayers.get(rc).set(uid, {
          id: uid,
          name: String(d.player.name || 'Oyuncu').slice(0, 32),
          avatar: d.player.avatar || '🕵️',
          avatarPhoto: d.player.avatarPhoto || '',
          socketId: socket.id
        });
        broadcastMafiaRoster(d.room);
      }
      socket.to(d.room).emit('mafia-join', d);
    });
    socket.on('mafia_leave', (d) => {
      if (d && d.room) {
        const rc = normId(d.room);
        const m = mafiaRoomPlayers.get(rc);
        if (m) {
          for (const [uid, p] of m.entries()) {
            if (p.socketId === socket.id) m.delete(uid);
          }
          if (m.size === 0) mafiaRoomPlayers.delete(rc);
          else broadcastMafiaRoster(d.room);
        }
      } else {
        removeSocketFromMafiaRooms(socket.id);
      }
    });
    socket.on('room_live_game_close', (d) => {
      if (!d || !d.room || !onlineUsers.has(socket.id)) return;
      const room = String(d.room).trim().toUpperCase();
      const rc = normId(room);
      if (typeof isSocketRoomPrivileged === 'function' && !isSocketRoomPrivileged(rc, d)) return;
      roomLiveGamesServer.delete(rc);
      openGameTables.delete(rc);
      activeUnoStates.delete(rc);
      activeDamaStates.delete(rc);
      activeNardStates.delete(rc);
      activeDominoStates.delete(rc);
      io.to(room).emit('room-live-game-closed', { room });
      broadcastOpenGameTables();
    });
    socket.on('room_game_update', (d) => {
      if (!d || !d.room || !d.game || !onlineUsers.has(socket.id)) return;
      const rc = normId(d.room);
      let entry = roomLiveGamesServer.get(rc);
      if (!entry || entry.game !== d.game || (Date.now() - (entry.updatedAt || 0) > 180000)) {
        entry = { room: d.room, game: d.game, ruleMode: d.ruleMode || '101', players: [], updatedAt: Date.now() };
      }
      entry.ruleMode = d.ruleMode || entry.ruleMode || '101';
      entry.updatedAt = Date.now();
      if (d.playerName) {
        const pid = formatAzPlayerId(d.playerId || d.playerName);
        if (!entry.players.some(p => p.id === pid)) entry.players.push({ id: pid, name: d.playerName });
      }
      roomLiveGamesServer.set(rc, entry);
      io.to(d.room).emit('room-live-game', entry);
    });
    socket.on('mafia_sync', (d) => { if (d && d.room) { socket.join(d.room); socket.to(d.room).emit('mafia-sync', d); } });
    socket.on('mafia_night_action', (d) => { if (d && d.room) { socket.join(d.room); socket.to(d.room).emit('mafia-night-action', d); } });
    socket.on('mafia_vote', (d) => { if (d && d.room) { socket.join(d.room); socket.to(d.room).emit('mafia-vote', d); } });
    socket.on('mafia_hunter_shot', (d) => { if (d && d.room) { socket.join(d.room); socket.to(d.room).emit('mafia-hunter-shot', d); } });
    socket.on('mafia_chat', (d) => { if (d && d.room) { socket.join(d.room); socket.to(d.room).emit('mafia-chat', d); } });
    socket.on('mafia_player_left', (d) => { if (d && d.room) { socket.to(d.room).emit('mafia-player-left', d); } });
    socket.on('mafia_room_closed', (d) => { if (d && d.room) { socket.to(d.room).emit('mafia-room-closed', d); } });
    function purgeClosedGameRoomEverywhere(rc) {
      if (!rc) return;
      roomMetas.delete(rc);
      roomYoutubes.delete(rc);
      activeUnoStates.delete(rc);
      activeDamaStates.delete(rc);
      activeNardStates.delete(rc);
      activeDominoStates.delete(rc);
      roomLiveGamesServer.delete(rc);
      openGameTables.delete(rc);
      delete serverRoomsDb.rooms[rc];
      saveRoomsDb(serverRoomsDb);
      // Also clear any onlineUsers still pointing to this closed game room so it vanishes immediately!
      for (const [sid, u] of onlineUsers.entries()) {
        if (u && (normId(u.room) === rc || normId(u.listenRoom) === rc)) {
          onlineUsers.set(sid, { ...u, room: '', listenRoom: '' });
          const sObj = io.sockets.sockets.get(sid);
          if (sObj) try { sObj.leave(rc); } catch {}
        }
      }
      const _dedupDir = Array.from(new Map(Array.from(onlineUsers.values()).filter(u => u && !u.invisible).map(u => [formatAzPlayerId(u.id || u.netId || ''), u])).values());
      io.emit('private-room-closed', { room: rc, ts: Date.now() });
      io.emit('online-directory', _dedupDir);
    }
    socket.on('close_private_game_room', (d) => {
      const rc = normId(d && d.room);
      if (!rc) return;
      const rm = roomMetas.get(rc);
      if (!isTemporaryGameRoomServer(rc, (rm && rm.meta) || d)) return;
      const callerPid = socketVerifiedIds.get(socket.id) || normId((onlineUsers.get(socket.id) || {}).id || '');
      const ownerPid = rm && rm.meta && rm.meta.ownerId ? normId(rm.meta.ownerId) : '';
      const othersInRoom = Array.from(onlineUsers.entries()).some(([sid, u]) => sid !== socket.id && u && normId(u.room) === rc);
      if (!isSocketStaffOrFounder(d) && !(ownerPid && callerPid && ownerPid === callerPid) && othersInRoom) return;
      purgeClosedGameRoomEverywhere(rc);
    });
    socket.on('domino_sync', (d) => {
      if (!d || !d.room || !d.state || d.isSpectator) return;
      const room = String(d.room).trim().toUpperCase();
      const rc = normId(room);
      socket.join(room);
      const cached = activeDominoStates.get(rc);
      const st = d.state;
      const incHands = st.hands ? ((st.hands[1]?.length || 0) + (st.hands[2]?.length || 0)) : 0;
      const incScore = st.score ? (Number(st.score[1] || 0) + Number(st.score[2] || 0)) : 0;
      const incBlank = st.phase === 'picking' && incHands === 0 && incScore === 0;
      if (cached && cached.state && !cached.state.matchWinner && !cached.state.roundWinner && !d.forceRematch && !st.isRematch) {
        const cSt = cached.state;
        const cHands = cSt.hands ? ((cSt.hands[1]?.length || 0) + (cSt.hands[2]?.length || 0)) : 0;
        const cScore = cSt.score ? (Number(cSt.score[1] || 0) + Number(cSt.score[2] || 0)) : 0;
        const cActive = cSt.phase === 'playing' || cHands > 0 || cScore > 0;
        if (cActive && incBlank && (!cSt.matchId || !st.matchId || cSt.matchId !== st.matchId)) {
          socket.emit('game-sync', { game: 'domino', room, state: cSt, _senderId: cached._senderId, _senderSid: cached._senderSid, _mid: 'srv_snap_' + Date.now() });
          return;
        }
      }
      activeDominoStates.set(rc, { room, state: st, _senderId: d._senderId, _senderSid: d._senderSid, updatedAt: Date.now() });
      if (activeDominoStates.size > 250) { const k = activeDominoStates.keys().next().value; if (k) activeDominoStates.delete(k); }
      socket.to(room).emit('game-sync', { game: 'domino', room, state: st, _senderId: d._senderId, _senderSid: d._senderSid, _mid: d._mid });
    });
    const relaySyncedGamePacket = (emitEvt, d, cacheMap) => {
      if (!d || !d.room || d.isSpectator) return;
      const room = String(d.room).trim().toUpperCase();
      const rc = normId(room);
      const packet = { ...d, room, _serverTs: Date.now() };
      socket.join(room);
      if (cacheMap && packet.type === 'state' && packet.state) {
        cacheMap.set(rc, packet);
        if (cacheMap.size > 200) {
          const oldestKey = cacheMap.keys().next().value;
          if (oldestKey) cacheMap.delete(oldestKey);
        }
      }
      const delivered = new Set([socket.id]);
      const roomSet = io.sockets.adapter.rooms.get(room);
      if (roomSet) {
        for (const sid of roomSet) {
          if (sid === socket.id) continue;
          const targetSock = io.sockets.sockets.get(sid);
          if (targetSock) {
            targetSock.emit(emitEvt, packet);
            delivered.add(sid);
          }
        }
      }
      // Direct fallback delivery to every player listed in state.players / lobby.seats or in the same room
      const targetPlayerIds = new Set();
      if (packet.state && Array.isArray(packet.state.players)) {
        packet.state.players.forEach(p => { if (p && p.id && !p.isBot) targetPlayerIds.add(normId(p.id)); });
      } else if (packet.state && packet.state.players && typeof packet.state.players === 'object') {
        Object.values(packet.state.players).forEach(p => { if (p && p.id && !p.isBot) targetPlayerIds.add(normId(p.id)); });
      }
      if (packet.lobby && Array.isArray(packet.lobby.seats)) {
        packet.lobby.seats.forEach(s => { if (s && s.id && !s.isBot) targetPlayerIds.add(normId(s.id)); });
      }
      for (const [sid, u] of onlineUsers.entries()) {
        if (delivered.has(sid) || !u) continue;
        const uRoom = normId(u.room || '');
        const uListen = normId(u.listenRoom || '');
        const uId = normId(u.id || '');
        if (uRoom === rc || uListen === rc || (uId && targetPlayerIds.has(uId))) {
          const targetSock = io.sockets.sockets.get(sid);
          if (targetSock) {
            targetSock.join(room);
            targetSock.emit(emitEvt, packet);
            delivered.add(sid);
          }
        }
      }
    };
    socket.on('uno_sync', (d) => relaySyncedGamePacket('uno-sync', d, activeUnoStates));
    socket.on('uno_action', (d) => relaySyncedGamePacket('uno-action', d, null));
    socket.on('dama_sync', (d) => relaySyncedGamePacket('dama-sync', d, activeDamaStates));
    socket.on('uno_state_request', (d) => {
      if (!d || !d.room) return;
      const room = String(d.room).trim().toUpperCase();
      socket.join(room);
      const cached = activeUnoStates.get(normId(room));
      if (cached) socket.emit('uno-sync', cached);
    });
    socket.on('dama_state_request', (d) => {
      if (!d || !d.room) return;
      const room = String(d.room).trim().toUpperCase();
      socket.join(room);
      const cached = activeDamaStates.get(normId(room));
      if (cached) socket.emit('dama-sync', cached);
    });
    socket.on('game_lobby_upsert', (d) => {
      if (!d || !d.room || !d.game || !d.player || !d.player.id) return;
      const rc = normId(d.room);
      const room = String(d.room).trim().toUpperCase();
      const game = String(d.game).toLowerCase();
      const maxP = game === 'mafia' ? Math.max(5, Math.min(15, Number(d.maxPlayers) || 15)) : Math.max(2, Math.min(4, Number(d.maxPlayers) || (game === 'uno' ? 4 : 2)));
      // Leave any other waiting lobby this socket was in
      for (const [otherRc, otherTbl] of openGameTables.entries()) {
        if (otherRc !== rc) {
          const bLen = otherTbl.seats.length;
          otherTbl.seats = otherTbl.seats.filter(s => s.socketId !== socket.id && normId(s.id) !== normId(d.player.id));
          if (otherTbl.seats.length !== bLen && otherTbl.seats.length === 0) openGameTables.delete(otherRc);
        }
      }
      socket.join(room);
      let tbl = openGameTables.get(rc);
      if (!tbl || tbl.started) {
        tbl = { room, game, mode: d.mode || 'solo', variant: d.variant || 'classic', ruleMode: d.ruleMode || '101', stake: Number(d.stake || 0), maxPlayers: maxP, password: String(d.password || '').trim(), isQuickMatch: !!d.isQuickMatch, seats: [], started: false, ended: false, updatedAt: Date.now() };
        openGameTables.set(rc, tbl);
      } else {
        const senderPid = formatAzPlayerId(d.player.id);
        const isRoomHostOrSolo = tbl.seats.length <= 1 || (tbl.seats[0] && normId(tbl.seats[0].id) === normId(senderPid));
        if (d.isHostUpdate || isRoomHostOrSolo) {
          if (d.mode) tbl.mode = d.mode;
          if (d.variant) tbl.variant = d.variant;
          if (d.ruleMode) tbl.ruleMode = d.ruleMode;
          if (d.stake !== undefined && Number(d.stake) > 0) tbl.stake = Number(d.stake);
          if (d.maxPlayers) tbl.maxPlayers = Math.max(maxP, Math.min(4, tbl.seats.length));
        }
        tbl.updatedAt = Date.now();
      }
      const pid = formatAzPlayerId(d.player.id);
      const existingIdx = tbl.seats.findIndex(s => normId(s.id) === normId(pid));
      const seatObj = { id: pid, name: String(d.player.name || 'Oyuncu').slice(0, 24), avatar: String(d.player.avatar || '🦁').slice(0, 8), socketId: socket.id };
      if (existingIdx >= 0) tbl.seats[existingIdx] = seatObj;
      else if (tbl.seats.length < tbl.maxPlayers) tbl.seats.push(seatObj);
      const cleanSeats = tbl.seats.map(s => ({ id: s.id, name: s.name, avatar: s.avatar, isBot: false }));
      // Broadcast authoritative seat list to EVERY player in the room (including the joiner!)
      if (game === 'uno') {
        io.to(room).emit('uno-sync', { room, type: 'lobby', isServerAuth: true, lobby: { room, mode: tbl.mode, maxPlayers: tbl.maxPlayers, stake: tbl.stake, seats: cleanSeats } });
      } else if (game === 'dama') {
        io.to(room).emit('dama-sync', { room, type: 'lobby', isServerAuth: true, lobby: { room, variant: tbl.variant, stake: tbl.stake, seats: cleanSeats } });
      }
      broadcastOpenGameTables();
    });
    socket.on('game_lobby_started', (d) => {
      if (!d || !d.room) return;
      const rc = normId(d.room);
      const tbl = openGameTables.get(rc);
      if (tbl) { tbl.started = true; openGameTables.delete(rc); broadcastOpenGameTables(); }
    });
    socket.on('game_lobby_ended', (d) => {
      if (!d || !d.room) return;
      const rc = normId(d.room);
      activeUnoStates.delete(rc);
      activeDamaStates.delete(rc);
      activeNardStates.delete(rc);
      activeDominoStates.delete(rc);
      roomLiveGamesServer.delete(rc);
      if (openGameTables.delete(rc)) broadcastOpenGameTables();
    });
    socket.on('game_table_verify_pw', (d, cb) => {
      if (typeof cb !== 'function') return;
      const rc = normId((d && d.room) || '');
      const tbl = openGameTables.get(rc);
      if (!tbl) return cb({ ok: false, error: 'Oda artık aktif değil.' });
      if (!tbl.password) return cb({ ok: true });
      const ok = String((d && d.password) || '').trim() === String(tbl.password).trim();
      cb({ ok, error: ok ? '' : 'Yanlış oda şifresi!' });
    });
    socket.on('game_lobby_leave', () => {
      removeSocketFromGameTables(socket.id);
    });
    socket.on('quick_match_cancel', () => {
      removeFromQuickMatchQueue(socket.id);
      let changed = false;
      for (const [rc, tbl] of openGameTables.entries()) {
        if (tbl && tbl.isQuickMatch && !tbl.started) {
          const before = tbl.seats.length;
          tbl.seats = tbl.seats.filter(s => s.socketId !== socket.id);
          if (tbl.seats.length !== before) {
            changed = true;
            if (tbl.seats.length === 0) openGameTables.delete(rc);
          }
        }
      }
      if (changed) broadcastOpenGameTables();
    });
    socket.on('quick_match_join', (d) => {
      if (!d || !d.game || !d.player || !d.player.id) return;
      const game = String(d.game).toLowerCase();
      const ruleMode = String(d.ruleMode || '101');
      const stake = Number(d.stake) || 100;
      const myNormId = normId(d.player.id);
      const myPlayer = { id: d.player.id, name: String(d.player.name || 'Oyuncu').slice(0, 32), avatar: d.player.avatar || '🦁' };
      removeFromQuickMatchQueue(socket.id);
      removeSocketFromGameTables(socket.id);

      // 1. PRIORITY: Check if there is ALREADY an active open waiting room for this game in openGameTables!
      // If another player already clicked Quick Match or opened a waiting room, drop this player straight into THAT room.
      let bestTable = null;
      let bestTableRc = '';
      for (const [rc, tbl] of openGameTables.entries()) {
        if (!tbl || tbl.started || tbl.ended || tbl.password || tbl.game !== game) continue;
        if (game === 'domino' && tbl.ruleMode && tbl.ruleMode !== ruleMode) continue;
        if (!Array.isArray(tbl.seats) || tbl.seats.length === 0 || tbl.seats.length >= (tbl.maxPlayers || 2)) continue;
        if (tbl.seats.some(s => normId(s.id) === myNormId)) continue;
        // Verify at least one seated player is still online (even if their socket.id changed on reconnect)
        const aliveSeat = tbl.seats.find(s => {
          if (s.socketId && io.sockets.sockets.has(s.socketId)) return true;
          const byUid = findSocketsByUserId(s.id, socket.id, '');
          if (byUid && byUid.length > 0) { s.socketId = byUid[0]; return true; }
          return false;
        });
        if (!aliveSeat) continue;
        // Prefer exact stake match first, otherwise allow joining any open waiting room for this game
        if (!bestTable || (tbl.stake === stake && bestTable.stake !== stake) || (tbl.isQuickMatch && !bestTable.isQuickMatch)) {
          bestTable = tbl;
          bestTableRc = rc;
        }
      }

      if (bestTable) {
        const tbl = bestTable;
        const rc = bestTableRc;
        const hostSeat = tbl.seats[0];
        const hostSock = hostSeat && hostSeat.socketId ? io.sockets.sockets.get(hostSeat.socketId) : null;
        // Remove any queued entries belonging to players already in this table
        for (let qi = quickMatchQueue.length - 1; qi >= 0; qi--) {
          const q = quickMatchQueue[qi];
          if (q && tbl.seats.some(s => normId(s.id) === normId(q.player && q.player.id))) {
            quickMatchQueue.splice(qi, 1);
          }
        }
        tbl.seats.push({ id: myPlayer.id, name: myPlayer.name, avatar: myPlayer.avatar, socketId: socket.id });
        tbl.updatedAt = Date.now();
        socket.join(tbl.room);
        const seatsSorted = tbl.seats.map(s => ({ id: s.id, name: s.name, avatar: s.avatar || '🦁', isBot: false }))
          .sort((a, b) => formatAzPlayerId(a.id).localeCompare(formatAzPlayerId(b.id)));
        broadcastOpenGameTables();

        socket.emit('quick-match-found', {
          room: tbl.room, game, ruleMode: tbl.ruleMode || ruleMode, stake: tbl.stake || stake,
          opponent: { id: hostSeat.id, name: hostSeat.name, avatar: hostSeat.avatar || '🦁' },
          seats: seatsSorted
        });
        // For 2-player games (nard/domino/dama/uno), notify host if they are waiting; for Mafia, roster sync updates them without resetting their room!
        if (hostSock && game !== 'mafia') {
          hostSock.emit('quick-match-found', {
            room: tbl.room, game, ruleMode: tbl.ruleMode || ruleMode, stake: tbl.stake || stake,
            opponent: myPlayer,
            seats: seatsSorted
          });
        }
        const emitExistingLobbySync = () => {
          if (game === 'uno') io.to(tbl.room).emit('uno-sync', { room: tbl.room, type: 'lobby', lobby: { room: tbl.room, mode: tbl.mode || 'solo', maxPlayers: tbl.maxPlayers || 2, stake: tbl.stake || stake, seats: seatsSorted } });
          if (game === 'dama') io.to(tbl.room).emit('dama-sync', { room: tbl.room, type: 'lobby', lobby: { room: tbl.room, variant: tbl.variant || 'classic', stake: tbl.stake || stake, seats: seatsSorted } });
          if (game === 'mafia' && typeof broadcastMafiaRoster === 'function') broadcastMafiaRoster(tbl.room);
        };
        if (game === 'mafia' && typeof mafiaRoomPlayers !== 'undefined') {
          let mMap = mafiaRoomPlayers.get(rc);
          if (!mMap) { mMap = new Map(); mafiaRoomPlayers.set(rc, mMap); }
          mMap.set(normId(myPlayer.id), { id: myPlayer.id, name: myPlayer.name, avatar: myPlayer.avatar || '🕵️', socketId: socket.id, joinedAt: Date.now() });
        }
        emitExistingLobbySync();
        setTimeout(emitExistingLobbySync, 650);
        return;
      }

      // 2. Fallback: Check if another player is waiting in quickMatchQueue without a table yet
      let matchIdx = quickMatchQueue.findIndex(q => {
        if (q.socketId === socket.id) return false;
        if (normId(q.player.id) === myNormId) return false;
        if (q.game !== game) return false;
        if (game === 'domino' && q.ruleMode !== ruleMode) return false;
        if (q.stake !== stake && !d.anyStake) return false;
        return io.sockets.sockets.has(q.socketId);
      });
      if (matchIdx === -1) {
        matchIdx = quickMatchQueue.findIndex(q =>
          q.socketId !== socket.id && normId(q.player.id) !== myNormId && q.game === game &&
          (game !== 'domino' || q.ruleMode === ruleMode) && io.sockets.sockets.has(q.socketId)
        );
      }

      if (matchIdx !== -1) {
        const opp = quickMatchQueue.splice(matchIdx, 1)[0];
        const oppSock = io.sockets.sockets.get(opp.socketId);
        const pfx = game === 'uno' ? 'UNO-' : game === 'dama' ? 'DAMA-' : game === 'mafia' ? 'MAF-' : game === 'nard' ? 'NRD-' : (ruleMode === '365' ? 'D365-' : 'D101-');
        const room = pfx + Math.floor(100 + Math.random() * 899);
        const agreedStake = opp.stake || stake;
        const seatsSorted = [opp.player, myPlayer].sort((a, b) => formatAzPlayerId(a.id).localeCompare(formatAzPlayerId(b.id)))
          .map(p => ({ id: p.id, name: p.name, avatar: p.avatar, isBot: false }));

        socket.join(room);
        if (oppSock) oppSock.join(room);

        const rc = normId(room);
        openGameTables.set(rc, {
          room, game, mode: 'solo', variant: d.variant || 'classic', ruleMode,
          maxPlayers: game === 'mafia' ? 15 : 2, stake: agreedStake, password: '', isQuickMatch: true, started: false, ended: false,
          seats: [
            { id: opp.player.id, name: opp.player.name, avatar: opp.player.avatar, socketId: opp.socketId },
            { id: myPlayer.id, name: myPlayer.name, avatar: myPlayer.avatar, socketId: socket.id }
          ],
          updatedAt: Date.now()
        });
        broadcastOpenGameTables();

        socket.emit('quick-match-found', { room, game, ruleMode, stake: agreedStake, opponent: opp.player, seats: seatsSorted });
        if (oppSock) oppSock.emit('quick-match-found', { room, game, ruleMode, stake: agreedStake, opponent: myPlayer, seats: seatsSorted });
        if (game === 'mafia' && typeof mafiaRoomPlayers !== 'undefined') {
          let mMap = mafiaRoomPlayers.get(rc);
          if (!mMap) { mMap = new Map(); mafiaRoomPlayers.set(rc, mMap); }
          mMap.set(normId(opp.player.id), { id: opp.player.id, name: opp.player.name, avatar: opp.player.avatar || '🕵️', socketId: opp.socketId, joinedAt: Date.now() - 100 });
          mMap.set(normId(myPlayer.id), { id: myPlayer.id, name: myPlayer.name, avatar: myPlayer.avatar || '🕵️', socketId: socket.id, joinedAt: Date.now() });
        }
        const emitLobbySync = () => {
          if (game === 'uno') io.to(room).emit('uno-sync', { room, type: 'lobby', lobby: { room, mode: 'solo', maxPlayers: 2, stake: agreedStake, seats: seatsSorted } });
          if (game === 'dama') io.to(room).emit('dama-sync', { room, type: 'lobby', lobby: { room, variant: d.variant || 'classic', stake: agreedStake, seats: seatsSorted } });
          if (game === 'mafia' && typeof broadcastMafiaRoster === 'function') broadcastMafiaRoster(room);
        };
        emitLobbySync();
        setTimeout(emitLobbySync, 700);
        return;
      }

      // 3. No open opponent yet -> immediately open a visible temporary room in Oyun Odalari!
      const pfxNew = game === 'uno' ? 'UNO-' : game === 'dama' ? 'DAMA-' : game === 'mafia' ? 'MAF-' : game === 'nard' ? 'NRD-' : (ruleMode === '365' ? 'D365-' : 'D101-');
      const newRoom = pfxNew + Math.floor(1000 + Math.random() * 8999);
      const newRc = normId(newRoom);
      const maxPNew = game === 'mafia' ? 15 : 2;
      socket.join(newRoom);
      openGameTables.set(newRc, {
        room: newRoom,
        game,
        mode: 'solo',
        variant: d.variant || 'classic',
        ruleMode,
        stake,
        maxPlayers: maxPNew,
        password: '',
        isQuickMatch: true,
        started: false,
        ended: false,
        seats: [{ id: myPlayer.id, name: myPlayer.name, avatar: myPlayer.avatar, socketId: socket.id }],
        updatedAt: Date.now()
      });
      broadcastOpenGameTables();

      if (game === 'mafia') {
        if (typeof mafiaRoomPlayers !== 'undefined') {
          let mMap = mafiaRoomPlayers.get(newRc);
          if (!mMap) { mMap = new Map(); mafiaRoomPlayers.set(newRc, mMap); }
          mMap.set(normId(myPlayer.id), { id: myPlayer.id, name: myPlayer.name, avatar: myPlayer.avatar || '🕵️', socketId: socket.id, joinedAt: Date.now() });
          if (typeof broadcastMafiaRoster === 'function') broadcastMafiaRoster(newRoom);
        }
        socket.emit('quick-match-found', {
          room: newRoom,
          game: 'mafia',
          ruleMode: 'classic',
          stake: 100,
          opponent: null,
          seats: [{ id: myPlayer.id, name: myPlayer.name, avatar: myPlayer.avatar, isBot: false }]
        });
        return;
      }

      quickMatchQueue.push({
        socketId: socket.id,
        game,
        ruleMode,
        stake,
        room: newRoom,
        player: myPlayer,
        joinedAt: Date.now()
      });
      socket.emit('quick-match-queued', { game, ruleMode, stake, room: newRoom, queueSize: quickMatchQueue.length });
    });
    let _lastChatMsgTs = 0;
    socket.on('chat', (d) => {
      if (!d || !d.room || !onlineUsers.has(socket.id)) return;
      const cleanText = String(d.text || '').trim().slice(0, 500);
      if (!cleanText) return;
      const now = Date.now();
      if (now - _lastChatMsgTs < 250) return;
      _lastChatMsgTs = now;
      const cleanRoom = String(d.room).trim().toUpperCase().slice(0, 40);
      socket.to(cleanRoom).emit('chat-message', {
        room: cleanRoom,
        sender: String(d.sender || 'Oyuncu').slice(0, 40),
        senderId: String(d.senderId || '').slice(0, 40),
        senderAvatar: String(d.senderAvatar || '').slice(0, 240),
        text: cleanText,
        vipLevel: Math.min(15, Math.max(0, Number(d.vipLevel) || 0)),
        nameColor: String(d.nameColor || '').slice(0, 32),
        chatBubble: d.chatBubble !== undefined ? d.chatBubble : undefined,
        vipIcon: String(d.vipIcon || '').slice(0, 40),
        _senderId: String(d._senderId || d.senderId || '').slice(0, 40),
        _senderSid: d._senderSid,
        _mid: String(d._mid || '').slice(0, 64)
      });
    });
    socket.on('voice_chunk', (d) => { if (d && d.room) socket.to(d.room).emit('voice-chunk', d); });
    socket.on('music_chunk', (d) => {
      if (!d || !d.room || !d.data || String(d.data).length > 260000) return;
      if (!onlineUsers.has(socket.id)) return;
      const rKey = normId(d.room);
      if (typeof isSocketRoomPrivileged === 'function' && !isSocketRoomPrivileged(rKey, d)) return;
      socket.to(d.room).emit('music-chunk', d);
    });
    socket.on('music_state', (d) => {
      if (!d || !d.room || !onlineUsers.has(socket.id)) return;
      const rKey = String(d.room).trim().toUpperCase();
      const rc = normId(rKey);
      if (typeof isSocketRoomPrivileged === 'function' && !isSocketRoomPrivileged(rc, d)) return;
      const safeStream = (typeof d.streamUrl === 'string' && d.streamUrl.startsWith('/api/room-music/stream/')) ? d.streamUrl.slice(0, 200) : '';
      const cleanState = {
        ...d,
        room: rKey,
        streamUrl: safeStream,
        trackName: String(d.trackName || 'Müzik').slice(0, 80),
        djName: String(d.djName || 'Yönetici').slice(0, 40),
        offsetSec: Math.max(0, Number(d.offsetSec) || 0),
        sentAt: Date.now()
      };
      if (cleanState.playing && cleanState.streamUrl) {
        roomMusicStates.set(rKey, cleanState);
      } else if (!cleanState.playing) {
        roomMusicStates.delete(rKey);
      }
      socket.to(d.room).emit('music-state', cleanState);
    });
    // V265: Server-side authorization helpers (prevent spoofed staff/mod/youtube/xp exploits)
    const isSocketStaffOrFounder = (d) => {
      try {
        if (socketStaffVerified.get(socket.id) === true) return true;
        const verifiedPid = socketVerifiedIds.get(socket.id) || '';
        if (verifiedPid && isAllowedStaffPanelIdServer(verifiedPid)) return true;
        for (const st of activeStaffLive.values()) {
          if (st && st.socketId === socket.id) return true;
        }
        if (verifiedPid && typeof loadStaffAssistants === 'function') {
          const asst = loadStaffAssistants();
          if (Array.isArray(asst) && asst.some(a => a && normId(a.playerId || a.id) === normId(verifiedPid))) return true;
        }
      } catch {}
      return false;
    };
    const isSocketRoomPrivileged = (rc, d) => {
      if (isSocketStaffOrFounder(d)) return true;
      try {
        const u = onlineUsers.get(socket.id);
        const pid = normId((u && u.id) || (d && (d._senderId || d.senderId || d.byId)) || '');
        const rm = roomMetas.get(rc);
        const meta = rm && rm.meta;
        if (!meta || !meta.ownerId) return !!u; // ad-hoc/unowned room allows registered user
        if (pid && normId(meta.ownerId) === pid) return true;
        if (pid && Array.isArray(meta.admins) && meta.admins.some(a => normId(a) === pid)) return true;
      } catch {}
      return false;
    };

    socket.on('youtube_state', (d) => {
      if (d && d.room) {
        const rc = normId(d.room);
        if (!isSocketRoomPrivileged(rc, d)) return;
        if (d.active && (d.videoId || d.cinemaOpen)) { const _prevYt = roomYoutubes.get(rc) || {}; roomYoutubes.set(rc, { ..._prevYt, ...d, title: d.title || _prevYt.title || '', author: d.author || _prevYt.author || '', queue: Array.isArray(d.queue) ? d.queue : (_prevYt.queue || []), room: rc }); }
        else roomYoutubes.delete(rc);
        socket.to(d.room).emit('youtube-state', d);
      }
    });
    socket.on('nard_roll', (d) => { if (d && d.room && !d.isSpectator) { socket.join(d.room); socket.to(d.room).emit('nard-roll', d); } });
    socket.on('domino_hand_ready', (d) => { if (d && d.room && !d.isSpectator) { socket.join(d.room); socket.to(d.room).emit('domino-hand-ready', d); } });
    socket.on('game_invite', (d) => { if (d && d.room) socket.to(d.room).emit('game-invite', d); });
    socket.on('game_forfeit', (d) => { if (d && d.room) socket.to(d.room).emit('game-forfeit', d); });
    socket.on('spectate_request', (d) => {
      if (!d || !d.room) return;
      const room = String(d.room).trim().toUpperCase();
      const rc = normId(room);
      socket.join(room);
      socket.to(room).emit('spectate-request', { ...d, room });
      const g = String(d.game || '').toLowerCase();
      const cNard = activeNardStates.get(rc);
      const cDom = activeDominoStates.get(rc);
      const cUno = activeUnoStates.get(rc);
      const cDama = activeDamaStates.get(rc);
      if ((g === 'nard' || (!g && cNard)) && cNard && cNard.state) {
        socket.emit('game-sync', { game: 'nard', room, state: cNard.state, _senderId: cNard._senderId, _senderSid: cNard._senderSid, _mid: 'srv_spec_n_' + Date.now() });
      }
      if ((g === 'domino' || (!g && cDom)) && cDom && cDom.state) {
        socket.emit('game-sync', { game: 'domino', room, state: cDom.state, _senderId: cDom._senderId, _senderSid: cDom._senderSid, _mid: 'srv_spec_d_' + Date.now() });
      }
      if ((g === 'uno' || (!g && cUno)) && cUno) socket.emit('uno-sync', cUno);
      if ((g === 'dama' || (!g && cDama)) && cDama) socket.emit('dama-sync', cDama);
    });
    socket.on('presence_leave', (d) => {
      onlineUsers.delete(socket.id);
      socket.broadcast.emit('presence-leave', d || {});
      const _dedupDir = Array.from(new Map(Array.from(onlineUsers.values()).filter(u => u && !u.invisible).map(u => [formatAzPlayerId(u.id || u.netId || ''), u])).values());
      io.emit('online-directory', _dedupDir);
    });
    socket.on('presence_ping', (d) => {
      if (!onlineUsers.has(socket.id)) return;
      socket.broadcast.emit('presence-ping', d || {});
    });
    socket.on('room_meta', (d) => {
      if (d && d.room) {
        if (!onlineUsers.has(socket.id) && !isSocketStaffOrFounder(d)) return;
        const rc = normId(d.room);
        const existingRm = roomMetas.get(rc);
        if (existingRm && existingRm.meta && existingRm.meta.ownerId && !isTemporaryGameRoomServer(rc, d.meta)) {
          if (!isSocketRoomPrivileged(rc, d)) return;
        }
        if (isTemporaryGameRoomServer(rc, d.meta)) {
          // One-time / game rooms never persist into voice room directory, Discover, or Gift Ranking
          socket.to(rc).emit('room-meta', { type: 'room_meta', room: rc, meta: d.meta || {}, action: d.action || 'sync' });
          return;
        }
        if (d && d.meta && d.meta.seatCount !== undefined) {
          const allowedSeatCounts = [6, 8, 9, 16, 21];
          const sc = Number(d.meta.seatCount);
          d.meta.seatCount = allowedSeatCounts.includes(sc) ? sc : 9;
        }
        const saved = upsertPersistentRoom(rc, d);
        if (saved) { roomMetas.set(rc, saved); io.emit('room-meta', saved); }
      }
    });
    if (!global._seenServerRoomXpIds) global._seenServerRoomXpIds = new Set();
    const applyServerRoomXp = (rc, rawAmt, clientTotal, eventId, d) => {
      if (!rc || isTemporaryGameRoomServer(rc, d)) return;
      const evKey = String(eventId || '').trim();
      let amt = Math.max(0, Math.floor(Number(rawAmt) || 0));
      if (evKey) {
        if (global._seenServerRoomXpIds.has(evKey)) {
          amt = 0;
        } else {
          global._seenServerRoomXpIds.add(evKey);
          if (global._seenServerRoomXpIds.size > 2000) {
            const fk = global._seenServerRoomXpIds.values().next().value;
            if (fk) global._seenServerRoomXpIds.delete(fk);
          }
        }
      }
      const existing = roomMetas.get(rc) || (serverRoomsDb.rooms && serverRoomsDb.rooms[rc]);
      const prevXp = Number(existing && existing.meta && existing.meta.xp) || 0;
      const nextXp = Math.max(prevXp + amt, Math.max(0, Math.floor(Number(clientTotal) || 0)));
      if (nextXp <= prevXp && amt <= 0) return;
      if (existing && existing.meta) {
        existing.meta.xp = nextXp;
        existing.meta.updatedAt = Date.now();
        roomMetas.set(rc, existing);
        if (serverRoomsDb.rooms && serverRoomsDb.rooms[rc]) {
          serverRoomsDb.rooms[rc].meta.xp = nextXp;
          serverRoomsDb.rooms[rc].meta.updatedAt = existing.meta.updatedAt;
          saveRoomsDb(serverRoomsDb);
        }
      } else {
        const saved = upsertPersistentRoom(rc, {
          room: rc,
          action: 'xp_sync',
          meta: { code: rc, name: (d && d.roomName) || `Oda ${rc}`, xp: nextXp, isPrivateVip: Boolean(d && d.isPrivateVip), ownerId: (d && d.ownerId) || '', isSystemRoom: Boolean(d && d.isSystemRoom), updatedAt: Date.now() }
        });
        if (saved) roomMetas.set(rc, saved);
      }
      io.emit('room-xp', {
        type: 'room_xp',
        room: rc,
        amount: amt,
        totalXp: nextXp,
        giftEventId: evKey,
        _senderSid: (d && d._senderSid) || '',
        _senderId: (d && d._senderId) || '',
        ts: Date.now()
      });
    };
    let _lastRoomXpTs = 0;
    socket.on('room_xp', (d) => {
      if (!d || !d.room) return;
      const isStaff = isSocketStaffOrFounder(d);
      if (!isStaff && (!onlineUsers.has(socket.id) || !socketVerifiedIds.has(socket.id))) return;
      const nowXp = Date.now();
      if (!isStaff && (nowXp - _lastRoomXpTs < 500)) return;
      _lastRoomXpTs = nowXp;
      const rc = normId(d.room);
      const rawAmt = Number(d.amount || 0);
      if (!Number.isFinite(rawAmt) || rawAmt < 0) return;
      const safeAmt = isSocketStaffOrFounder(d) ? rawAmt : Math.min(rawAmt, 50000);
      const curRm = roomMetas.get(rc);
      const curXp = Number((curRm && curRm.meta && curRm.meta.xp) || 0);
      const safeTotal = (typeof d.totalXp === 'number' && Number.isFinite(d.totalXp))
        ? (isSocketStaffOrFounder(d) ? d.totalXp : Math.min(d.totalXp, curXp + 50000))
        : undefined;
      applyServerRoomXp(rc, safeAmt, safeTotal, d.giftEventId || '', d);
    });
    // V282: Duplicate close_private_game_room removed (handled securely above)
    socket.on('cp_room_entrance', (d) => {
      if (!d || !d.room || !onlineUsers.has(socket.id)) return;
      const rm = String(d.room || '').trim().toUpperCase();
      const pairKey = rm + '|' + String(d.bondType || 'cp') + '|' + [String(d.name1 || '').trim().toLowerCase(), String(d.name2 || '').trim().toLowerCase()].sort().join(':');
      if (!global.__zyCpEntranceDedup) global.__zyCpEntranceDedup = new Map();
      const lastAt = global.__zyCpEntranceDedup.get(pairKey) || 0;
      const nowMs = Date.now();
      if (nowMs - lastAt < 10000) return;
      global.__zyCpEntranceDedup.set(pairKey, nowMs);
      while (global.__zyCpEntranceDedup.size > 200) {
        const oldK = global.__zyCpEntranceDedup.keys().next().value;
        if (!oldK) break;
        global.__zyCpEntranceDedup.delete(oldK);
      }
      for (const [sid, u] of onlineUsers.entries()) {
        if (sid === socket.id) continue;
        if (String(u.room || '').trim().toUpperCase() === rm || String(u.listenRoom || '').trim().toUpperCase() === rm) {
          io.to(sid).emit('cp-room-entrance', d);
        }
      }
    });
    let _lastRoomGiftTs = 0;
    socket.on('room_gift', (d) => {
      if (!d || !d.room || !onlineUsers.has(socket.id)) return;
      const nowGift = Date.now();
      if (nowGift - _lastRoomGiftTs < 180) return;
      _lastRoomGiftTs = nowGift;
      const rc = normId(d.room);
      const giftRoomXp = Number(d.roomXpGain) > 0
        ? Math.min(500000, Math.floor(Number(d.roomXpGain)))
        : (!d.silentBanner && Number(d.rawGiftXp) > 0 ? Math.min(500000, Math.max(1, Math.round(Number(d.rawGiftXp) * 0.50))) : 0);
      if (giftRoomXp > 0) {
        applyServerRoomXp(rc, giftRoomXp, 0, d.batchGiftXpId || d.id || '', d);
      }
      socket.to(d.room).emit('room-gift', d);
    });
    socket.on('room_entrance', (d) => { if (d && d.room && onlineUsers.has(socket.id)) socket.to(d.room).emit('room-entrance', d); });
    socket.on('vip_room_entry', (d) => { if (d && d.room && onlineUsers.has(socket.id)) { socket.join(d.room); socket.to(d.room).emit('vip-room-entry', d); } });
    socket.on('seat_reaction', (d) => { if (d && d.room && onlineUsers.has(socket.id)) { socket.join(d.room); socket.to(d.room).emit('seat-reaction', d); } });

    // =========================================================
    // V195: MINI OYUNLAR (ROKET CRASH & AVRUPA RULETI)
    // =========================================================
    socket.on('mg_subscribe', (d) => {
      if (typeof preloadMgUserGold === 'function' && d && (d.token || d.playerId)) {
        preloadMgUserGold(socket, d.token, d.playerId, d.clientGold);
      }
      if (typeof getMiniGamesSnapshot === 'function') {
        socket.emit('mg-init', getMiniGamesSnapshot());
      }
    });
    socket.on('mg_unsubscribe', (d) => {
      const pid = d && d.playerId ? normPlayerIdUpper(d.playerId) : '';
      if (pid && typeof flushMgGoldNow === 'function') flushMgGoldNow(pid);
    });
    socket.on('mg_crash_bet', (d) => {
      if (typeof handleCrashBet === 'function') handleCrashBet(socket, d);
    });
    socket.on('mg_crash_cashout', (d) => {
      if (typeof handleCrashCashout === 'function') handleCrashCashout(socket, d);
    });
    socket.on('mg_crash_set_auto', (d) => {
      if (typeof handleCrashSetAuto === 'function') handleCrashSetAuto(socket, d);
    });
    socket.on('mg_roulette_bet', (d) => {
      if (typeof handleRouletteBet === 'function') handleRouletteBet(socket, d);
    });
    socket.on('mg_roulette_clear', (d) => {
      if (typeof handleRouletteClear === 'function') handleRouletteClear(socket, d);
    });
    socket.on('mg_bj_deal', (d) => {
      if (typeof handleBlackjackDeal === 'function') handleBlackjackDeal(socket, d);
    });
    socket.on('mg_bj_action', (d) => {
      if (typeof handleBlackjackAction === 'function') handleBlackjackAction(socket, d);
    });
    socket.on('mg_zar_roll', (d) => {
      if (typeof handleZarRoll === 'function') handleZarRoll(socket, d);
    });
    socket.on('mg_kazi_buy', (d) => {
      if (typeof handleKaziBuy === 'function') handleKaziBuy(socket, d);
    });
    socket.on('mg_kazi_claim', (d) => {
      if (typeof handleKaziClaim === 'function') handleKaziClaim(socket, d);
    });
    socket.on('mg_forfeit', (d) => {
      const pid = d && d.playerId ? normPlayerIdUpper(d.playerId) : '';
      if (pid && typeof flushMgGoldNow === 'function') flushMgGoldNow(pid);
    });
    let _lastVipAnnounceTs = 0;
    socket.on('global_vip_upgrade', (d) => {
      if (!d || !onlineUsers.has(socket.id)) return;
      if (!socketVerifiedIds.has(socket.id) && !isSocketStaffOrFounder(d)) return;
      const now = Date.now();
      if (now - _lastVipAnnounceTs < 4000) return;
      _lastVipAnnounceTs = now;
      io.emit('global-vip-upgrade', {
        ...d,
        vipLevel: Math.min(15, Math.max(1, Math.floor(Number(d.vipLevel) || 1))),
        name: String(d.name || 'Oyuncu').slice(0, 40)
      });
    });
    let _lastLuxuryGiftTs = 0;
    socket.on('global_luxury_gift', (d) => {
      if (!d || !onlineUsers.has(socket.id)) return;
      if (!socketVerifiedIds.has(socket.id) && !isSocketStaffOrFounder(d)) return;
      const priceVal = Math.floor(Number(d.price || 0));
      if (!Number.isFinite(priceVal) || priceVal < 100000 || priceVal > 500000000) return;
      const now = Date.now();
      if (now - _lastLuxuryGiftTs < 3500) return;
      _lastLuxuryGiftTs = now;
      const cleanGift = {
        ...d,
        price: priceVal,
        fromName: String(d.fromName || 'Oyuncu').slice(0, 40),
        toName: String(d.toName || 'Oyuncu').slice(0, 40),
        giftName: String(d.giftName || 'Lüks Hediye').slice(0, 60)
      };
      io.emit('global-luxury-gift', cleanGift);
    });
    socket.on('voice_speaking', (d) => {
      if (!d || !d.room || !onlineUsers.has(socket.id)) return;
      const room = String(d.room).trim().toUpperCase();
      if (room) socket.to(room).emit('voice-speaking', { ...d, room });
    });
    socket.on('support_msg', (d) => {
      if (!d || !d.ticket || !d.ticket.id || !onlineUsers.has(socket.id)) return;
      const senderUser = onlineUsers.get(socket.id);
      const senderPid = formatAzPlayerId((senderUser && (senderUser.id || senderUser.netId)) || '') || String((senderUser && senderUser.id) || '');
      const tk = { ...d.ticket };
      const fromKey = normId(tk.fromId || senderPid || '');
      if (!tk.staffOnly && fromKey) {
        const hasOpen = Array.from(supportTicketStates.values()).some(s => s && s.status !== 'closed' && s.fromKey === fromKey);
        if (hasOpen) return;
      }

      // V294: Never trust client-supplied evidenceUrl; verify evidenceId strictly against server registry
      delete tk.evidenceUrl;
      delete tk.evidenceType;
      delete tk.evidenceDurationSec;
      const rawEvId = String(tk.evidenceId || '').trim();
      if (rawEvId) {
        const evMeta = reportEvidenceRegistry.get(rawEvId);
        if (!evMeta || (senderPid && evMeta.reporterId !== senderPid) || (evMeta.kind === 'video' && (!evMeta.durationSec || evMeta.durationSec > 60.5))) {
          socket.emit('support-error', { error: 'Kanıt dosyası doğrulanamadı. Lütfen fotoğraf veya en fazla 1 dakikalık video yükleyin.' });
          return;
        }
        tk.evidenceId = evMeta.id;
        tk.evidenceUrl = `/api/report-evidence/${evMeta.fileName}`;
        tk.evidenceType = evMeta.kind;
        tk.evidenceDurationSec = evMeta.durationSec || 0;
      } else {
        delete tk.evidenceId;
      }

      // V294: Mandatory evidence enforcement for Destek Merkezi "Oyuncu Şikayeti"
      const txtStr = String(tk.text || '');
      const isPlayerComplaint = tk.category === 'complaint' || /\[\s*(?:🛡️\s*)?Şikayet\s*\]/i.test(txtStr) || /oyuncu\s*şikayet/i.test(txtStr);
      if (isPlayerComplaint && !tk.evidenceUrl) {
        socket.emit('support-error', { error: 'Oyuncu şikayeti göndermek için fotoğraf veya en fazla 1 dakikalık video kanıtı zorunludur!' });
        return;
      }

      supportTicketStates.set(tk.id, {
        id: tk.id,
        fromKey,
        status: 'open',
        lastRole: tk.staffOnly ? 'staff' : 'player'
      });
      if (supportTicketStates.size > 300) {
        const firstKey = supportTicketStates.keys().next().value;
        if (firstKey) supportTicketStates.delete(firstKey);
      }
      io.emit('support-msg', { ...d, ticket: tk });
    });
    socket.on('support_reply', (d) => {
      if (!d || !d.ticketId || !d.reply || !onlineUsers.has(socket.id)) return;
      const st = supportTicketStates.get(d.ticketId);
      const claimsStaff = (d.reply.byRole === 'staff' || d.reply.byRole === 'assistant');
      const role = (claimsStaff && isSocketStaffOrFounder(d)) ? 'staff' : 'player';
      if (claimsStaff && role !== 'staff') return;
      if (st) {
        if (st.status === 'closed') return;
        if (role === 'player' && st.lastRole === 'player') return;
        st.lastRole = role;
      } else {
        supportTicketStates.set(d.ticketId, { id: d.ticketId, fromKey: normId(d.toId || ''), status: 'open', lastRole: role });
      }
      io.emit('support-reply', d);
    });
    socket.on('support_close', (d) => {
      if (!d || !d.ticketId || !isSocketStaffOrFounder(d)) return;
      if (d.closedRole !== 'Yetkili' && d.closedRole !== 'Asistan') return;
      const st = supportTicketStates.get(d.ticketId);
      if (st) st.status = 'closed';
      io.emit('support-close', d);
    });
    socket.on('staff_action', (d) => {
      if (!isSocketStaffOrFounder(d)) return;
      if (d && d.action === 'global_wipe_all') {
        onlineUsers.clear(); bannedUsers.clear(); unbannedUsers.clear(); mutedUsers.clear(); roomMetas.clear(); roomYoutubes.clear();
        serverRoomsDb = { rooms: {}, deleted: [] }; saveRoomsDb(serverRoomsDb);
        io.emit('online-directory', []); io.emit('staff-action', d); return;
      }
      if (d && d.action === 'reset_room_stats' && d.room) {
        const rc = normId(d.room);
        const existing = roomMetas.get(rc);
        if (existing && existing.meta) {
          existing.meta.xp = 0;
          existing.meta.giftHistory = [];
          existing.meta.statsResetAt = d.ts || Date.now();
          existing.meta.updatedAt = d.ts || Date.now();
          roomMetas.set(rc, existing);
          upsertPersistentRoom(rc, existing);
        }
      }
      if (d && d.action === 'delete_room' && d.room) {
        const rc = normId(d.room);
        roomMetas.delete(rc);
        roomYoutubes.delete(rc);
        deletePersistentRoom(rc);
      }
      if (d && d.action === 'reset_all_rooms_stats') {
        const resetTs = d.ts || Date.now();
        roomMetas.forEach((rm, rc) => {
          if (rm && rm.meta) {
            rm.meta.xp = 0;
            rm.meta.giftHistory = [];
            rm.meta.statsResetAt = resetTs;
            rm.meta.updatedAt = resetTs;
            roomMetas.set(rc, rm);
            upsertPersistentRoom(rc, rm);
          }
        });
      }
      if (d && d.targetId) {
        const tid = normId(d.targetId);
        if (d.action === 'ban') { unbannedUsers.delete(tid); bannedUsers.set(tid, { ...d, targetId: tid }); }
        else if (d.action === 'unban') { bannedUsers.delete(tid); unbannedUsers.set(tid, { ...d, action: 'unban', targetId: tid, ts: Date.now() }); }
        else if (d.action === 'mute') { mutedUsers.set(tid, { ...d, targetId: tid }); }
        else if (d.action === 'unmute') { mutedUsers.delete(tid); }
      }
      io.emit('staff-action', d);
    });
    socket.on('room_mod', (d) => { if (!d || !d.room || !isSocketRoomPrivileged(normId(d.room), d)) return; socket.to(d.room).emit('room-mod', d); if (d.targetId) { findSocketsByUserId(d.targetId, socket.id, d.targetNetId).forEach(sid => io.to(sid).emit('room-mod', d)); } });
    // V282: Legacy WebRTC signaling listeners removed (LiveKit handles all voice)
    socket.on('staff_activate', async (d) => {
      if (!d) return;
      let pid = '';
      if (d.token) {
        try {
          const usr = await storeGetUserByToken(String(d.token).trim());
          if (usr && usr.profile && usr.profile.id) pid = String(usr.profile.id).trim().toUpperCase();
        } catch {}
      }
      if (!pid) {
        const u = onlineUsers.get(socket.id);
        if (u && u.id) pid = String(u.id).trim().toUpperCase();
      }
      if (!isAllowedStaffPanelIdServer(pid)) return;
      recordStaffActivation({ ...d, playerId: pid }, socket.id, Boolean(d.liveOnly));
    });
    socket.on('staff_deactivate', (d) => {
      recordStaffDeactivation(d && d.playerId ? d.playerId : '', socket.id);
    });

    socket.on('disconnect', () => {
      socketVerifiedIds.delete(socket.id);
      socketStaffVerified.delete(socket.id);
      if (typeof handleMiniGameDisconnectFlush === 'function') handleMiniGameDisconnectFlush(socket.id);
      removeSocketFromGameTables(socket.id);
      removeFromQuickMatchQueue(socket.id);
      removeSocketFromMafiaRooms(socket.id);
      recordStaffDeactivation('', socket.id);
      const prevUser = onlineUsers.get(socket.id);
      onlineUsers.delete(socket.id);
      if (prevUser && prevUser.room) {
        const rc = normId(prevUser.room);
        const rmEntry = roomMetas.get(rc);
        const isPrivGame = isTemporaryGameRoomServer(rc, rmEntry && rmEntry.meta);
        if (isPrivGame) {
          const stillInside = Array.from(onlineUsers.values()).some(u => u && normId(u.room) === rc);
          if (!stillInside) {
            roomMetas.delete(rc);
            roomYoutubes.delete(rc);
            delete serverRoomsDb.rooms[rc];
            saveRoomsDb(serverRoomsDb);
            io.emit('private-room-closed', { room: rc, ts: Date.now() });
          }
        }
      }
      const _dedupDir = Array.from(new Map(Array.from(onlineUsers.values()).filter(u => u && !u.invisible).map(u => [formatAzPlayerId(u.id || u.netId || ''), u])).values());
      io.emit('online-directory', _dedupDir);
    });
  });

  server.listen(PORT, '0.0.0.0', () => printStartupBanner('Tam Sunucu'));
  try { syncDeletedRoomsFromSupabase(); } catch {}
} else {
  // ZERO-DEPENDENCY NATIVE NODE.JS SERVER (Requires ZERO npm install!)
  const MIME = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
    '.webp': 'image/webp',
    '.webmanifest': 'application/manifest+json; charset=utf-8',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
    '.mp3': 'audio/mpeg',
    '.mp4': 'video/mp4',
    '.webm': 'video/webm',
    '.m4a': 'audio/mp4',
    '.wav': 'audio/wav'
  };

  const server = http.createServer((req, res) => {
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    let parsedUrl;
    try { parsedUrl = new URL(req.url, `http://localhost:${PORT}`); }
    catch { res.statusCode = 400; res.end('Bad Request'); return; }

    if (parsedUrl.pathname === '/api/ping') {
      const gm = getGmailSmtpCredentials();
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({
        ok: true,
        server: 'Zyvora Play',
        mode: 'native',
        supabase: getSupabaseConfig().enabled,
        livekit: getLiveKitConfig().enabled,
        gmailSmtp: !!(gm.user && gm.pass)
      }));
      return;
    }

    if (parsedUrl.pathname === '/api/livekit/token') {
      handleLiveKitTokenApi(req, res);
      return;
    }

    if (parsedUrl.pathname === '/api/staff/moderation') {
      handleStaffModerationApi(req, res);
      return;
    }
    if (parsedUrl.pathname === '/api/supabase/test') {
      verifyAuthorizedStaffHttp(req, null).then((authRes) => {
        if (!authRes.ok) return sendJson(res, 403, { ok: false, error: authRes.error });
        return runSupabaseSelfTest().then((report) => sendJson(res, 200, report));
      }).catch((e) => sendJson(res, 500, { ok: false, error: e.message }));
      return;
    }
    if (parsedUrl.pathname.startsWith('/api/billing/google-play') || parsedUrl.pathname.startsWith('/api/billing/revenuecat')) {
      handleGooglePlayBillingApi(req, res, parsedUrl.pathname).catch((e) => { console.error('[PlayBilling]', e.message); sendJson(res, 500, { ok: false, error: 'Satın alma doğrulama hatası.' }); });
      return;
    }
    if (parsedUrl.pathname.startsWith('/api/staff/')) {
      handleStaffToolsApi(req, res, parsedUrl.pathname).catch(() => sendJson(res, 500, { ok: false, error: 'Sunucu hatası.' }));
      return;
    }

    if (parsedUrl.pathname === '/api/announcements' || parsedUrl.pathname.startsWith('/api/announcements/')) {
      handleAnnouncementsApi(req, res, parsedUrl.pathname).catch(() => sendJson(res, 500, { ok: false, error: 'Sunucu hatası.' }));
      return;
    }
    if (parsedUrl.pathname === '/api/rooms' || parsedUrl.pathname.startsWith('/api/rooms/')) {
      handleRoomsApi(req, res, parsedUrl.pathname).catch(() => sendJson(res, 500, { ok: false, error: 'Sunucu hatası.' }));
      return;
    }

    if (parsedUrl.pathname === '/api/room-music/upload') {
      handleRoomMusicUploadHttp(req, res);
      return;
    }
    if (parsedUrl.pathname.startsWith('/api/room-music/stream/')) {
      handleRoomMusicStreamHttp(req, res, parsedUrl.pathname);
      return;
    }
    if (parsedUrl.pathname === '/api/yt-search') {
      const _rl = checkHttpRateLimit(req, 'yt_search', 25, 60000);
      if (!_rl.allowed) { sendJson(res, 429, { items: [], error: 'Çok fazla arama isteği.' }); return; }
      const q = String(parsedUrl.searchParams.get('q') || '').trim();
      handleYtSearchApi(q, res);
      return;
    }

    if (parsedUrl.pathname === '/api/sfx-proxy') {
      const file = String(parsedUrl.searchParams.get('file') || '').trim();
      handleSfxProxyApi(file, res);
      return;
    }

    if (parsedUrl.pathname === '/api/tts') {
      const _rl = checkHttpRateLimit(req, 'tts_proxy', 30, 60000);
      if (!_rl.allowed) { sendJson(res, 429, { ok: false, error: 'Çok fazla TTS isteği.' }); return; }
      handleTtsProxyApi(parsedUrl.searchParams.get('lang'), parsedUrl.searchParams.get('text'), res);
      return;
    }

    if (parsedUrl.pathname === '/api/report-evidence') {
      handleReportEvidenceUpload(req, res).catch((e) => { console.error('[EvidenceUp]', e.message); sendJson(res, 500, { ok: false, error: 'Kanıt yüklenemedi.' }); });
      return;
    }
    if (parsedUrl.pathname.startsWith('/api/report-evidence/')) {
      handleReportEvidenceServe(parsedUrl.pathname.slice('/api/report-evidence/'.length), req, res).catch(() => { try { res.statusCode = 500; res.end('Hata'); } catch {} });
      return;
    }
    if (parsedUrl.pathname === '/api/report') {
      handleAuthApi('/api/report', req, res).catch((e) => { console.error('[Report]', e.message); sendJson(res, 500, { ok: false, error: 'Şikayet gönderilemedi.' }); });
      return;
    }
    const _rawLegalMap = {
      '/privacy': '/privacy.html',
      '/gizlilik': '/privacy.html',
      '/terms': '/terms.html',
      '/hizmet-sartlari': '/terms.html',
      '/child-safety': '/child-safety.html',
      '/cocuk-guvenligi': '/child-safety.html',
      '/delete-account': '/delete-account.html',
      '/hesap-sil': '/delete-account.html'
    };
    if (_rawLegalMap[parsedUrl.pathname]) {
      parsedUrl.pathname = _rawLegalMap[parsedUrl.pathname];
    }

    if (parsedUrl.pathname.startsWith('/api/auth/')) {
      handleAuthApi(parsedUrl.pathname, req, res).catch((e) => { console.error('[Auth]', e.message); sendJson(res, 500, { ok: false, error: 'Giris sirasinda sunucu hatasi olustu.' }); });
      return;
    }

    let relPath = decodeURIComponent(parsedUrl.pathname);
    if (relPath === '/' || relPath === '') relPath = '/index.html';
    const fullPath = path.normalize(path.join(PUBLIC_DIR, relPath));
    if (!fullPath.startsWith(PUBLIC_DIR)) {
      res.statusCode = 403; res.end('Forbidden'); return;
    }

    fs.stat(fullPath, (statErr, stat) => {
      if (statErr || !stat.isFile()) {
        // Fallback to index.html for SPA routes
        fs.readFile(path.join(PUBLIC_DIR, 'index.html'), (err2, idxData) => {
          if (err2) { res.statusCode = 404; res.end('Not Found'); return; }
          res.setHeader('Content-Type', 'text/html; charset=utf-8');
          res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
          res.setHeader('Pragma', 'no-cache');
          res.setHeader('Expires', '0');
          res.end(idxData);
        });
        return;
      }
      const ext = path.extname(fullPath).toLowerCase();
      const contentType = MIME[ext] || 'application/octet-stream';
      const total = stat.size;
      res.setHeader('Content-Type', contentType);
      res.setHeader('Accept-Ranges', 'bytes');
      if (ext === '.html') {
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
        res.setHeader('Pragma', 'no-cache');
        res.setHeader('Expires', '0');
      } else if (relPath.startsWith('/media/')) {
        res.setHeader('Cache-Control', 'public, max-age=3600');
      }
      const rangeHeader = req.headers.range;
      if (rangeHeader && /^bytes=/.test(rangeHeader)) {
        const parts = rangeHeader.replace(/bytes=/, '').split('-');
        const start = parseInt(parts[0], 10);
        const end = parts[1] ? Math.min(parseInt(parts[1], 10), total - 1) : total - 1;
        if (!isNaN(start) && start >= 0 && start <= end && end < total) {
          res.statusCode = 206;
          res.setHeader('Content-Range', `bytes ${start}-${end}/${total}`);
          res.setHeader('Content-Length', (end - start) + 1);
          if (req.method === 'HEAD') { res.end(); return; }
          fs.createReadStream(fullPath, { start, end }).pipe(res);
          return;
        }
      }
      res.setHeader('Content-Length', total);
      if (req.method === 'HEAD') { res.end(); return; }
      fs.createReadStream(fullPath).pipe(res);
    });
  });

  server.listen(PORT, '0.0.0.0', () => printStartupBanner('Hizli Mod - npm install gerekmez'));
}


// =========================================================
// V199: 0ms RAM-LEDGER ONLINE MINI-GAMES ENGINE (CRASH & ROULETTE)
// - 0ms Synchronous Gold Deduction, Cashout & Payout (Zero Queue / Zero Lag!)
// - Debounced Background Supabase Flush (Zero Blocking HTTP Calls)
// - Monotonic Gold Sequence Numbers (Zero Out-of-Order Refill Bug)
// - Gentle Rocket Climb (0.105) + Hidden ~1% 40x+ Unlimited Odds
// - Instant Forfeit (No Refund) on Disconnect / Exit
// =========================================================
const EU_RED_NUMS = new Set([1,3,5,7,9,12,14,16,18,19,21,23,25,27,30,32,34,36]);
const CRASH_GROWTH_RATE = 0.105;

const zyCrashState = {
  roundId: 1001,
  phase: 'betting', // 'betting' | 'flying' | 'crashed'
  phaseEndsAt: Date.now() + 30000,
  startedAt: 0,
  multiplier: 1.00,
  crashPoint: 2.00,
  jackpot: 2321000,
  bets: [], // { playerId, socketId, token, name, avatar, avatarPhoto, amount, cashedOut, cashoutMult, win, forfeited }
  history: [2.72, 1.07, 1.20, 1.52, 1.37, 4.34, 2.33, 1.66, 1.08, 3.30, 1.50, 2.16]
};

function createEmptyZoneChips() {
  return { zero: [], d1: [], d2: [], d3: [], red: [], black: [], odd: [], even: [] };
}

const zyRouletteState = {
  roundId: 848,
  phase: 'betting', // 'betting' | 'spinning' | 'result'
  phaseEndsAt: Date.now() + 30000,
  winningNumber: 0,
  winningZones: [],
  zoneTotals: { zero: 0, d1: 0, d2: 0, d3: 0, red: 0, black: 0, odd: 0, even: 0 },
  zoneChips: createEmptyZoneChips(), // zone -> [{ id, amount, playerId, x, y }]
  chipSeq: 1,
  playerBets: {}, // pid -> { playerId, socketId, token, name, avatar, avatarPhoto, zones: {}, forfeited: false }
  topWinners: [],
  history: [34, 17, 0, 8, 23, 12, 31, 5, 19, 26, 14, 2]
};

// --- 0ms IN-MEMORY AUTHORITATIVE GOLD LEDGER ---
// pid (UPPER) -> { gold, token, email, seq, dirty, flushTimer, flushing, lastTouch }
const mgGoldCache = new Map();
const mgPreloadInFlight = new Map();

function getMgCachedGold(rawPid) {
  const pid = normPlayerIdUpper(rawPid || '');
  if (!pid) return null;
  const entry = mgGoldCache.get(pid);
  if (!entry) return null;
  // ONLY override DB while an unsaved Mini Games balance write is actively pending!
  if (entry.dirty || entry.flushing) {
    return entry.gold;
  }
  return null;
}

function syncMgCacheExternalGold(rawPid, newGold) {
  const pid = normPlayerIdUpper(rawPid || '');
  if (!pid) return;
  const g = Math.max(0, Math.floor(Number(newGold) || 0));
  const entry = mgGoldCache.get(pid);
  if (entry) {
    entry.gold = g;
    entry.seq += 1;
    entry.dirty = false;
    entry.lastTouch = Date.now();
    if (entry.flushTimer) { clearTimeout(entry.flushTimer); entry.flushTimer = null; }
  }
  updateOnlineUsersGoldCache(pid, g);
}

function updateOnlineUsersGoldCache(pid, newGold) {
  if (!globalOnlineUsersRef || !pid) return;
  for (const u of globalOnlineUsersRef.values()) {
    if (u && normPlayerIdUpper(u.id || '') === pid) u.gold = newGold;
  }
}

async function ensureMgGoldLoaded(token, rawPid, forceFreshIfClean) {
  const pid = normPlayerIdUpper(rawPid || '');
  if (!pid) return null;
  const existing = mgGoldCache.get(pid);
  if (existing) {
    if (existing.dirty || existing.flushing) {
      if (token) existing.token = String(token).trim();
      existing.lastTouch = Date.now();
      return existing;
    }
    if (!forceFreshIfClean && (Date.now() - existing.lastTouch < 60000)) {
      if (token) existing.token = String(token).trim();
      existing.lastTouch = Date.now();
      return existing;
    }
  }
  if (mgPreloadInFlight.has(pid)) {
    return mgPreloadInFlight.get(pid);
  }
  const p = (async () => {
    try {
      const cleanTok = String(token || '').trim();
      let rec = await storeGetUserByPlayerId(pid);
      if (!rec && cleanTok) rec = await storeGetUserByToken(cleanTok);
      if (!rec || !rec.profile) return null;
      const prev = mgGoldCache.get(pid);
      if (prev && prev.dirty) {
        prev.lastTouch = Date.now();
        return prev;
      }
      const entry = {
        gold: Math.max(0, Math.floor(Number(rec.profile.gold) || 0)),
        token: cleanTok || rec.token || '',
        email: rec.email || '',
        seq: prev ? prev.seq + 1 : 1,
        dirty: false,
        flushTimer: prev ? prev.flushTimer : null,
        flushing: false,
        lastTouch: Date.now()
      };
      mgGoldCache.set(pid, entry);
      return entry;
    } catch (e) {
      console.error('[MiniGames] ensureMgGoldLoaded error:', e);
      return null;
    } finally {
      mgPreloadInFlight.delete(pid);
    }
  })();
  mgPreloadInFlight.set(pid, p);
  return p;
}

async function preloadMgUserGold(socket, token, rawPid, rawClientGold) {
  const pid = normPlayerIdUpper(rawPid || '');
  const prevEntry = pid ? mgGoldCache.get(pid) : null;
  const hadActiveMgPending = Boolean(prevEntry && (prevEntry.dirty || prevEntry.flushing));
  const entry = await ensureMgGoldLoaded(token, rawPid, true);
  if (!entry) return;

  // If client arrived with freshly earned gold (e.g. before 750ms profile sync completed)
  // and server DB hasn't received it yet (and no Mini Games deduction is pending), preserve & persist it!
  const cGold = (rawClientGold !== undefined && rawClientGold !== null) ? Math.max(0, Math.floor(Number(rawClientGold) || 0)) : null;
  if (!hadActiveMgPending && cGold !== null && cGold > 0 && entry.gold === 0) {
    entry.gold = cGold;
    entry.seq += 1;
    updateOnlineUsersGoldCache(pid, entry.gold);
    scheduleMgGoldFlush(pid, 200);
  }

  if (socket && socket.connected) {
    socket.emit('mg-gold-sync', { gold: entry.gold, seq: entry.seq, isInit: true });
  }
}

async function flushMgGoldNow(pid) {
  const entry = mgGoldCache.get(pid);
  if (!entry || !entry.dirty || entry.flushing) return;
  entry.flushing = true;
  if (entry.flushTimer) { clearTimeout(entry.flushTimer); entry.flushTimer = null; }
  const targetGold = entry.gold;
  const lockKey = entry.email || pid || entry.token;
  try {
    await withUserLocks([lockKey], async () => {
      let rec = entry.token ? await storeGetUserByToken(entry.token) : null;
      if (!rec) rec = await storeGetUserByPlayerId(pid);
      if (!rec || !rec.profile) return;
      rec.profile.gold = entry.gold; // Always write latest RAM gold
      rec.updatedAt = Date.now();
      await storeUpsertUser(rec);
    });
    if (entry.gold === targetGold) {
      entry.dirty = false;
    } else {
      // Gold changed again during flush; schedule another flush
      scheduleMgGoldFlush(pid, 400);
    }
  } catch (e) {
    console.error('[MiniGames] flushMgGoldNow error:', e);
    scheduleMgGoldFlush(pid, 1500);
  } finally {
    entry.flushing = false;
  }
}

function scheduleMgGoldFlush(pid, delayMs) {
  const entry = mgGoldCache.get(pid);
  if (!entry) return;
  entry.dirty = true;
  entry.lastTouch = Date.now();
  if (entry.flushTimer) clearTimeout(entry.flushTimer);
  entry.flushTimer = setTimeout(() => {
    entry.flushTimer = null;
    flushMgGoldNow(pid);
  }, delayMs || 700);
}

// Periodic cleanup of idle clean entries from mgGoldCache
setInterval(() => {
  const now = Date.now();
  for (const [pid, entry] of mgGoldCache.entries()) {
    if (!entry.dirty && !entry.flushing && (now - entry.lastTouch > 180000)) {
      mgGoldCache.delete(pid);
    }
  }
}, 60000);

function generateFairCrashPoint() {
  // Cryptographically random: balanced ~4% house edge across all targets + hidden 1% 40x+ unlimited
  const randInt = crypto.randomBytes(6).readUIntBE(0, 6);
  const u = randInt / 0x1000000000000; // uniform [0, 1)
  if (u >= 0.99) {
    const tail = Math.max(1e-7, (1 - u) * 100);
    const rawHigh = 40 + ((1 / tail) - 1) * 25;
    return Number(rawHigh.toFixed(2));
  }
  if (u < 0.04) return 1.00;
  const raw = 0.96 / Math.max(1e-6, 1 - u);
  return Number(Math.min(39.99, Math.max(1.01, raw)).toFixed(2));
}

// Balanced Roulette Outcome Selector (hidden server-side odds: 3x ~20%, 2x ~45%, 0 ~2.70%, pure random when idle)
const ROULETTE_OPPOSITE_ZONES = { red: 'black', black: 'red', odd: 'even', even: 'odd' };

function pickBalancedRouletteNumber(playerBetsObj) {
  const activePlayers = Object.values(playerBetsObj || {}).filter(pb => pb && !pb.forfeited);
  const zoneStakes = { zero: 0, d1: 0, d2: 0, d3: 0, red: 0, black: 0, odd: 0, even: 0 };
  let totalStake = 0;
  for (const pb of activePlayers) {
    for (const [z, amt] of Object.entries(pb.zones || {})) {
      const v = Math.max(0, Number(amt) || 0);
      if (v > 0 && zoneStakes[z] !== undefined) {
        zoneStakes[z] += v;
        totalStake += v;
      }
    }
  }
  if (totalStake <= 0) {
    return crypto.randomInt(0, 37);
  }

  const stake3x = zoneStakes.red + zoneStakes.black + zoneStakes.odd + zoneStakes.even;
  const stake2x = zoneStakes.d1 + zoneStakes.d2 + zoneStakes.d3;
  const stakeZero = zoneStakes.zero;

  const u = crypto.randomBytes(6).readUIntBE(0, 6) / 0x1000000000000;

  // Case 1: Only 0 (x36) bet -> pure natural 1/37 (2.70%)
  if (stakeZero > 0 && stake3x === 0 && stake2x === 0) {
    return crypto.randomInt(0, 37);
  }

  // Partition numbers into profitable-for-players vs house-wins
  const winNums = [];
  const loseNums = [];
  for (let n = 0; n <= 36; n++) {
    const wz = getRouletteWinningZones(n);
    let payout = 0;
    for (const z of wz) payout += (zoneStakes[z] || 0) * (ROULETTE_ZONE_MULT[z] || 0);
    if (payout > totalStake) winNums.push(n);
    else loseNums.push(n);
  }

  // Determine target player-win probability based on bet mix: 3x => 20%, 2x => 45%, mixed => weighted blend
  let targetWinProb = 0.20;
  if (stake3x > 0 && stake2x === 0) {
    targetWinProb = 0.20;
  } else if (stake2x > 0 && stake3x === 0) {
    targetWinProb = 0.45;
  } else if (stake3x > 0 && stake2x > 0) {
    targetWinProb = (stake3x * 0.20 + stake2x * 0.45) / (stake3x + stake2x);
  }

  // Preserve natural 2.70% chance for 0 if player bet on 0 alongside others
  if (stakeZero > 0 && u < (1 / 37)) {
    return 0;
  }

  if (winNums.length > 0 && loseNums.length > 0) {
    const bucket = (u < targetWinProb) ? winNums : loseNums;
    return bucket[crypto.randomInt(0, bucket.length)];
  }
  return crypto.randomInt(0, 37);
}

function getRouletteWinningZones(num) {
  const n = Number(num);
  if (n === 0) return ['zero'];
  const zones = [];
  if (n >= 1 && n <= 12) zones.push('d1');
  else if (n >= 13 && n <= 24) zones.push('d2');
  else if (n >= 25 && n <= 36) zones.push('d3');
  zones.push(EU_RED_NUMS.has(n) ? 'red' : 'black');
  zones.push(n % 2 === 1 ? 'odd' : 'even');
  return zones;
}

const ROULETTE_ZONE_MULT = {
  zero: 36, d1: 2, d2: 2, d3: 2, red: 3, black: 3, odd: 3, even: 3
};

function sanitizeCrashBetsPublic() {
  return zyCrashState.bets.slice(0, 40).map(b => ({
    playerId: b.playerId,
    name: b.name,
    avatar: b.avatar,
    avatarPhoto: b.avatarPhoto,
    amount: b.amount,
    cashedOut: Boolean(b.cashedOut),
    cashoutMult: Number(b.cashoutMult || 0),
    win: Number(b.win || 0),
    forfeited: Boolean(b.forfeited)
  }));
}

function getRouletteLivePlayers() {
  return Object.values(zyRouletteState.playerBets).map(pb => {
    let totalBet = 0;
    for (const v of Object.values(pb.zones || {})) totalBet += Number(v) || 0;
    return {
      playerId: pb.playerId,
      name: pb.name,
      avatar: pb.avatar,
      avatarPhoto: pb.avatarPhoto,
      totalBet,
      zones: { ...(pb.zones || {}) },
      forfeited: Boolean(pb.forfeited)
    };
  }).filter(p => p.totalBet > 0).sort((a, b) => b.totalBet - a.totalBet).slice(0, 30);
}

function getMiniGamesSnapshot() {
  return {
    serverNow: Date.now(),
    crash: {
      roundId: zyCrashState.roundId,
      phase: zyCrashState.phase,
      phaseEndsAt: zyCrashState.phaseEndsAt,
      startedAt: zyCrashState.startedAt,
      multiplier: zyCrashState.multiplier,
      crashPoint: zyCrashState.phase === 'crashed' ? zyCrashState.crashPoint : null,
      jackpot: zyCrashState.jackpot,
      bets: sanitizeCrashBetsPublic(),
      history: zyCrashState.history.slice(0, 18)
    },
    roulette: {
      roundId: zyRouletteState.roundId,
      phase: zyRouletteState.phase,
      phaseEndsAt: zyRouletteState.phaseEndsAt,
      winningNumber: zyRouletteState.phase === 'betting' ? null : zyRouletteState.winningNumber,
      winningZones: zyRouletteState.phase === 'betting' ? [] : zyRouletteState.winningZones,
      zoneTotals: { ...zyRouletteState.zoneTotals },
      zoneChips: zyRouletteState.zoneChips,
      livePlayers: getRouletteLivePlayers(),
      topWinners: zyRouletteState.topWinners.slice(0, 8),
      history: zyRouletteState.history.slice(0, 20)
    }
  };
}

// 0ms Synchronous Crash Bet (only awaits once if cold cache)
async function handleCrashBet(socket, d) {
  try {
    if (!d || zyCrashState.phase !== 'betting') return;
    const pid = normPlayerIdUpper(d.playerId || '');
    const amt = Math.floor(Number(d.amount) || 0);
    if (!pid || amt < 100) {
      socket.emit('mg-gold-sync', { rejected: true, reason: 'En az 100 altın bahis yapabilirsin!' });
      return;
    }
    const tok = String(d.token || '').trim();
    const betRoundId = zyCrashState.roundId;

    let entry = mgGoldCache.get(pid);
    if (!entry) entry = await ensureMgGoldLoaded(tok, pid);

    // Re-check phase synchronously BEFORE touching gold (never deduct+refund!)
    if (zyCrashState.phase !== 'betting' || zyCrashState.roundId !== betRoundId) {
      if (entry) socket.emit('mg-gold-sync', { gold: entry.gold, seq: entry.seq, rejected: true, rollbackCrashAmt: amt, roundId: betRoundId, reason: 'Tur başladı!' });
      return;
    }

    if (entry) {
      if (entry.gold < amt) {
        socket.emit('mg-gold-sync', { gold: entry.gold, seq: entry.seq, rejected: true, rollbackCrashAmt: amt, roundId: betRoundId, reason: 'Yeterli altının yok!' });
        return;
      }
      entry.gold -= amt;
      entry.seq += 1;
      updateOnlineUsersGoldCache(pid, entry.gold);
      scheduleMgGoldFlush(pid, 700);
      socket.emit('mg-gold-sync', { gold: entry.gold, seq: entry.seq });
    }

    const reqAuto = Number(d.autoCashout) || 0;
    const cleanAuto = (reqAuto >= 1.1 && reqAuto <= 10000) ? Number(reqAuto.toFixed(2)) : 0;
    let existing = zyCrashState.bets.find(b => b.playerId === pid);
    if (existing) {
      existing.amount += amt;
      existing.socketId = socket.id;
      existing.token = tok || existing.token;
      existing.forfeited = false;
      existing.autoCashout = cleanAuto;
    } else {
      zyCrashState.bets.unshift({
        playerId: pid,
        socketId: socket.id,
        token: tok,
        name: String(d.name || 'Oyuncu').slice(0, 24),
        avatar: String(d.avatar || '🎮').slice(0, 8),
        avatarPhoto: String(d.avatarPhoto || ''),
        amount: amt,
        autoCashout: cleanAuto,
        cashedOut: false,
        cashoutMult: 0,
        win: 0,
        forfeited: false
      });
    }
    zyCrashState.jackpot += Math.max(1, Math.floor(amt * 0.02));
    if (globalIoRef) {
      globalIoRef.emit('mg-crash-bets', {
        roundId: zyCrashState.roundId,
        jackpot: zyCrashState.jackpot,
        bets: sanitizeCrashBetsPublic()
      });
    }
  } catch (e) {
    console.error('[MiniGames] handleCrashBet error:', e);
  }
}

function emitMgGoldSyncToPlayer(pid, preferredSocketId, payload) {
  try {
    if (!globalIoRef) return;
    const sent = new Set();
    if (preferredSocketId) {
      globalIoRef.to(preferredSocketId).emit('mg-gold-sync', payload);
      sent.add(preferredSocketId);
    }
    const up = normPlayerIdUpper(pid || '');
    if (up && typeof onlineUsers !== 'undefined') {
      for (const [sid, u] of onlineUsers.entries()) {
        if (u && normPlayerIdUpper(u.id || u.playerId || '') === up && !sent.has(sid)) {
          globalIoRef.to(sid).emit('mg-gold-sync', payload);
          sent.add(sid);
        }
      }
    }
  } catch (_) {}
}

function executeCrashBetCashout(bet, exactMult, fallbackSocket, fallbackToken) {
  const pid = bet.playerId;
  const mult = Number(Math.max(1.01, exactMult).toFixed(2));
  bet.cashedOut = true;
  bet.cashoutMult = mult;
  bet.win = Math.round(bet.amount * mult);

  let newGold = null;
  let newSeq = 0;
  const entry = mgGoldCache.get(pid);
  if (entry) {
    entry.gold += bet.win;
    entry.seq += 1;
    newGold = entry.gold;
    newSeq = entry.seq;
    updateOnlineUsersGoldCache(pid, entry.gold);
    scheduleMgGoldFlush(pid, 400);
    const payload = { gold: newGold, seq: newSeq, crashWin: bet.win, crashMult: mult, crashRoundId: zyCrashState.roundId };
    if (fallbackSocket) fallbackSocket.emit('mg-gold-sync', payload);
    emitMgGoldSyncToPlayer(pid, fallbackSocket ? null : bet.socketId, payload);
  } else {
    ensureMgGoldLoaded(bet.token || fallbackToken, pid).then((e) => {
      if (!e) return;
      e.gold += bet.win;
      e.seq += 1;
      updateOnlineUsersGoldCache(pid, e.gold);
      scheduleMgGoldFlush(pid, 400);
      const payload = { gold: e.gold, seq: e.seq, crashWin: bet.win, crashMult: mult, crashRoundId: zyCrashState.roundId };
      if (fallbackSocket) fallbackSocket.emit('mg-gold-sync', payload);
      emitMgGoldSyncToPlayer(pid, fallbackSocket ? null : bet.socketId, payload);
    });
  }

  if (globalIoRef) {
    globalIoRef.emit('mg-crash-cashout', {
      roundId: zyCrashState.roundId,
      playerId: pid,
      name: bet.name,
      cashoutMult: mult,
      win: bet.win,
      newGold,
      seq: newSeq,
      bets: sanitizeCrashBetsPublic()
    });
  }
}

function handleCrashSetAuto(socket, d) {
  try {
    if (!d) return;
    const pid = normPlayerIdUpper(d.playerId || '');
    if (!pid) return;
    const bet = zyCrashState.bets.find(b => b.playerId === pid && !b.cashedOut && !b.forfeited);
    if (!bet) return;
    const reqAuto = Number(d.autoCashout) || 0;
    bet.autoCashout = (reqAuto >= 1.1 && reqAuto <= 10000) ? Number(reqAuto.toFixed(2)) : 0;
  } catch {}
}

// 0ms INSTANT SYNCHRONOUS CRASH CASHOUT (EXACT MULTIPLIER, ZERO SLIPPAGE!)
function handleCrashCashout(socket, d) {
  try {
    if (!d || zyCrashState.phase !== 'flying') return;
    const pid = normPlayerIdUpper(d.playerId || '');
    if (!pid) return;
    const bet = zyCrashState.bets.find(b => b.playerId === pid && !b.cashedOut && !b.forfeited);
    if (!bet) return;
    const elapsed = Math.max(0, (Date.now() - zyCrashState.startedAt) / 1000);
    const liveMult = Number(Math.max(1.01, Math.pow(Math.E, CRASH_GROWTH_RATE * elapsed)).toFixed(2));
    if (liveMult >= zyCrashState.crashPoint) return;

    // Honor exact tapped clientMult within normal ping tolerance (0.35x) so 2.00x tap pays EXACT 2.00x
    let finalMult = liveMult;
    const cMult = Number(d.clientMult) || 0;
    if (cMult >= 1.01 && cMult <= liveMult && (liveMult - cMult) <= 0.35) {
      finalMult = Number(cMult.toFixed(2));
    }
    if (finalMult >= zyCrashState.crashPoint) return;
    executeCrashBetCashout(bet, finalMult, socket, d.token);
  } catch (e) {
    console.error('[MiniGames] handleCrashCashout error:', e);
  }
}

// 0ms Synchronous Roulette Bet (Zero Queue, Zero Phantom Refill!)
async function handleRouletteBet(socket, d) {
  try {
    if (!d || zyRouletteState.phase !== 'betting') return;
    const pid = normPlayerIdUpper(d.playerId || '');
    const zone = String(d.zone || '');
    const amt = Math.floor(Number(d.amount) || 0);
    if (!pid || amt < 100 || !ROULETTE_ZONE_MULT[zone]) {
      if (amt > 0 && amt < 100) socket.emit('mg-gold-sync', { rejected: true, reason: 'En az 100 altın bahis yapabilirsin!' });
      return;
    }
    const tok = String(d.token || '').trim();
    const betRoundId = zyRouletteState.roundId;

    let entry = mgGoldCache.get(pid);
    if (!entry) entry = await ensureMgGoldLoaded(tok, pid);

    // Re-check phase synchronously BEFORE deducting (never deduct+refund!)
    if (zyRouletteState.phase !== 'betting' || zyRouletteState.roundId !== betRoundId) {
      if (entry) socket.emit('mg-gold-sync', { gold: entry.gold, seq: entry.seq, rejected: true, rollbackZone: zone, rollbackAmt: amt, roundId: betRoundId, reason: 'Çark dönüyor, yeni turu bekle!' });
      return;
    }

    // Anti-hedge guard: cannot bet opposite 3x zones (Kırmızı+Siyah or Tek+Çift) in the same round
    const oppZone = ROULETTE_OPPOSITE_ZONES[zone];
    const existingPb = zyRouletteState.playerBets[pid];
    if (oppZone && existingPb && !existingPb.forfeited && Number(existingPb.zones[oppZone] || 0) > 0) {
      if (entry) {
        socket.emit('mg-gold-sync', {
          gold: entry.gold,
          seq: entry.seq,
          rejected: true,
          rollbackZone: zone,
          rollbackAmt: amt,
          roundId: betRoundId,
          reason: (zone === 'red' || zone === 'black') ? 'Aynı turda hem Kırmızı hem Siyah oynanamaz!' : 'Aynı turda hem Tek hem Çift oynanamaz!'
        });
      }
      return;
    }

    if (entry) {
      if (entry.gold < amt) {
        socket.emit('mg-gold-sync', { gold: entry.gold, seq: entry.seq, rejected: true, rollbackZone: zone, rollbackAmt: amt, roundId: betRoundId, reason: 'Yeterli altının yok!' });
        return;
      }
      entry.gold -= amt;
      entry.seq += 1;
      updateOnlineUsersGoldCache(pid, entry.gold);
      scheduleMgGoldFlush(pid, 700);
      socket.emit('mg-gold-sync', { gold: entry.gold, seq: entry.seq });
    }

    if (!zyRouletteState.playerBets[pid]) {
      zyRouletteState.playerBets[pid] = {
        playerId: pid,
        socketId: socket.id,
        token: tok,
        name: String(d.name || 'Oyuncu').slice(0, 24),
        avatar: String(d.avatar || '🎮').slice(0, 8),
        avatarPhoto: String(d.avatarPhoto || ''),
        zones: {},
        forfeited: false
      };
    }
    const pb = zyRouletteState.playerBets[pid];
    pb.socketId = socket.id;
    pb.token = tok || pb.token;
    pb.forfeited = false;
    pb.zones[zone] = (pb.zones[zone] || 0) + amt;
    zyRouletteState.zoneTotals[zone] = (zyRouletteState.zoneTotals[zone] || 0) + amt;

    if (!zyRouletteState.zoneChips[zone]) zyRouletteState.zoneChips[zone] = [];
    const chipObj = {
      id: zyRouletteState.chipSeq++,
      zone,
      amount: amt,
      playerId: pid,
      x: 18 + crypto.randomInt(64),
      y: 34 + crypto.randomInt(46)
    };
    zyRouletteState.zoneChips[zone].push(chipObj);
    if (zyRouletteState.zoneChips[zone].length > 26) {
      zyRouletteState.zoneChips[zone].shift();
    }

    if (globalIoRef) {
      globalIoRef.emit('mg-roulette-bets', {
        roundId: zyRouletteState.roundId,
        zoneTotals: { ...zyRouletteState.zoneTotals },
        zoneChips: zyRouletteState.zoneChips,
        lastChip: chipObj,
        livePlayers: getRouletteLivePlayers()
      });
    }
  } catch (e) {
    console.error('[MiniGames] handleRouletteBet error:', e);
  }
}

// 0ms Synchronous Roulette Clear (only during betting phase)
function handleRouletteClear(socket, d) {
  try {
    if (!d || zyRouletteState.phase !== 'betting') return;
    const pid = normPlayerIdUpper(d.playerId || '');
    if (!pid || !zyRouletteState.playerBets[pid]) return;
    const pb = zyRouletteState.playerBets[pid];
    if (pb.forfeited) return;
    let refund = 0;
    for (const [z, v] of Object.entries(pb.zones || {})) {
      refund += Number(v) || 0;
      zyRouletteState.zoneTotals[z] = Math.max(0, (zyRouletteState.zoneTotals[z] || 0) - v);
    }
    delete zyRouletteState.playerBets[pid];
    for (const z of Object.keys(zyRouletteState.zoneChips)) {
      zyRouletteState.zoneChips[z] = (zyRouletteState.zoneChips[z] || []).filter(c => c.playerId !== pid);
    }
    if (refund > 0) {
      const entry = mgGoldCache.get(pid);
      if (entry) {
        entry.gold += refund;
        entry.seq += 1;
        updateOnlineUsersGoldCache(pid, entry.gold);
        scheduleMgGoldFlush(pid, 500);
        socket.emit('mg-gold-sync', { gold: entry.gold, seq: entry.seq });
      }
    }
    if (globalIoRef) {
      globalIoRef.emit('mg-roulette-bets', {
        roundId: zyRouletteState.roundId,
        cleared: true,
        zoneTotals: { ...zyRouletteState.zoneTotals },
        zoneChips: zyRouletteState.zoneChips,
        livePlayers: getRouletteLivePlayers()
      });
    }
  } catch (e) {
    console.error('[MiniGames] handleRouletteClear error:', e);
  }
}

// Background Continuation on Disconnect / Lobby Exit:
// Active bets stay LIVE (NO forfeit, NO refund). If player wins in background, gold is credited & flushed to DB.
function handleMiniGameDisconnectFlush(socketId) {
  try {
    if (!socketId) return;
    for (const b of zyCrashState.bets) {
      if (b.socketId === socketId && b.playerId) flushMgGoldNow(b.playerId);
    }
    for (const pb of Object.values(zyRouletteState.playerBets)) {
      if (pb && pb.socketId === socketId && pb.playerId) flushMgGoldNow(pb.playerId);
    }
  } catch (e) {
    console.error('[MiniGames] handleMiniGameDisconnectFlush error:', e);
  }
}

// Main 100ms ticker for Crash & Roulette
setInterval(() => {
  try {
    const now = Date.now();

    // --- CRASH TICK ---
    if (zyCrashState.phase === 'betting') {
      if (now >= zyCrashState.phaseEndsAt) {
        zyCrashState.phase = 'flying';
        zyCrashState.startedAt = now;
        zyCrashState.multiplier = 1.00;
        zyCrashState.crashPoint = generateFairCrashPoint();
        if (globalIoRef) {
          globalIoRef.emit('mg-crash-launch', {
            roundId: zyCrashState.roundId,
            startedAt: now,
            serverNow: now
          });
        }
      }
    } else if (zyCrashState.phase === 'flying') {
      const elapsed = Math.max(0, (now - zyCrashState.startedAt) / 1000);
      const curMult = Number(Math.pow(Math.E, CRASH_GROWTH_RATE * elapsed).toFixed(2));
      zyCrashState.multiplier = curMult;
      // Server-authoritative EXACT auto-cashout (0.00x slippage: 2.00x = EXACT 2.00x!)
      for (const b of zyCrashState.bets) {
        if (!b.cashedOut && !b.forfeited && b.autoCashout >= 1.1 && curMult >= b.autoCashout && b.autoCashout < zyCrashState.crashPoint) {
          executeCrashBetCashout(b, b.autoCashout, null, b.token);
        }
      }
      if (curMult >= zyCrashState.crashPoint) {
        zyCrashState.phase = 'crashed';
        zyCrashState.multiplier = zyCrashState.crashPoint;
        zyCrashState.phaseEndsAt = now + 3800;
        zyCrashState.history.unshift(zyCrashState.crashPoint);
        if (zyCrashState.history.length > 18) zyCrashState.history.length = 18;
        if (globalIoRef) {
          globalIoRef.emit('mg-crash-boom', {
            roundId: zyCrashState.roundId,
            crashPoint: zyCrashState.crashPoint,
            history: zyCrashState.history.slice(0, 18),
            phaseEndsAt: zyCrashState.phaseEndsAt,
            serverNow: now
          });
        }
      }
    } else if (zyCrashState.phase === 'crashed') {
      if (now >= zyCrashState.phaseEndsAt) {
        zyCrashState.roundId += 1;
        zyCrashState.phase = 'betting';
        zyCrashState.phaseEndsAt = now + 30000;
        zyCrashState.multiplier = 1.00;
        zyCrashState.bets = [];
        if (globalIoRef) {
          globalIoRef.emit('mg-crash-newround', {
            roundId: zyCrashState.roundId,
            phaseEndsAt: zyCrashState.phaseEndsAt,
            jackpot: zyCrashState.jackpot,
            serverNow: now
          });
        }
      }
    }

    // --- ROULETTE TICK ---
    if (zyRouletteState.phase === 'betting') {
      if (now >= zyRouletteState.phaseEndsAt) {
        zyRouletteState.phase = 'spinning';
        zyRouletteState.phaseEndsAt = now + 5600;
        const winNum = pickBalancedRouletteNumber(zyRouletteState.playerBets);
        const winZones = getRouletteWinningZones(winNum);
        zyRouletteState.winningNumber = winNum;
        zyRouletteState.winningZones = winZones;
        zyRouletteState.topWinners = [];
        if (globalIoRef) {
          globalIoRef.emit('mg-roulette-spin', {
            roundId: zyRouletteState.roundId,
            winningNumber: winNum,
            winningZones: winZones,
            phaseEndsAt: zyRouletteState.phaseEndsAt,
            serverNow: now
          });
        }
      }
    } else if (zyRouletteState.phase === 'spinning') {
      if (now >= zyRouletteState.phaseEndsAt) {
        zyRouletteState.phase = 'result';
        zyRouletteState.phaseEndsAt = now + 4500;
        zyRouletteState.history.unshift(zyRouletteState.winningNumber);
        if (zyRouletteState.history.length > 20) zyRouletteState.history.length = 20;

        // 0ms Synchronous Winner Payouts in RAM Ledger + Background Flush
        const winners = [];
        for (const pb of Object.values(zyRouletteState.playerBets)) {
          if (!pb || pb.forfeited) continue;
          let totalWin = 0, totalBet = 0;
          for (const [z, amt] of Object.entries(pb.zones || {})) {
            totalBet += amt;
            if (zyRouletteState.winningZones.includes(z)) totalWin += Math.round(amt * (ROULETTE_ZONE_MULT[z] || 0));
          }
          if (totalWin > 0) {
            winners.push({ playerId: pb.playerId, name: pb.name, avatar: pb.avatar, avatarPhoto: pb.avatarPhoto, win: totalWin, bet: totalBet });
            const rId = zyRouletteState.roundId;
            const wNum = zyRouletteState.winningNumber;
            const entry = mgGoldCache.get(pb.playerId);
            if (entry) {
              entry.gold += totalWin;
              entry.seq += 1;
              updateOnlineUsersGoldCache(pb.playerId, entry.gold);
              scheduleMgGoldFlush(pb.playerId, 350);
              emitMgGoldSyncToPlayer(pb.playerId, pb.socketId, {
                gold: entry.gold,
                seq: entry.seq,
                rouletteWin: totalWin,
                rouletteRoundId: rId,
                winningNumber: wNum
              });
            } else {
              ensureMgGoldLoaded(pb.token, pb.playerId).then((e) => {
                if (!e) return;
                e.gold += totalWin;
                e.seq += 1;
                updateOnlineUsersGoldCache(pb.playerId, e.gold);
                scheduleMgGoldFlush(pb.playerId, 350);
                emitMgGoldSyncToPlayer(pb.playerId, pb.socketId, {
                  gold: e.gold,
                  seq: e.seq,
                  rouletteWin: totalWin,
                  rouletteRoundId: rId,
                  winningNumber: wNum
                });
              });
            }
          }
        }
        winners.sort((a, b) => b.win - a.win);
        zyRouletteState.topWinners = winners.slice(0, 8);

        if (globalIoRef) {
          globalIoRef.emit('mg-roulette-result', {
            roundId: zyRouletteState.roundId,
            winningNumber: zyRouletteState.winningNumber,
            winningZones: zyRouletteState.winningZones,
            topWinners: zyRouletteState.topWinners,
            history: zyRouletteState.history.slice(0, 20),
            phaseEndsAt: zyRouletteState.phaseEndsAt,
            serverNow: now
          });
        }
      }
    } else if (zyRouletteState.phase === 'result') {
      if (now >= zyRouletteState.phaseEndsAt) {
        zyRouletteState.roundId += 1;
        zyRouletteState.phase = 'betting';
        zyRouletteState.phaseEndsAt = now + 30000;
        zyRouletteState.zoneTotals = { zero: 0, d1: 0, d2: 0, d3: 0, red: 0, black: 0, odd: 0, even: 0 };
        zyRouletteState.zoneChips = createEmptyZoneChips();
        zyRouletteState.playerBets = {};
        zyRouletteState.topWinners = [];
        if (globalIoRef) {
          globalIoRef.emit('mg-roulette-newround', {
            roundId: zyRouletteState.roundId,
            phaseEndsAt: zyRouletteState.phaseEndsAt,
            serverNow: now
          });
        }
      }
    }
  } catch (mgErr) {
    console.error('[MiniGames] Tick error:', mgErr);
  }
}, 40);


// =========================================================
// V208: VIP BLACKJACK 21 — SERVER-AUTHORITATIVE ENGINE (100% CRYPTO 6-DECK SHOE, NO SPLIT)
// =========================================================
const BJ_SUITS = ['S', 'H', 'D', 'C']; // Spades, Hearts, Diamonds, Clubs
const BJ_RANKS = ['A', '2', '3', '4', '5', '6', '7', '8', '9', '10', 'J', 'Q', 'K'];
const blackjackSessions = new Map(); // pid -> session
const blackjackShoes = new Map(); // pid -> cryptographically shuffled 6-deck shoe

function bjBuildCryptoShoe(numDecks = 6) {
  const shoe = [];
  for (let d = 0; d < numDecks; d++) {
    for (const s of BJ_SUITS) {
      for (const r of BJ_RANKS) shoe.push({ r, s });
    }
  }
  // Fisher-Yates shuffle using Node crypto.randomInt (100% cryptographically random)
  for (let i = shoe.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    const tmp = shoe[i];
    shoe[i] = shoe[j];
    shoe[j] = tmp;
  }
  return shoe;
}

function bjDrawCard(pid) {
  let shoe = pid ? blackjackShoes.get(pid) : null;
  if (!shoe || shoe.length < 52) {
    shoe = bjBuildCryptoShoe(6);
    if (pid) blackjackShoes.set(pid, shoe);
  }
  return shoe.pop();
}

function bjCardVal(c) {
  if (c.r === 'A') return 11;
  if (c.r === 'K' || c.r === 'Q' || c.r === 'J' || c.r === '10') return 10;
  return Number(c.r) || 0;
}

function bjHandScore(cards) {
  let total = 0, aces = 0;
  for (const c of cards) {
    if (c.r === 'A') { total += 11; aces++; }
    else total += bjCardVal(c);
  }
  while (total > 21 && aces > 0) { total -= 10; aces--; }
  return total;
}

function bjIsNatural21(cards) {
  return cards.length === 2 && bjHandScore(cards) === 21;
}

function bjFinishDealerAndSettle(session, entry, pid) {
  // v241: Dealer ALWAYS draws to at least 17 (even if player busted > 21)
  while (bjHandScore(session.dealerCards) < 17) {
    session.dealerCards.push(bjDrawCard(pid));
  }
  const dScore = bjHandScore(session.dealerCards);
  const dNatural = bjIsNatural21(session.dealerCards);

  let totalPayout = 0;
  let totalBet = 0;
  const handResults = [];

  for (const h of session.hands) {
    totalBet += h.bet;
    const pScore = bjHandScore(h.cards);
    const pNatural = bjIsNatural21(h.cards);
    let outcome = 'lose';
    let payout = 0;

    if (pScore > 21) {
      outcome = 'bust';
      payout = 0;
    } else if (pNatural && !dNatural) {
      outcome = 'blackjack';
      payout = Math.round(h.bet * 2.5); // 3'e 2 öder
    } else if (dNatural && !pNatural) {
      outcome = 'lose';
      payout = 0;
    } else if (dScore > 21 || pScore > dScore) {
      outcome = 'win';
      payout = h.bet * 2;
    } else if (pScore === dScore) {
      outcome = 'push';
      payout = h.bet;
    } else {
      outcome = 'lose';
      payout = 0;
    }
    totalPayout += payout;
    handResults.push({ outcome, payout, score: pScore, bet: h.bet });
  }

  session.phase = 'settled';
  session.totalPayout = totalPayout;
  session.totalBet = totalBet;
  session.handResults = handResults;

  if (entry && totalPayout > 0) {
    entry.gold += totalPayout;
    entry.seq += 1;
    updateOnlineUsersGoldCache(pid, entry.gold);
  }
  if (entry) scheduleMgGoldFlush(pid, 400);
  blackjackSessions.delete(pid);

  return {
    phase: 'settled',
    dealerCards: session.dealerCards,
    dealerScore: dScore,
    dealerHidden: false,
    hands: session.hands.map((h, i) => ({
      cards: h.cards,
      score: bjHandScore(h.cards),
      bet: h.bet,
      outcome: handResults[i].outcome,
      payout: handResults[i].payout
    })),
    activeHandIdx: 0,
    totalBet,
    totalPayout,
    canHit: false,
    canStand: false,
    canDouble: false,
    gold: entry ? entry.gold : null,
    seq: entry ? entry.seq : 0
  };
}

function bjBuildPlayingPayload(session, entry) {
  const cur = session.hands[0];
  const canDouble = cur && cur.cards.length === 2 && (!entry || entry.gold >= cur.bet);

  return {
    phase: 'playing',
    dealerCards: [session.dealerCards[0], { r: '?', s: '?' }],
    dealerScore: bjCardVal(session.dealerCards[0]),
    dealerHidden: true,
    hands: session.hands.map(h => ({
      cards: h.cards,
      score: bjHandScore(h.cards),
      bet: h.bet,
      outcome: h.outcome || null,
      payout: 0
    })),
    activeHandIdx: 0,
    totalBet: session.hands.reduce((a, h) => a + h.bet, 0),
    totalPayout: 0,
    canHit: true,
    canStand: true,
    canDouble: Boolean(canDouble),
    gold: entry ? entry.gold : null,
    seq: entry ? entry.seq : 0
  };
}

async function handleBlackjackDeal(socket, d) {
  try {
    if (!d) return;
    const pid = normPlayerIdUpper(d.playerId || '');
    const tok = String(d.token || '').trim();
    const bet = Math.max(100, Math.min(10000000, Math.floor(Number(d.amount) || 0)));
    if (!pid || bet <= 0) return;

    let entry = mgGoldCache.get(pid);
    if (!entry) entry = await ensureMgGoldLoaded(tok, pid);

    if (entry) {
      if (entry.gold < bet) {
        socket.emit('mg-bj-state', { rejected: true, reason: 'Yeterli altının yok!', gold: entry.gold, seq: entry.seq });
        return;
      }
      entry.gold -= bet;
      entry.seq += 1;
      updateOnlineUsersGoldCache(pid, entry.gold);
      scheduleMgGoldFlush(pid, 600);
    }

    // 100% cryptographically random alternating deal from 6-deck shoe
    const p1 = bjDrawCard(pid);
    const d1 = bjDrawCard(pid);
    const p2 = bjDrawCard(pid);
    const d2 = bjDrawCard(pid);
    const pCards = [p1, p2];
    const dCards = [d1, d2];

    const session = {
      playerId: pid,
      phase: 'playing',
      activeHandIdx: 0,
      dealerCards: dCards,
      hands: [{ cards: pCards, bet, outcome: null }]
    };

    if (bjIsNatural21(pCards) || bjIsNatural21(dCards)) {
      const payload = bjFinishDealerAndSettle(session, entry, pid);
      socket.emit('mg-bj-state', payload);
      return;
    }

    blackjackSessions.set(pid, session);
    socket.emit('mg-bj-state', bjBuildPlayingPayload(session, entry));
  } catch (e) {
    console.error('[MiniGames] handleBlackjackDeal error:', e);
  }
}

async function handleBlackjackAction(socket, d) {
  try {
    if (!d) return;
    const pid = normPlayerIdUpper(d.playerId || '');
    const action = String(d.action || '').toLowerCase();
    const session = blackjackSessions.get(pid);
    if (!session || session.phase !== 'playing') return;

    let entry = mgGoldCache.get(pid);
    if (!entry && d.token) entry = await ensureMgGoldLoaded(d.token, pid);

    const cur = session.hands[0];
    if (!cur) return;

    if (action === 'hit') {
      cur.cards.push(bjDrawCard(pid));
      const sc = bjHandScore(cur.cards);
      if (sc >= 21) {
        if (sc > 21) cur.outcome = 'bust';
        socket.emit('mg-bj-state', bjFinishDealerAndSettle(session, entry, pid));
      } else {
        socket.emit('mg-bj-state', bjBuildPlayingPayload(session, entry));
      }
    } else if (action === 'stand') {
      socket.emit('mg-bj-state', bjFinishDealerAndSettle(session, entry, pid));
    } else if (action === 'double') {
      if (cur.cards.length !== 2) return;
      if (entry) {
        if (entry.gold < cur.bet) {
          socket.emit('mg-bj-state', { rejected: true, reason: 'İkiye katlamak için yeterli altının yok!', gold: entry.gold, seq: entry.seq });
          return;
        }
        entry.gold -= cur.bet;
        entry.seq += 1;
        updateOnlineUsersGoldCache(pid, entry.gold);
      }
      cur.bet *= 2;
      cur.cards.push(bjDrawCard(pid));
      if (bjHandScore(cur.cards) > 21) cur.outcome = 'bust';
      socket.emit('mg-bj-state', bjFinishDealerAndSettle(session, entry, pid));
    }
  } catch (e) {
    console.error('[MiniGames] handleBlackjackAction error:', e);
  }
}

// =========================================================
// V210: VIP ZAR DUELLOSU & ALTIN KAZI KAZAN (100% CRYPTO RANDOM)
// =========================================================
const kaziSessions = new Map();

function mgCryptoInt(min, maxExclusive) {
  return crypto.randomInt(min, maxExclusive);
}

async function handleZarRoll(socket, d) {
  try {
    if (!d) return;
    const pid = normPlayerIdUpper(d.playerId || '');
    const tok = String(d.token || '').trim();
    const rawBets = d.bets && typeof d.bets === 'object' ? d.bets : {};
    const bSmall  = Math.max(0, Math.min(10000000, Math.floor(Number(rawBets.small) || 0)));
    const bTriple = Math.max(0, Math.min(10000000, Math.floor(Number(rawBets.triple) || 0)));
    const bBig    = Math.max(0, Math.min(10000000, Math.floor(Number(rawBets.big) || 0)));
    const totalBet = bSmall + bTriple + bBig;
    if (!pid || totalBet < 100 || totalBet > 20000000) {
      socket.emit('mg-zar-result', { rejected: true, reason: 'En az 100 altın bahis yapmalısın!' });
      return;
    }

    let entry = mgGoldCache.get(pid);
    if (!entry) entry = await ensureMgGoldLoaded(tok, pid);

    if (entry) {
      if (entry.gold < totalBet) {
        socket.emit('mg-zar-result', { rejected: true, reason: 'Yeterli altının yok!', gold: entry.gold, seq: entry.seq });
        return;
      }
      entry.gold -= totalBet;
      entry.seq += 1;
    }

    const d1 = mgCryptoInt(1, 7);
    const d2 = mgCryptoInt(1, 7);
    const d3 = mgCryptoInt(1, 7);
    const total = d1 + d2 + d3;
    const isTriple = (d1 === d2 && d2 === d3);

    let winZone = 'small';
    let payout = 0;
    if (isTriple) {
      winZone = 'triple';
      payout = bTriple * 150;
    } else if (total >= 4 && total <= 10) {
      winZone = 'small';
      payout = bSmall * 2;
    } else {
      winZone = 'big';
      payout = bBig * 2;
    }

    if (entry) {
      if (payout > 0) {
        entry.gold += payout;
        entry.seq += 1;
      }
      updateOnlineUsersGoldCache(pid, entry.gold);
      scheduleMgGoldFlush(pid, 600);
    }

    socket.emit('mg-zar-result', {
      dice: [d1, d2, d3],
      total,
      isTriple,
      winZone,
      totalBet,
      payout,
      gold: entry ? entry.gold : undefined,
      seq: entry ? entry.seq : undefined
    });
  } catch (e) {
    console.error('[MiniGames] handleZarRoll error:', e);
  }
}

const KAZI_LINES = [
  [0, 1, 2], [3, 4, 5], [6, 7, 8], // Yatay
  [0, 3, 6], [1, 4, 7], [2, 5, 8], // Dikey
  [0, 4, 8], [2, 4, 6]             // Capraz
];
const KAZI_MIN_BET = 5000;
const KAZI_LOSING_TEMPLATES = [
  ['crown', 'diamond', 'x50', 'x50', 'diamond', 'crown', 'crown', 'x50', 'diamond'],
  ['diamond', 'x50', 'crown', 'crown', 'x50', 'diamond', 'diamond', 'crown', 'x50'],
  ['x50', 'crown', 'diamond', 'diamond', 'crown', 'x50', 'x50', 'diamond', 'crown'],
  ['crown', 'x50', 'diamond', 'diamond', 'x50', 'crown', 'x50', 'diamond', 'crown'],
  ['diamond', 'crown', 'x50', 'x50', 'crown', 'diamond', 'crown', 'x50', 'diamond'],
  ['x50', 'diamond', 'crown', 'crown', 'diamond', 'x50', 'diamond', 'x50', 'crown']
];

function kaziHasAnyLine(board) {
  for (const [a, b, c] of KAZI_LINES) {
    if (board[a] && board[a] === board[b] && board[b] === board[c]) return true;
  }
  return false;
}

function kaziFindWinningLine(board) {
  for (const line of KAZI_LINES) {
    const [a, b, c] = line;
    if (board[a] && board[a] === board[b] && board[b] === board[c]) {
      return { line: line.slice(), sym: board[a] };
    }
  }
  return null;
}

function buildKaziBoard(bet) {
  const roll = mgCryptoInt(0, 1000);
  let targetSym = null;
  let mult = 0;
  let label = '';

  if (roll < 10) {
    // 1.0%: 3'lu x50 Sira -> x50 Buyuk Odul
    targetSym = 'x50'; mult = 50; label = "3'LÜ x50 BÜYÜK ÖDÜL!";
  } else if (roll < 60) {
    // 5.0%: 3'lu Kraliyet Taci Sira -> x10 Odul
    targetSym = 'crown'; mult = 10; label = "3'LÜ KRALİYET TACI (x10)";
  } else if (roll < 260) {
    // 20.0%: 3'lu Zumrut Elmas Sira -> x3 Odul
    targetSym = 'diamond'; mult = 3; label = "3'LÜ ZÜMRÜT ELMAS (x3)";
  }

  if (!targetSym) {
    const safePool = KAZI_LOSING_TEMPLATES.filter(t => !kaziHasAnyLine(t));
    const tpl = (safePool.length ? safePool[mgCryptoInt(0, safePool.length)] : KAZI_LOSING_TEMPLATES[0]).slice();
    // Final guarantee: if any line somehow matches, pay it out rather than cheating the player
    const accidental = kaziFindWinningLine(tpl);
    if (accidental) {
      const m = accidental.sym === 'x50' ? 50 : (accidental.sym === 'crown' ? 10 : 3);
      const lb = accidental.sym === 'x50' ? "3'LÜ x50 BÜYÜK ÖDÜL!" : (accidental.sym === 'crown' ? "3'LÜ KRALİYET TACI (x10)" : "3'LÜ ZÜMRÜT ELMAS (x3)");
      return { board: tpl, winIndices: accidental.line, payout: bet * m, label: lb };
    }
    return { board: tpl, winIndices: [], payout: 0, label: '' };
  }

  // Pick one random winning line (horizontal, vertical, or diagonal)
  const line = KAZI_LINES[mgCryptoInt(0, KAZI_LINES.length)];
  const others = ['crown', 'diamond', 'x50'].filter(s => s !== targetSym);
  let board = null;
  for (let attempt = 0; attempt < 80; attempt++) {
    const cand = new Array(9).fill(null);
    for (const idx of line) cand[idx] = targetSym;
    for (let i = 0; i < 9; i++) {
      if (!cand[i]) cand[i] = others[mgCryptoInt(0, others.length)];
    }
    // Ensure ONLY the chosen winning line forms a 3-in-a-row
    let extraLine = false;
    for (const [a, b, c] of KAZI_LINES) {
      if (a === line[0] && b === line[1] && c === line[2]) continue;
      if (cand[a] === cand[b] && cand[b] === cand[c]) { extraLine = true; break; }
    }
    if (!extraLine) { board = cand; break; }
  }
  if (!board) {
    board = KAZI_LOSING_TEMPLATES[0].slice();
    for (const idx of line) board[idx] = targetSym;
  }

  return {
    board,
    winIndices: line.slice(),
    payout: bet * mult,
    label
  };
}

async function handleKaziBuy(socket, d) {
  try {
    if (!d) return;
    const pid = normPlayerIdUpper(d.playerId || '');
    const tok = String(d.token || '').trim();
    const rawBet = Math.floor(Number(d.amount) || 0);
    if (!pid) return;
    if (rawBet < KAZI_MIN_BET) {
      socket.emit('mg-kazi-card', { rejected: true, reason: 'Altın Kazı Kazan için en az 5.000 altın bahis yapmalısın!' });
      return;
    }
    const bet = Math.min(10000000, rawBet);

    let entry = mgGoldCache.get(pid);
    if (!entry) entry = await ensureMgGoldLoaded(tok, pid);

    // Auto-credit any unclaimed previous card first so gold is never lost
    const prev = kaziSessions.get(pid);
    if (prev && prev.payout > 0 && entry) {
      entry.gold += prev.payout;
      entry.seq += 1;
      kaziSessions.delete(pid);
    }

    if (entry) {
      if (entry.gold < bet) {
        socket.emit('mg-kazi-card', { rejected: true, reason: 'Yeterli altının yok!', gold: entry.gold, seq: entry.seq });
        return;
      }
      entry.gold -= bet;
      entry.seq += 1;
      updateOnlineUsersGoldCache(pid, entry.gold);
      scheduleMgGoldFlush(pid, 600);
    }

    const cardId = 'KZ-' + Date.now() + '-' + mgCryptoInt(1000, 9999);
    const built = buildKaziBoard(bet);
    kaziSessions.set(pid, { cardId, bet, ...built });

    socket.emit('mg-kazi-card', {
      cardId,
      bet,
      board: built.board,
      winIndices: built.winIndices,
      payout: built.payout,
      label: built.label,
      gold: entry ? entry.gold : undefined,
      seq: entry ? entry.seq : undefined
    });
  } catch (e) {
    console.error('[MiniGames] handleKaziBuy error:', e);
  }
}

async function handleKaziClaim(socket, d) {
  try {
    if (!d) return;
    const pid = normPlayerIdUpper(d.playerId || '');
    const tok = String(d.token || '').trim();
    const cardId = String(d.cardId || '');
    if (!pid) return;
    const sess = kaziSessions.get(pid);
    if (!sess || (cardId && sess.cardId !== cardId)) return;
    kaziSessions.delete(pid);

    let entry = mgGoldCache.get(pid);
    if (!entry) entry = await ensureMgGoldLoaded(tok, pid);
    if (entry && sess.payout > 0) {
      entry.gold += sess.payout;
      entry.seq += 1;
      updateOnlineUsersGoldCache(pid, entry.gold);
      scheduleMgGoldFlush(pid, 600);
    }
    socket.emit('mg-kazi-claimed', {
      cardId: sess.cardId,
      payout: sess.payout,
      gold: entry ? entry.gold : undefined,
      seq: entry ? entry.seq : undefined
    });
  } catch (e) {
    console.error('[MiniGames] handleKaziClaim error:', e);
  }
}
