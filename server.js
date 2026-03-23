// ============================================================
// PPG EVE TOOLS - SERVER (Session 8 - Live Ready)
// ============================================================
// New in Session 8:
//   - Persistent Tokens: refresh tokens encrypted to tokens.enc so characters
//     survive server restarts without needing to re-login
//   - Discord @Role Mentions: optional role ID in Settings pings a role in webhook
//   - Killmail Loss Detection: polls ESI killmails during session; on ship loss
//     fetches Jita hull value and subtracts from net ISK. Shows "LOSS DETECTED"
//     in Discord embed and History with hull cost breakdown.
//   - Leaderboard API: /api/leaderboard returns top earners across all history
//     with total ISK, sessions, best session, best ISK/hr — ready for website use
// ============================================================
// Preserved from Session 7:
//   - Discord Webhook, CSV Export, ISK Goal Tracker, Multi-Station, Settings Tab
// ============================================================
require('dotenv').config();
const express    = require('express');
const session    = require('express-session');
const axios      = require('axios');
const http       = require('http');
const WebSocket  = require('ws');
const path       = require('path');
const fs         = require('fs');
// SESSION 8: crypto is built into Node.js — no install needed.
// Used to AES-256-GCM encrypt the saved refresh tokens file.
const crypto     = require('crypto');

const app    = express();
const server = http.createServer(app);

const DATA_FILE     = path.join(__dirname, 'fleets.json');
const HISTORY_FILE  = path.join(__dirname, 'history.json');
// SESSION 7: persistent settings (discord webhook URL, ISK goal, station prefs)
const SETTINGS_FILE = path.join(__dirname, 'settings.json');
// SESSION 8: encrypted refresh token store so characters survive restarts
const TOKENS_FILE   = path.join(__dirname, 'tokens.enc');

// ── Settings helpers ──
function loadSettings() {
  try {
    if (fs.existsSync(SETTINGS_FILE)) return JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf8'));
  } catch (e) { console.warn('[Settings] Could not load:', e.message); }
  // Defaults
  return { discordWebhook: '', iskGoal: 0, trackedStations: [], discordRoleId: '' };
}
function saveSettings(s) {
  try { fs.writeFileSync(SETTINGS_FILE, JSON.stringify(s, null, 2)); }
  catch (e) { console.warn('[Settings] Could not save:', e.message); }
}
let appSettings = loadSettings();

// ============================================================
// SESSION 8 — PERSISTENT ENCRYPTED REFRESH TOKENS
// ============================================================
// Saves each character's refresh_token to tokens.enc using AES-256-GCM
// so characters don't need to re-login after a server restart.
//
// Encryption key is derived from SESSION_SECRET in your .env file.
// tokens.enc is just a local file — safe as long as your machine is secure.
//
// How it works:
//   saveTokenStore()  — called whenever tokens change (login, refresh, remove)
//   loadTokenStore()  — called at startup; restores characters map with tokens
//   The characters Map gets repopulated with name, portrait, and refreshToken.
//   access_tokens are NOT stored (they expire in 20 min anyway).
// ============================================================

// Derive a 32-byte AES key from SESSION_SECRET using SHA-256
function getEncKey() {
  return crypto.createHash('sha256')
    .update(process.env.SESSION_SECRET || 'ppg-dev-secret')
    .digest(); // returns Buffer of 32 bytes
}

// Encrypt a plain-text string → { iv, tag, data } all as hex strings
function encryptStr(plaintext) {
  const key = getEncKey();
  const iv  = crypto.randomBytes(12); // 96-bit IV for GCM
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return JSON.stringify({
    iv:   iv.toString('hex'),
    tag:  cipher.getAuthTag().toString('hex'),
    data: enc.toString('hex')
  });
}

// Decrypt a string previously produced by encryptStr
function decryptStr(cipherJson) {
  const key = getEncKey();
  const { iv, tag, data } = JSON.parse(cipherJson);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'hex'));
  decipher.setAuthTag(Buffer.from(tag, 'hex'));
  return decipher.update(data, 'hex', 'utf8') + decipher.final('utf8');
}

// Save all non-demo characters' refresh tokens to tokens.enc
function saveTokenStore() {
  try {
    const store = {};
    for (const [charId, char] of characters.entries()) {
      if (char.demoMode || !char.refreshToken) continue;
      store[charId] = {
        name:         char.name,
        portrait:     char.portrait,
        refreshToken: char.refreshToken
      };
    }
    const plaintext = JSON.stringify(store);
    fs.writeFileSync(TOKENS_FILE, encryptStr(plaintext));
  } catch (e) {
    console.warn('[Tokens] Could not save token store:', e.message);
  }
}

// Load token store at startup and repopulate characters Map
// Characters loaded this way will silently refresh their access tokens on first ESI call
function loadTokenStore() {
  try {
    if (!fs.existsSync(TOKENS_FILE)) return;
    const cipherJson = fs.readFileSync(TOKENS_FILE, 'utf8');
    const store = JSON.parse(decryptStr(cipherJson));
    let loaded = 0;
    for (const [charId, info] of Object.entries(store)) {
      if (characters.has(charId)) continue; // already logged in this session — skip
      characters.set(charId, {
        id:           charId,
        name:         info.name,
        portrait:     info.portrait,
        accessToken:  null,       // no access token yet — esiGet will refresh on first call
        refreshToken: info.refreshToken,
        tokenExpired: false,
        demoMode:     false,
        restoredFromDisk: true    // flag so UI can show "restored" vs "online" state
      });
      loaded++;
    }
    if (loaded > 0) console.log(`[Tokens] Restored ${loaded} character(s) from encrypted token store`);
  } catch (e) {
    console.warn('[Tokens] Could not load token store (wrong key or corrupt file):', e.message);
    // Non-fatal — user will need to re-login once if this fails
  }
}

function loadFleetData() {
  try {
    if (fs.existsSync(DATA_FILE)) return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch (e) { console.warn('[Data] Could not load fleets.json:', e.message); }
  return { fleets: [], unassigned: [] };
}

function saveFleetData() {
  try {
    fs.writeFileSync(DATA_FILE, JSON.stringify({
      fleets: Array.from(fleets.values()).map(f => ({ ...f, memberIds: f.memberIds })),
      unassigned: [...unassigned]
    }, null, 2));
  } catch (e) { console.warn('[Data] Could not save:', e.message); }
}

function loadHistory() {
  try {
    if (fs.existsSync(HISTORY_FILE)) return JSON.parse(fs.readFileSync(HISTORY_FILE, 'utf8'));
  } catch (e) { console.warn('[History] Could not load:', e.message); }
  return [];
}

function saveHistory(entries) {
  try { fs.writeFileSync(HISTORY_FILE, JSON.stringify(entries, null, 2)); }
  catch (e) { console.warn('[History] Could not save:', e.message); }
}

let sessionHistory = loadHistory();

function recordSessionHistory(charId, sess, stopTime) {
  const char = characters.get(charId);
  const iskEarned  = sess.currentWallet - sess.startWallet;
  const durationMs = stopTime - sess.startTime;
  const elapsedHrs = durationMs / 3600000;
  const iskPerHour = elapsedHrs > 0.001 ? Math.round(iskEarned / elapsedHrs) : 0;

  // SESSION 6: include net profit fields
  const potentialIsk  = sess.potentialIsk  || 0;
  const consumedValue = sess.consumedValue || 0;
  const netIsk        = sess.netIsk        != null ? sess.netIsk : iskEarned;
  const trueIskPerHour = elapsedHrs > 0.001 ? Math.round(netIsk / elapsedHrs) : 0;

  const entry = {
    id:            'h_' + Date.now() + '_' + Math.random().toString(36).substr(2, 4),
    characterId:   charId,
    characterName: char?.name || 'Unknown',
    portrait:      char?.portrait || null,
    startTime:     sess.startTime,
    stopTime,
    durationMs,
    iskEarned,
    iskPerHour,
    demoMode:      sess.demoMode || false,
    // SESSION 6 fields
    potentialIsk,
    consumedValue,
    netIsk,
    trueIskPerHour,
    gatheredItems: sess.gatheredItems || [],
    consumedItems: sess.consumedItems || [],
    // SESSION 8 fields — ship loss tracking
    lossEvents:     sess.lossEvents     || [],   // [{killmailId, shipName, hullValue, killmailTime}]
    totalLossValue: sess.totalLossValue || 0     // total ISK value of all losses this session
  };
  sessionHistory.unshift(entry);
  if (sessionHistory.length > 200) sessionHistory = sessionHistory.slice(0, 200);
  saveHistory(sessionHistory);
  return entry;
}

const characters  = new Map();
const iskSessions = new Map();
const fleets      = new Map();
let unassigned    = [];

const saved = loadFleetData();
saved.fleets.forEach(f => fleets.set(f.id, f));
unassigned = saved.unassigned || [];

// SESSION 8: Restore characters from encrypted token store at startup
// This runs AFTER the characters Map is created so loadTokenStore can populate it
loadTokenStore();

const EVE_COLORS = {
  teal:   { name: 'Teal / Caldari',    hex: '#00d4ff', dim: '#0099bb' },
  gold:   { name: 'Gold / Amarr',      hex: '#f0c040', dim: '#a07820' },
  green:  { name: 'Green / Gallente',  hex: '#00ff88', dim: '#00aa55' },
  red:    { name: 'Red / Sansha',      hex: '#ff4455', dim: '#aa1122' },
  purple: { name: 'Purple / Angel',    hex: '#bb66ff', dim: '#7733cc' },
  silver: { name: 'Silver / Caldari',  hex: '#aabbcc', dim: '#667788' },
  orange: { name: 'Orange / Minmatar', hex: '#ff8833', dim: '#cc5511' },
  blue:   { name: 'Blue / Federation', hex: '#3366ff', dim: '#1133cc' },
  white:  { name: 'White / Jove',      hex: '#eef4ff', dim: '#99aabb' }
};
const FLEET_ROLES = ['Mining', 'Hauling', 'Combat', 'Industry', 'Mixed'];

const wss = new WebSocket.Server({ server });
const overlayClients = new Map();

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://localhost');
  const clientId = url.searchParams.get('clientId') || 'combined';
  overlayClients.set(clientId, ws);
  setTimeout(() => sendOverlayUpdate(clientId), 500);
  ws.on('close', () => overlayClients.delete(clientId));
});

function broadcast(clientId, data) {
  const ws = overlayClients.get(clientId);
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(data));
}

function sendOverlayUpdate(clientId) {
  if (clientId === 'combined') broadcast('combined', { type: 'combined', ...getCombinedStats() });
  else if (fleets.has(clientId)) broadcast(clientId, { type: 'fleet', ...getFleetStats(clientId) });
}

function broadcastAll() {
  broadcast('combined', { type: 'combined', ...getCombinedStats() });
  for (const fleetId of fleets.keys()) broadcast(fleetId, { type: 'fleet', ...getFleetStats(fleetId) });
}

function getCharStats(charId) {
  const sess = iskSessions.get(charId);
  const char = characters.get(charId);
  if (!sess || !sess.active) return null;
  const elapsedMs = Date.now() - sess.startTime;
  const iskEarned = sess.currentWallet - sess.startWallet;
  const iskPerHour = elapsedMs > 0 ? Math.round(iskEarned / (elapsedMs / 3600000)) : 0;
  return { id: charId, name: char?.name || 'Unknown', portrait: char?.portrait || null, iskEarned, iskPerHour, elapsedMs };
}

function getFleetStats(fleetId) {
  const fleet = fleets.get(fleetId);
  if (!fleet) return null;
  let totalEarned = 0, totalPerHour = 0;
  const memberStats = [];
  for (const charId of fleet.memberIds) {
    const s = getCharStats(charId);
    if (s) { totalEarned += s.iskEarned; totalPerHour += s.iskPerHour; memberStats.push(s); }
  }
  return { fleetId, name: fleet.name, color: fleet.color, role: fleet.role, locked: fleet.locked,
    totalIskEarned: totalEarned, totalIskPerHour: totalPerHour, activeCount: memberStats.length, characters: memberStats };
}

function getCombinedStats() {
  let totalEarned = 0, totalPerHour = 0;
  const allCharStats = [];
  for (const [charId] of iskSessions.entries()) {
    const s = getCharStats(charId);
    if (s) { totalEarned += s.iskEarned; totalPerHour += s.iskPerHour; allCharStats.push(s); }
  }
  return { totalIskEarned: totalEarned, totalIskPerHour: totalPerHour, characterCount: allCharStats.length, characters: allCharStats };
}

function generateFleetId() { return 'fleet_' + Date.now() + '_' + Math.random().toString(36).substr(2, 5); }

function createFleet(name, color = 'teal', role = 'Mining', notes = '') {
  const id = generateFleetId();
  const fleet = { id, name, color, role, notes, locked: false, memberIds: [], createdAt: Date.now() };
  fleets.set(id, fleet);
  saveFleetData();
  return fleet;
}

function assignCharToFleet(charId, fleetId) {
  unassigned = unassigned.filter(id => id !== charId);
  for (const f of fleets.values()) f.memberIds = f.memberIds.filter(id => id !== charId);
  if (fleetId === 'unassigned') unassigned.push(charId);
  else if (fleets.has(fleetId)) fleets.get(fleetId).memberIds.push(charId);
  saveFleetData();
}

app.use(session({ secret: process.env.SESSION_SECRET || 'ppg-dev-secret', resave: false, saveUninitialized: false, cookie: { maxAge: 86400000 } }));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/assets', express.static(path.join(__dirname, 'assets')));

app.get('/auth/eve', (req, res) => {
  const isPopup = req.query.popup === 'true';
  const targetFleet = req.query.fleet || null;
  req.session.oauthPopup = isPopup;
  req.session.targetFleet = targetFleet;
  if (process.env.EVE_CLIENT_ID === 'YOUR_CLIENT_ID_HERE') {
    const demoNames = ['Demo Pilot','Alt Miner','Hauler Alt','Scout Alt','Industry Alt','Salvager','Trader','Cyno Alt'];
    const demoId = 'demo_' + Date.now();
    const demoName = demoNames[characters.size % demoNames.length];
    characters.set(demoId, { id: demoId, name: demoName, portrait: null, accessToken: 'DEMO', demoMode: true });
    handleNewCharacterAssignment(demoId, targetFleet);
    if (isPopup) return res.send(buildPopupResponse(demoId, demoName));
    return res.redirect('/');
  }
  const state = Math.random().toString(36).substring(2);
  req.session.oauthState = state;
  // SESSION 6: Added esi-assets, esi-location scopes for snapshot + ship tracking
  // SESSION 8: Added esi-killmails scope for ship loss detection
  const scopes = [
    'esi-wallet.read_character_wallet.v1',
    'esi-assets.read_assets.v1',
    'esi-location.read_location.v1',
    'esi-location.read_ship_type.v1',
    'esi-killmails.read_killmails.v1'   // SESSION 8: required for loss detection
  ].join(' ');
  res.redirect(`https://login.eveonline.com/v2/oauth/authorize/?response_type=code&redirect_uri=${encodeURIComponent(process.env.EVE_CALLBACK_URL)}&client_id=${process.env.EVE_CLIENT_ID}&scope=${encodeURIComponent(scopes)}&state=${state}`);
});

function buildPopupResponse(charId, charName) {
  return `<html><head><style>body{background:#050a12;color:#00d4ff;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;flex-direction:column;gap:12px;}</style></head><body><div style="font-size:20px;font-weight:bold">✓ ${charName}</div><div style="color:#5a7a99;font-size:13px">Character added! Closing...</div><script>window.opener&&window.opener.postMessage({type:'CHARACTER_ADDED',characterId:'${charId}',name:'${charName}'},'*');setTimeout(()=>window.close(),800);</script></body></html>`;
}

function handleNewCharacterAssignment(charId, targetFleet) {
  if (targetFleet && fleets.has(targetFleet)) {
    assignCharToFleet(charId, targetFleet);
  } else if (fleets.size === 0 && characters.size <= 2) {
    if (fleets.size === 0) {
      const f = createFleet('Fleet 1', 'teal', 'Mining');
      [...unassigned].forEach(id => f.memberIds.push(id));
      unassigned = [];
    }
    fleets.values().next().value.memberIds.push(charId);
    saveFleetData();
  } else {
    unassigned.push(charId);
    saveFleetData();
  }
}

app.get('/callback', async (req, res) => {
  const { code, state } = req.query;
  const isPopup = req.session.oauthPopup;
  const targetFleet = req.session.targetFleet;
  if (state !== req.session.oauthState) return res.status(400).send('Invalid state.');
  try {
    const creds = Buffer.from(`${process.env.EVE_CLIENT_ID}:${process.env.EVE_SECRET_KEY}`).toString('base64');
    const tokenRes = await axios.post('https://login.eveonline.com/v2/oauth/token', `grant_type=authorization_code&code=${code}`, { headers: { Authorization: `Basic ${creds}`, 'Content-Type': 'application/x-www-form-urlencoded' } });
    const { access_token, refresh_token } = tokenRes.data;
    const verifyRes = await axios.get('https://esi.evetech.net/verify/', { headers: { Authorization: `Bearer ${access_token}` } });
    const charId = String(verifyRes.data.CharacterID);
    const charName = verifyRes.data.CharacterName;
    // SESSION 6: store refreshToken so we can silently re-auth when access_token expires
    characters.set(charId, { id: charId, name: charName, portrait: `https://images.evetech.net/characters/${charId}/portrait?size=128`, accessToken: access_token, refreshToken: refresh_token, tokenExpired: false, demoMode: false });
    handleNewCharacterAssignment(charId, targetFleet);
    // SESSION 8: persist refresh token to encrypted file so this char survives restarts
    saveTokenStore();
    if (isPopup) return res.send(buildPopupResponse(charId, charName));
    res.redirect('/');
  } catch (err) {
    console.error('[Auth]', err.message);
    if (isPopup) return res.send('<script>window.close();</script>');
    res.redirect('/?error=auth_failed');
  }
});

app.get('/api/characters', (req, res) => {
  const list = [];
  for (const [id, char] of characters.entries()) {
    const sess = iskSessions.get(id);
    list.push({ id: char.id, name: char.name, portrait: char.portrait, sessionActive: sess?.active || false });
  }
  res.json({ characters: list });
});

app.post('/api/characters/:id/remove', (req, res) => {
  const id = req.params.id;
  characters.delete(id); iskSessions.delete(id);
  unassigned = unassigned.filter(x => x !== id);
  for (const f of fleets.values()) f.memberIds = f.memberIds.filter(x => x !== id);
  saveFleetData();
  // SESSION 8: update encrypted token store so removed char isn't restored on next restart
  saveTokenStore();
  res.json({ success: true });
});

// ============================================================
// SESSION 6 — TOKEN REFRESH + IDLE DETECTION
// ============================================================

// Silently refreshes an expired EVE SSO access_token using the stored refresh_token.
// Returns true if successful, false if the refresh_token itself is invalid (user revoked).
async function fetchRelevantAssets(charId, accessToken, homeLocationId, shipItemId) {
  const result = {};
  try {
    let page = 1;
    let keepFetching = true;
    while (keepFetching) {
      // Use esiGet so token refresh happens automatically on 401
      const r = await esiGet(charId, `https://esi.evetech.net/latest/characters/${charId}/assets/?page=${page}`);
      const items = r.data || [];
      items.forEach(item => {
        const atHome = item.location_id === homeLocationId;
        const inShip = item.location_id === shipItemId;
        if (atHome || inShip) {
          const tid = String(item.type_id);
          result[tid] = (result[tid] || 0) + item.quantity;
        }
      });
      const xPages = parseInt(r.headers['x-pages'] || '1');
      if (page >= xPages || items.length < 1000) keepFetching = false;
      else page++;
    }
  } catch (e) {
    console.warn('[Assets] Fetch failed:', e.message);
  }
  return result;
}

// Compute the delta between two asset snapshots
// Returns { gathered: [{typeId, qty}], consumed: [{typeId, qty}] }
function computeItemDelta(startAssets, endAssets) {
  const allTypeIds = new Set([...Object.keys(startAssets), ...Object.keys(endAssets)]);
  const gathered = [];
  const consumed = [];
  for (const tid of allTypeIds) {
    const startQty = startAssets[tid] || 0;
    const endQty   = endAssets[tid]   || 0;
    const diff = endQty - startQty;
    if (diff > 0) gathered.push({ typeId: tid, qty: diff });
    if (diff < 0) consumed.push({ typeId: tid, qty: Math.abs(diff) });
  }
  return { gathered, consumed };
}

// Fetch Jita (The Forge region) sell prices for a list of type IDs
// Returns { typeId: jitaSellPrice } — uses lowest sell order as reference
async function getJitaPrices(typeIds) {
  const prices = {};
  if (!typeIds || typeIds.length === 0) return prices;

  // ESI market prices endpoint gives adjusted/average price for all items — fast and public
  // For a closer-to-real Jita value we use the market/prices bulk endpoint
  try {
    const r = await axios.get('https://esi.evetech.net/latest/markets/prices/', { timeout: 10000 });
    const priceList = r.data || [];
    const typeSet = new Set(typeIds.map(String));
    priceList.forEach(entry => {
      if (typeSet.has(String(entry.type_id))) {
        // Use adjusted_price as the baseline (ESI's market-based estimate)
        // adjusted_price is close to Jita average and doesn't require per-item calls
        prices[String(entry.type_id)] = entry.adjusted_price || entry.average_price || 0;
      }
    });
  } catch (e) {
    console.warn('[Prices] Jita price fetch failed:', e.message);
  }
  return prices;
}

// Look up item names for a list of type IDs via ESI universe endpoint
// Returns { typeId: name }
async function getItemNames(typeIds) {
  const names = {};
  if (!typeIds || typeIds.length === 0) return names;
  // Fetch in batches of 50 to stay within ESI limits
  const batches = [];
  for (let i = 0; i < typeIds.length; i += 50) batches.push(typeIds.slice(i, i + 50));
  for (const batch of batches) {
    await Promise.all(batch.map(async tid => {
      try {
        const r = await axios.get(`https://esi.evetech.net/latest/universe/types/${tid}/`, { timeout: 5000 });
        names[String(tid)] = r.data.name || `Type ${tid}`;
      } catch (e) { names[String(tid)] = `Type ${tid}`; }
    }));
  }
  return names;
}

app.post('/api/characters/:id/session/start', async (req, res) => {
  const charId = req.params.id;
  const char = characters.get(charId);
  if (!char) return res.status(404).json({ error: 'Not found' });

  // ── Wallet start ──
  let startWallet = char.demoMode ? Math.floor(Math.random() * 900000000) + 100000000 : 0;
  if (!char.demoMode) {
    try {
      const r = await esiGet(charId, `https://esi.evetech.net/latest/characters/${charId}/wallet/`);
      startWallet = r.data;
    } catch (e) { return res.status(500).json({ error: 'Wallet read failed' }); }
  }

  // ── SESSION 6: Snapshot home station + ship + assets at session start ──
  let homeLocationId = null;
  let startShipItemId = null;
  let startShipTypeId = null;
  let startAssets = {}; // { typeId: quantity } for home station + active ship cargo

  if (!char.demoMode) {
    try {
      // Get current location (station the character is docked at, or solar system if in space)
      const locRes  = await esiGet(charId, `https://esi.evetech.net/latest/characters/${charId}/location/`);
      homeLocationId = locRes.data.station_id || locRes.data.structure_id || null;
      const shipRes = await esiGet(charId, `https://esi.evetech.net/latest/characters/${charId}/ship/`);
      startShipItemId = shipRes.data.ship_item_id;
      startShipTypeId = shipRes.data.ship_type_id;

      // Get asset snapshot filtered to home station + any extra stations + ship cargo
      if (homeLocationId) {
        startAssets = await fetchMultiStationAssets(charId, homeLocationId, startShipItemId);
      }
    } catch (e) {
      console.warn(`[Session6] Snapshot failed for ${charId}:`, e.message);
      // Non-fatal — session still starts, just won't have item delta
    }
  } else {
    // Demo mode: simulate some ore in cargo
    startAssets = { '34': 150000, '35': 80000, '36': 40000, '18': 5000 }; // Tritanium, Pyerite, Mexallon, Zydrine typeIds
  }

  iskSessions.set(charId, {
    startTime:       Date.now(),
    startWallet,
    currentWallet:   startWallet,
    active:          true,
    demoMode:        char.demoMode,
    // SESSION 6 fields
    homeLocationId,
    startShipItemId,
    currentShipItemId: startShipItemId,
    currentShipTypeId: startShipTypeId,
    startAssets,       // snapshot at start { typeId: qty }
    currentAssets: {}  // will be filled at session end
  });

  res.json({ success: true, homeLocationId, shipTracking: !!startShipItemId });
});

// SESSION STOP - captures end snapshot, computes item delta, fetches Jita prices
app.post('/api/characters/:id/session/stop', async (req, res) => {
  const charId = req.params.id;
  const sess = iskSessions.get(charId);
  if (!sess || !sess.active) return res.json({ success: true });

  const stopTime = Date.now();
  sess.active = false;

  // Only run full analysis for sessions longer than 10 seconds
  if (stopTime - sess.startTime > 10000) {
    const char = characters.get(charId);

    // ── SESSION 7: Use multi-station asset fetch instead of single-station ──
    let endAssets = {};
    if (!sess.demoMode && sess.homeLocationId) {
      endAssets = await fetchMultiStationAssets(charId, sess.homeLocationId, sess.currentShipItemId);
    } else if (sess.demoMode) {
      // Demo: simulate ore gained and missiles fired
      endAssets = {
        '34': (sess.startAssets['34'] || 0) + 420000,  // +Tritanium (veldspar mined)
        '35': (sess.startAssets['35'] || 0) + 180000,  // +Pyerite (scordite mined)
        '36': (sess.startAssets['36'] || 0) + 60000,   // +Mexallon
        '18': (sess.startAssets['18'] || 0) + 8000,    // +Zydrine
        '27334': (sess.startAssets['27334'] || 500) - 300, // -Scourge Heavy Missiles
        '209':   (sess.startAssets['209']   || 200) - 80   // -Nanite Repair Paste
      };
    }

    // Compute what changed
    const { gathered, consumed } = computeItemDelta(sess.startAssets || {}, endAssets);

    // Fetch Jita prices for all changed items
    const allTypeIds = [...gathered.map(i => i.typeId), ...consumed.map(i => i.typeId)];
    const [prices, names] = await Promise.all([
      getJitaPrices(allTypeIds),
      getItemNames(allTypeIds)
    ]);

    // Attach prices and names to each item
    const enrichItems = items => items.map(item => ({
      ...item,
      name:      names[item.typeId]  || `Type ${item.typeId}`,
      unitPrice: prices[item.typeId] || 0,
      totalIsk:  Math.round((prices[item.typeId] || 0) * item.qty)
    }));

    const gatheredEnriched = enrichItems(gathered);
    const consumedEnriched = enrichItems(consumed);

    // Calculate potential ISK (value of gathered items at Jita)
    const potentialIsk  = gatheredEnriched.reduce((sum, i) => sum + i.totalIsk, 0);
    // Calculate cost of consumed items
    const consumedValue = consumedEnriched.reduce((sum, i) => sum + i.totalIsk, 0);
    // Net ISK = wallet delta - value of what was consumed
    const grossIsk = sess.currentWallet - sess.startWallet;
    const netIskBeforeLosses = grossIsk - consumedValue;

    // SESSION 8: Check for ship losses that happened during this session window.
    // checkKillmailLosses fetches ESI /killmails/recent/ filtered to this time range.
    // Requires esi-killmails.read_killmails.v1 scope — silently skipped if not granted.
    // Each loss deducts the Jita hull value from net ISK for true session profit.
    const lossEvents    = await checkKillmailLosses(charId, sess.startTime, stopTime);
    const totalLossValue = lossEvents.reduce((sum, l) => sum + (l.hullValue || 0), 0);
    const netIsk        = netIskBeforeLosses - totalLossValue;

    // Store on session object for history
    sess.gatheredItems  = gatheredEnriched;
    sess.consumedItems  = consumedEnriched;
    sess.potentialIsk   = potentialIsk;
    sess.consumedValue  = consumedValue;
    sess.netIsk         = netIsk;           // SESSION 8: hull losses already deducted
    sess.lossEvents     = lossEvents;       // SESSION 8: [{killmailId, shipName, hullValue, ...}]
    sess.totalLossValue = totalLossValue;   // SESSION 8: total ISK lost to ship losses

    recordSessionHistory(charId, sess, stopTime);

    // SESSION 7 + 8: Post Discord summary (non-blocking — fires and forgets)
    const histEntry = sessionHistory[0]; // just saved — always first
    postDiscordSessionSummary(histEntry).catch(() => {});
  }

  res.json({ success: true });
});

app.get('/api/characters/:id/stats', (req, res) => {
  const s = getCharStats(req.params.id);
  if (!s) return res.json({ active: false });
  res.json({ active: true, ...s });
});

// HISTORY API
app.get('/api/history', (req, res) => {
  const { charId, limit } = req.query;
  let entries = sessionHistory;
  if (charId) entries = entries.filter(e => e.characterId === charId);
  const cap = Math.min(parseInt(limit) || 30, 200);
  res.json({ history: entries.slice(0, cap), total: entries.length });
});

app.delete('/api/history/:id', (req, res) => {
  sessionHistory = sessionHistory.filter(e => e.id !== req.params.id);
  saveHistory(sessionHistory);
  res.json({ success: true });
});

app.delete('/api/history', (req, res) => {
  const { charId } = req.query;
  sessionHistory = charId ? sessionHistory.filter(e => e.characterId !== charId) : [];
  saveHistory(sessionHistory);
  res.json({ success: true });
});

// FLEET API
app.get('/api/fleets', (req, res) => {
  res.json({ fleets: Array.from(fleets.values()).map(f => ({ ...f, stats: getFleetStats(f.id) })), unassigned, colors: EVE_COLORS, roles: FLEET_ROLES });
});

app.post('/api/fleets', (req, res) => {
  const { name, color, role, notes } = req.body;
  res.json({ success: true, fleet: createFleet(name || `Fleet ${fleets.size + 1}`, color || 'teal', role || 'Mining', notes || '') });
});

app.put('/api/fleets/:id', (req, res) => {
  const fleet = fleets.get(req.params.id);
  if (!fleet) return res.status(404).json({ error: 'Fleet not found' });
  if (fleet.locked) return res.status(403).json({ error: 'Fleet is locked' });
  const { name, color, role, notes } = req.body;
  if (name !== undefined) fleet.name = name;
  if (color !== undefined) fleet.color = color;
  if (role !== undefined) fleet.role = role;
  if (notes !== undefined) fleet.notes = notes;
  saveFleetData();
  res.json({ success: true, fleet });
});

app.post('/api/fleets/:id/lock', (req, res) => {
  const fleet = fleets.get(req.params.id);
  if (!fleet) return res.status(404).json({ error: 'Fleet not found' });
  fleet.locked = !fleet.locked;
  saveFleetData();
  res.json({ success: true, locked: fleet.locked });
});

app.delete('/api/fleets/:id', (req, res) => {
  const fleet = fleets.get(req.params.id);
  if (!fleet) return res.status(404).json({ error: 'Fleet not found' });
  if (fleet.locked) return res.status(403).json({ error: 'Unlock fleet first' });
  fleet.memberIds.forEach(id => unassigned.push(id));
  fleets.delete(req.params.id);
  saveFleetData();
  res.json({ success: true });
});

app.post('/api/fleets/assign', (req, res) => {
  const { characterId, fleetId } = req.body;
  if (fleetId !== 'unassigned') {
    const tf = fleets.get(fleetId);
    if (!tf) return res.status(404).json({ error: 'Fleet not found' });
    if (tf.locked) return res.status(403).json({ error: 'Fleet is locked' });
  }
  for (const f of fleets.values()) {
    if (f.memberIds.includes(characterId) && f.locked) return res.status(403).json({ error: `${f.name} is locked` });
  }
  assignCharToFleet(characterId, fleetId);
  res.json({ success: true });
});

app.get('/api/fleets/:id/stats', (req, res) => {
  const stats = getFleetStats(req.params.id);
  if (!stats) return res.status(404).json({ error: 'Fleet not found' });
  res.json(stats);
});

app.get('/api/stats/combined', (req, res) => res.json(getCombinedStats()));
app.get('/api/meta', (req, res) => res.json({ colors: EVE_COLORS, roles: FLEET_ROLES }));
app.post('/api/logout/all', (req, res) => {
  characters.clear(); iskSessions.clear(); req.session.destroy();
  res.json({ success: true });
});

// AUTO-UPDATER CHECK
const CURRENT_VERSION = require('./package.json').version;

app.get('/api/update/check', async (req, res) => {
  const repo = process.env.GITHUB_REPO;
  if (!repo) return res.json({ updateAvailable: false, current: CURRENT_VERSION, message: 'No GITHUB_REPO in .env' });
  try {
    const r = await axios.get(`https://api.github.com/repos/${repo}/releases/latest`, { headers: { 'User-Agent': 'PPG-EVE-Tools' }, timeout: 8000 });
    const latest = r.data.tag_name?.replace(/^v/, '') || r.data.name;
    const downloadUrl = r.data.html_url || `https://github.com/${repo}/releases/latest`;
    res.json({ updateAvailable: latest !== CURRENT_VERSION, current: CURRENT_VERSION, latest, downloadUrl, releaseName: r.data.name });
  } catch (e) {
    res.json({ updateAvailable: false, current: CURRENT_VERSION, error: e.message });
  }
});

// ============================================================
// SESSION 6 — TOKEN REFRESH
// ============================================================
// Silently refreshes an expired EVE SSO access token using the stored
// refresh_token. Returns true on success, false if refresh fails (revoked).
// On failure, marks char.tokenExpired = true so UI can show warning.

async function refreshAccessToken(charId) {
  const char = characters.get(charId);
  if (!char || !char.refreshToken) return false;
  try {
    const creds = Buffer.from(
      `${process.env.EVE_CLIENT_ID}:${process.env.EVE_SECRET_KEY}`
    ).toString('base64');
    const r = await axios.post(
      'https://login.eveonline.com/v2/oauth/token',
      `grant_type=refresh_token&refresh_token=${encodeURIComponent(char.refreshToken)}`,
      { headers: {
          Authorization:  `Basic ${creds}`,
          'Content-Type': 'application/x-www-form-urlencoded'
      }, timeout: 10000 }
    );
    char.accessToken  = r.data.access_token;
    // EVE may rotate the refresh token — always save the latest one
    if (r.data.refresh_token) char.refreshToken = r.data.refresh_token;
    char.tokenExpired = false;
    console.log(`[Token] Silently refreshed for ${char.name}`);
    // SESSION 8: persist the (possibly rotated) refresh token immediately
    saveTokenStore();
    return true;
  } catch (e) {
    console.warn(`[Token] Refresh FAILED for ${charId} — likely revoked:`, e.message);
    char.tokenExpired = true;
    return false;
  }
}

// Wraps any ESI GET call with automatic token refresh on 401.
// Usage: esiGet(charId, url) — same as axios.get but auto-retries once.
async function esiGet(charId, url) {
  const char = characters.get(charId);
  try {
    return await axios.get(url, {
      headers: { Authorization: `Bearer ${char.accessToken}` },
      timeout: 10000
    });
  } catch (e) {
    // If 401 unauthorized — try to refresh token then retry once
    if (e.response?.status === 401) {
      console.log(`[ESI] 401 on ${charId} — attempting token refresh`);
      const refreshed = await refreshAccessToken(charId);
      if (!refreshed) throw e; // refresh failed, bubble up
      // Retry with new token
      return await axios.get(url, {
        headers: { Authorization: `Bearer ${characters.get(charId).accessToken}` },
        timeout: 10000
      });
    }
    throw e;
  }
}

// ============================================================
// SESSION 6 — IDLE DETECTION CONSTANTS
// ============================================================
const IDLE_SLOW_POLL_MS    = 10 * 60 * 1000;  // 10 min — wallet unchanged 60 min
const IDLE_SLOWER_POLL_MS  = 30 * 60 * 1000;  // 30 min — wallet unchanged 3 hrs
const IDLE_AUTO_STOP_MS    = 6  * 60 * 60 * 1000; // 6 hrs — auto-stop session

// Thresholds (how long wallet must be flat before slowing down)
const IDLE_THRESHOLD_SLOW   = 60  * 60 * 1000; // 1 hour flat → slow poll
const IDLE_THRESHOLD_SLOWER = 3   * 60 * 60 * 1000; // 3 hours flat → very slow poll

// ── MAIN WALLET POLL — runs every 60 seconds ──
// Smart logic: skips characters in slow/very-slow idle mode on most ticks
// so they naturally get polled less often without separate timers.

let pollTick = 0; // increments every 60 seconds — used to space out idle polls

setInterval(async () => {
  pollTick++;
  let anyActive = false;

  for (const [charId, sess] of iskSessions.entries()) {
    if (!sess.active) continue;

    // ── Auto-stop after 6 hours idle ──
    const idleMs = Date.now() - (sess.lastWalletChange || sess.startTime);
    if (idleMs >= IDLE_AUTO_STOP_MS) {
      console.log(`[Idle] Auto-stopping session for ${charId} after 6hr no wallet change`);
      sess.active      = false;
      sess.autoStopped = true;
      broadcastAll();
      continue;
    }

    // ── Determine poll frequency based on idle duration ──
    // idleMode: 0 = live (every tick), 1 = slow (every 10 min), 2 = very slow (every 30 min)
    let idleMode = 0;
    if      (idleMs >= IDLE_THRESHOLD_SLOWER) idleMode = 2;
    else if (idleMs >= IDLE_THRESHOLD_SLOW)   idleMode = 1;

    // Skip this tick if we're in a slow mode and it's not time yet
    // pollTick at 60s intervals: 10min = every 10 ticks, 30min = every 30 ticks
    if (idleMode === 1 && pollTick % 10 !== 0) continue;
    if (idleMode === 2 && pollTick % 30 !== 0) continue;

    anyActive = true;

    if (sess.demoMode) {
      // Demo: simulate wallet changes that slow down over time
      if (idleMode === 0) sess.currentWallet += Math.floor(Math.random() * 8000000) + 500000;
      sess.lastWalletChange = Date.now();
      sess.idleMode = 0;
    } else {
      const char = characters.get(charId);
      if (!char || char.tokenExpired) continue; // skip — needs re-login

      try {
        const r  = await esiGet(charId, `https://esi.evetech.net/latest/characters/${charId}/wallet/`);
        const newWallet = r.data;

        if (newWallet !== sess.currentWallet) {
          // Wallet changed — wake up to live mode
          sess.currentWallet    = newWallet;
          sess.lastWalletChange = Date.now();
          sess.idleMode         = 0;
        } else {
          // No change — update idle mode for overlay display
          sess.idleMode = idleMode;
        }
      } catch (e) {
        console.warn(`[Poll] Wallet fetch failed for ${charId}:`, e.message);
        // tokenExpired flag is set by esiGet/refreshAccessToken if needed
      }
    }
    sess.lastUpdated = Date.now();
  }

  if (anyActive || pollTick % 5 === 0) broadcastAll();

}, 60000);

// ── SESSION 6: 5-minute ship ID poll ──
// Checks if character switched ships — uses esiGet for auto token refresh
setInterval(async () => {
  for (const [charId, sess] of iskSessions.entries()) {
    if (!sess.active || sess.demoMode) continue;
    const char = characters.get(charId);
    if (!char || char.tokenExpired) continue;
    try {
      const r = await esiGet(charId, `https://esi.evetech.net/latest/characters/${charId}/ship/`);
      const newShipId = r.data.ship_item_id;
      if (newShipId !== sess.currentShipItemId) {
        console.log(`[ShipPoll] ${char.name} switched ships: ${sess.currentShipItemId} → ${newShipId}`);
        sess.currentShipItemId = newShipId;
        sess.currentShipTypeId = r.data.ship_type_id;
      }
    } catch (e) { /* non-fatal */ }
  }
}, 300000);

// ── New endpoint: force-wake an idle session from overlay click ──
app.post('/api/characters/:id/wake', async (req, res) => {
  const sess = iskSessions.get(req.params.id);
  if (!sess || !sess.active) return res.json({ success: false });
  // Reset idle tracking so next poll tick treats this as live
  sess.lastWalletChange = Date.now();
  sess.idleMode = 0;
  console.log(`[Wake] Manual wake for ${req.params.id}`);
  res.json({ success: true });
});

// ── New endpoint: expose idle/token status per character ──
// Used by overlay and app to show LIVE / IDLE / TOKEN EXPIRED indicators
app.get('/api/characters/:id/status', (req, res) => {
  const char = characters.get(req.params.id);
  const sess = iskSessions.get(req.params.id);
  if (!char) return res.status(404).json({ error: 'Not found' });
  res.json({
    tokenExpired:     char.tokenExpired      || false,
    sessionActive:    sess?.active           || false,
    autoStopped:      sess?.autoStopped      || false,
    idleMode:         sess?.idleMode         || 0,   // 0=live, 1=slow, 2=very slow
    idleSinceMs:      sess ? Date.now() - (sess.lastWalletChange || sess.startTime) : 0,
    // SESSION 8: restoredFromDisk = true when char was loaded from tokens.enc at startup
    // UI can show a "🔒 Restored" badge instead of "🟢 Online" on those characters
    restoredFromDisk: char.restoredFromDisk  || false
  });
});

// ============================================================
// SESSION 7 — SETTINGS API
// ============================================================
// GET /api/settings  → returns current settings object
// POST /api/settings → saves partial or full settings update

app.get('/api/settings', (req, res) => {
  res.json(appSettings);
});

app.post('/api/settings', (req, res) => {
  // Merge incoming fields — only update what was sent
  const { discordWebhook, iskGoal, trackedStations, discordRoleId } = req.body;
  if (discordWebhook  !== undefined) appSettings.discordWebhook = discordWebhook;
  if (iskGoal         !== undefined) appSettings.iskGoal        = Number(iskGoal) || 0;
  if (trackedStations !== undefined && Array.isArray(trackedStations)) {
    // Cap at 3 stations as agreed
    appSettings.trackedStations = trackedStations.slice(0, 3);
  }
  // SESSION 8: optional Discord role ID to @mention in webhook posts
  if (discordRoleId !== undefined) appSettings.discordRoleId = discordRoleId.trim();
  saveSettings(appSettings);
  res.json({ success: true, settings: appSettings });
});

// ============================================================
// SESSION 7 — CSV EXPORT
// ============================================================
// GET /api/history/export.csv
// Downloads full session history as a CSV file.
// Includes all fields: dates, ISK, potential ISK, net ISK, item lists.

app.get('/api/history/export.csv', (req, res) => {
  const { charId } = req.query;
  let entries = sessionHistory;
  if (charId) entries = entries.filter(e => e.characterId === charId);

  // CSV header row
  const headers = [
    'Session ID', 'Character', 'Start Time', 'Stop Time',
    'Duration (min)', 'Wallet ISK', 'ISK/hr',
    'Potential ISK', 'Consumed Value', 'Net ISK', 'True ISK/hr',
    'Session Type', 'Gathered Items', 'Consumed Items'
  ];

  // Helper: format a number safely for CSV (no commas inside)
  const n = v => Math.round(v || 0);

  // Helper: collapse item arrays into a readable cell
  // e.g. "Tritanium x120000 (24.0M), Pyerite x60000 (7.2M)"
  const itemsCell = arr => (arr || [])
    .map(i => `${i.name} x${(i.qty||0).toLocaleString()} (${formatIskServer(i.totalIsk||0)})`)
    .join(' | ');

  const rows = entries.map(s => [
    s.id,
    s.characterName,
    new Date(s.startTime).toISOString(),
    new Date(s.stopTime).toISOString(),
    ((s.durationMs || 0) / 60000).toFixed(1),
    n(s.iskEarned),
    n(s.iskPerHour),
    n(s.potentialIsk),
    n(s.consumedValue),
    n(s.netIsk),
    n(s.trueIskPerHour),
    s.demoMode ? 'DEMO' : 'LIVE',
    itemsCell(s.gatheredItems),
    itemsCell(s.consumedItems)
  ]);

  // Build CSV string — wrap all cells in quotes to handle commas in item names
  const escape = v => `"${String(v).replace(/"/g, '""')}"`;
  const csvLines = [headers, ...rows].map(row => row.map(escape).join(','));
  const csv = csvLines.join('\r\n');

  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="ppg-eve-sessions.csv"');
  res.send(csv);
});

// Server-side ISK formatter for CSV cells
function formatIskServer(isk) {
  const abs = Math.abs(isk), sign = isk < 0 ? '-' : '';
  if (abs >= 1e9) return sign + (abs/1e9).toFixed(2) + 'B';
  if (abs >= 1e6) return sign + (abs/1e6).toFixed(1) + 'M';
  if (abs >= 1e3) return sign + (abs/1e3).toFixed(0) + 'K';
  return sign + Math.round(abs).toString();
}

// ============================================================
// SESSION 7 — DISCORD WEBHOOK
// ============================================================
// Posts a PPG-branded embed to the configured Discord webhook
// when a session ends. Only fires if discordWebhook is set in settings.
// Called from the session/stop endpoint after history is recorded.

async function postDiscordSessionSummary(entry) {
  const webhookUrl = appSettings.discordWebhook;
  if (!webhookUrl || !webhookUrl.startsWith('https://discord.com/api/webhooks/')) return;

  const durationMin = Math.round((entry.durationMs || 0) / 60000);
  const durationStr = durationMin >= 60
    ? `${Math.floor(durationMin / 60)}h ${durationMin % 60}m`
    : `${durationMin}m`;

  // Build gathered items field (top 5 by value)
  const topGathered = (entry.gatheredItems || [])
    .sort((a, b) => (b.totalIsk || 0) - (a.totalIsk || 0))
    .slice(0, 5);

  const gatheredLines = topGathered.length > 0
    ? topGathered.map(i => `${i.name} ×${(i.qty||0).toLocaleString()} — ${formatIskServer(i.totalIsk||0)} ISK`).join('\n')
    : '_No item data (session < 60 min)_';

  // ISK goal progress (if set)
  let goalField = null;
  const goal = appSettings.iskGoal || 0;
  if (goal > 0) {
    const pct = Math.min(100, Math.round(((entry.iskEarned || 0) / goal) * 100));
    const bar = '█'.repeat(Math.floor(pct / 10)) + '░'.repeat(10 - Math.floor(pct / 10));
    goalField = {
      name: '🎯 SESSION GOAL',
      value: `${bar} ${pct}%\n${formatIskServer(entry.iskEarned || 0)} / ${formatIskServer(goal)} ISK`,
      inline: false
    };
  }

  // SESSION 8: Ship loss field — shown only if losses occurred this session
  let lossField = null;
  const losses = entry.lossEvents || [];
  if (losses.length > 0) {
    const lossLines = losses.map(l =>
      `💀 **${l.shipName}** — ${formatIskServer(l.hullValue || 0)} ISK hull value`
    ).join('\n');
    const totalLoss = formatIskServer(entry.totalLossValue || 0);
    lossField = {
      name: '🚨 SHIP LOSSES DETECTED',
      value: `${lossLines}\n**Total deducted: ${totalLoss} ISK**`,
      inline: false
    };
  }

  // Embed colour: red if losses this session, otherwise PPG teal
  // PPG teal = 0x00d4ff = 54527  |  loss red = 0xff4455 = 16728149
  const embedColor = losses.length > 0 ? 16728149 : 54527;

  // Build Discord embed fields
  const fields = [
    { name: '💰 WALLET EARNED',  value: `**${formatIskServer(entry.iskEarned || 0)} ISK**`,      inline: true },
    { name: '⚡ ISK/HR',         value: `${formatIskServer(entry.iskPerHour || 0)}/hr`,           inline: true },
    { name: '⏱ DURATION',       value: durationStr,                                               inline: true },
    { name: '⛏ POTENTIAL ISK',  value: `${formatIskServer(entry.potentialIsk || 0)} ISK (Jita)`, inline: true },
    { name: '✅ NET ISK',        value: `${formatIskServer(entry.netIsk || 0)} ISK`,              inline: true },
    { name: '💀 CONSUMED',       value: `${formatIskServer(entry.consumedValue || 0)} ISK`,       inline: true },
    { name: '⛏ TOP GATHERED',   value: gatheredLines, inline: false }
  ];

  // Append optional fields
  if (lossField) fields.push(lossField);
  if (goalField)  fields.push(goalField);

  // SESSION 8: Discord @role mention — prepend to content if a role ID is set in Settings.
  // In Discord, role mentions in webhook content use the format: <@&ROLE_ID>
  // The role ID is a numeric string found in Discord: Server Settings → Roles → right-click → Copy ID
  const roleId      = (appSettings.discordRoleId || '').trim();
  const mentionText = roleId ? `<@&${roleId}> — New session complete!` : '';

  const payload = {
    username:   'PPG EVE Tools',
    avatar_url: 'https://playpointgames.com/assets/ppg-logo.jpg',
    // content appears above the embed — used for the @role ping so it actually notifies
    content: mentionText || undefined,
    embeds: [{
      author: {
        name:     'PlayPoint Games · EVE Tools',
        url:      'https://playpointgames.com',
        icon_url: 'https://playpointgames.com/assets/ppg-logo.jpg'
      },
      title: losses.length > 0
        ? `🚨 Session Complete (LOSS!) — ${entry.characterName}`
        : `📊 Session Complete — ${entry.characterName}`,
      color: embedColor,
      fields,
      footer: {
        text: `PPG EVE Tools v${CURRENT_VERSION} · Session ${entry.id}`,
        icon_url: 'https://playpointgames.com/assets/ppg-logo.jpg'
      },
      timestamp: new Date(entry.stopTime).toISOString()
    }]
  };

  try {
    await axios.post(webhookUrl, payload, {
      headers: { 'Content-Type': 'application/json' },
      timeout: 8000
    });
    console.log(`[Discord] Session summary posted for ${entry.characterName}${losses.length > 0 ? ' (LOSS DETECTED)' : ''}`);
  } catch (e) {
    console.warn('[Discord] Webhook post failed:', e.message);
    // Non-fatal — session data is already saved even if Discord fails
  }
}

// ============================================================
// SESSION 7 — MULTI-STATION ASSET TRACKING
// ============================================================
// Upgraded fetchRelevantAssets to accept multiple station IDs.
// trackedStations is an array of location IDs from settings.
// If empty, falls back to homeLocationId only (Session 6 behaviour).

async function fetchMultiStationAssets(charId, homeLocationId, shipItemId) {
  const result = {};

  // Build the set of location IDs to track
  // Always include home station; add extra stations from settings (up to 3 total)
  const locationIds = new Set();
  if (homeLocationId) locationIds.add(homeLocationId);
  // Add any user-configured extra stations from appSettings
  (appSettings.trackedStations || []).forEach(id => locationIds.add(Number(id)));

  if (locationIds.size === 0 && !shipItemId) return result;

  try {
    let page = 1;
    let keepFetching = true;
    while (keepFetching) {
      const r = await esiGet(charId, `https://esi.evetech.net/latest/characters/${charId}/assets/?page=${page}`);
      const items = r.data || [];
      items.forEach(item => {
        // Include item if it's at any tracked station OR in the active ship's cargo
        const atStation = locationIds.has(item.location_id);
        const inShip    = item.location_id === shipItemId;
        if (atStation || inShip) {
          const tid = String(item.type_id);
          result[tid] = (result[tid] || 0) + item.quantity;
        }
      });
      const xPages = parseInt(r.headers['x-pages'] || '1');
      if (page >= xPages || items.length < 1000) keepFetching = false;
      else page++;
    }
  } catch (e) {
    console.warn('[Assets] Multi-station fetch failed:', e.message);
  }
  return result;
}

// ============================================================
// SESSION 8 — KILLMAIL LOSS DETECTION
// ============================================================
// Polls ESI /characters/{id}/killmails/recent/ during session stop.
// If a ship loss is found during the session window, fetches the
// Jita value of the lost hull and subtracts it from net ISK.
//
// Requires scope: esi-killmails.read_killmails.v1
// (added to auth scopes below — existing chars will need to re-login once)
//
// Each loss is stored in sess.lossEvents[] as:
//   { killmailId, killmailTime, shipTypeId, shipName, hullValue }
// ============================================================

async function checkKillmailLosses(charId, sessionStartTime, sessionEndTime) {
  const losses = [];
  const char = characters.get(charId);
  if (!char || char.demoMode || !char.accessToken) return losses;

  try {
    // Fetch most recent killmails (ESI returns up to 50 per page)
    const r = await esiGet(charId,
      `https://esi.evetech.net/latest/characters/${charId}/killmails/recent/?page=1`
    );
    const killmails = r.data || [];

    // Filter to kills that happened during this session window
    const sessionKills = killmails.filter(km => {
      const kmTime = new Date(km.killmail_time).getTime();
      return kmTime >= sessionStartTime && kmTime <= sessionEndTime;
    });

    if (sessionKills.length === 0) return losses;

    // For each kill in this session, fetch the full killmail to check if WE are the victim
    for (const km of sessionKills) {
      try {
        const detail = await axios.get(
          `https://esi.evetech.net/latest/killmails/${km.killmail_id}/${km.killmail_hash}/`,
          { timeout: 8000 }
        );
        const data = detail.data;
        const victimCharId = String(data.victim?.character_id);

        // Only count losses where this character is the victim
        if (victimCharId !== charId) continue;

        const shipTypeId = data.victim?.ship_type_id;
        if (!shipTypeId) continue;

        // Get Jita price for the lost hull
        const prices = await getJitaPrices([String(shipTypeId)]);
        const hullValue = prices[String(shipTypeId)] || 0;

        // Get the ship name
        const names = await getItemNames([String(shipTypeId)]);
        const shipName = names[String(shipTypeId)] || `Ship Type ${shipTypeId}`;

        losses.push({
          killmailId:   km.killmail_id,
          killmailTime: km.killmail_time,
          shipTypeId,
          shipName,
          hullValue:    Math.round(hullValue)
        });

        console.log(`[Killmail] Loss detected for ${char.name}: ${shipName} = ${formatIskServer(hullValue)} ISK`);
      } catch (e) {
        console.warn(`[Killmail] Could not fetch killmail ${km.killmail_id}:`, e.message);
      }
    }
  } catch (e) {
    // ESI killmails endpoint returns 403 if scope isn't granted — non-fatal
    if (e.response?.status === 403) {
      console.log(`[Killmail] Scope not granted for ${charId} — skipping loss check (char needs to re-login once)`);
    } else {
      console.warn(`[Killmail] Loss check failed for ${charId}:`, e.message);
    }
  }

  return losses;
}

// ============================================================
// SESSION 8 — LEADERBOARD API
// ============================================================
// GET /api/leaderboard
// Returns top earners aggregated from full session history.
// Supports ?limit=10&mode=totalIsk|iskPerHour|sessions
//
// Response shape per entry:
//   { characterId, characterName, portrait,
//     totalIsk, totalSessions, bestSession, bestIskPerHour,
//     avgIskPerHour, totalDurationHrs }
//
// This data is ready for a public leaderboard website — just expose
// this endpoint (optionally behind a read-only API key in the future).
// ============================================================

app.get('/api/leaderboard', (req, res) => {
  const limit = Math.min(parseInt(req.query.limit) || 10, 50);
  const mode  = req.query.mode || 'totalIsk'; // totalIsk | iskPerHour | sessions

  // Aggregate history by character (exclude demo sessions)
  const map = new Map();
  for (const entry of sessionHistory) {
    if (entry.demoMode) continue;
    const id = entry.characterId;
    if (!map.has(id)) {
      map.set(id, {
        characterId:    id,
        characterName:  entry.characterName,
        portrait:       entry.portrait || null,
        totalIsk:       0,
        totalSessions:  0,
        bestSession:    0,       // highest single-session ISK earned
        bestIskPerHour: 0,
        totalDurationMs: 0,
        iskPerHourSamples: []
      });
    }
    const row = map.get(id);
    const isk = entry.netIsk != null ? entry.netIsk : (entry.iskEarned || 0);
    row.totalIsk      += isk;
    row.totalSessions += 1;
    row.totalDurationMs += (entry.durationMs || 0);
    if (isk > row.bestSession) row.bestSession = isk;
    const rate = entry.trueIskPerHour || entry.iskPerHour || 0;
    if (rate > row.bestIskPerHour) row.bestIskPerHour = rate;
    if (rate > 0) row.iskPerHourSamples.push(rate);
  }

  // Compute average ISK/hr and clean up temp fields
  const rows = Array.from(map.values()).map(row => {
    const avg = row.iskPerHourSamples.length > 0
      ? Math.round(row.iskPerHourSamples.reduce((a, b) => a + b, 0) / row.iskPerHourSamples.length)
      : 0;
    const totalDurationHrs = parseFloat((row.totalDurationMs / 3600000).toFixed(2));
    return {
      characterId:    row.characterId,
      characterName:  row.characterName,
      portrait:       row.portrait,
      totalIsk:       Math.round(row.totalIsk),
      totalSessions:  row.totalSessions,
      bestSession:    Math.round(row.bestSession),
      bestIskPerHour: row.bestIskPerHour,
      avgIskPerHour:  avg,
      totalDurationHrs
    };
  });

  // Sort by requested mode
  const sortKey = mode === 'iskPerHour' ? 'bestIskPerHour'
                : mode === 'sessions'   ? 'totalSessions'
                :                        'totalIsk';
  rows.sort((a, b) => b[sortKey] - a[sortKey]);

  res.json({ leaderboard: rows.slice(0, limit), mode, total: rows.length });
});

// ============================================================
// ============================================================
// Resolves a station or structure ID to a human-readable name.
// Used in the UI when displaying tracked station names.

app.get('/api/stations/resolve', async (req, res) => {
  // Expects ?ids=60003760,1234567 (comma-separated location IDs)
  const rawIds = (req.query.ids || '').split(',').map(s => s.trim()).filter(Boolean);
  if (rawIds.length === 0) return res.json({ stations: [] });

  const results = await Promise.all(rawIds.map(async id => {
    const numId = Number(id);
    try {
      // NPC stations have IDs < 1_000_000_000_000 — use universe/stations
      if (numId < 1_000_000_000_000) {
        const r = await axios.get(`https://esi.evetech.net/latest/universe/stations/${id}/`, { timeout: 6000 });
        return { id: numId, name: r.data.name || `Station ${id}` };
      } else {
        // Player-built structures use universe/structures (requires auth — best effort)
        return { id: numId, name: `Structure ${id}` };
      }
    } catch (e) {
      return { id: numId, name: `Location ${id}` };
    }
  }));

  res.json({ stations: results });
});

// ============================================================
// SESSION 10 — SUBSCRIPTION TIER STUB
// ============================================================
// isProUser() is the single gate for all pro-only features.
//
// SESSION 16 TODO: Replace the body of this function with a
// real subscription check. Options:
//   - Check a local license key file (simple, offline-friendly)
//   - Call PPG API with a stored token (Ridge's platform)
//   - Check a Stripe/Ko-fi webhook-updated local flag
//
// For now everyone gets free tier. Flip return to `true` here
// temporarily if you want to test pro features during development.
//
// Pro features gated by this flag:
//   - Cargo estimator: real Jita order book (highest buy / lowest sell)
//   - Market Browser (Session 12): full snapshot, instant filtering
//   - Overlay themes (Session 15)
//   - Unlimited session history (currently capped at 200)
// ============================================================
function isProUser(req) {
  // TODO Session 16: replace with real subscription check
  // Example: return req.session?.proStatus === true;
  return false; // everyone is free tier until Session 16
}

// ============================================================
// SESSION 10 — ADJUSTED PRICE CACHE (Free Tier)
// ============================================================
// The ESI /markets/prices/ endpoint returns adjusted+average
// prices for EVERY item in the game in a single call.
// Cache it for 60 minutes (well within ESI's cache window)
// so free-tier cargo estimates are instant after the first call.
//
// adjusted_price = CCP's market-weighted estimate. Accurate
// enough for quick haul checks. Not real order-book data.
// ============================================================
let adjustedPriceCache     = {};   // { typeId: { adjusted, average } }
let adjustedPriceCacheTime = 0;    // timestamp of last fetch
const ADJUSTED_CACHE_TTL   = 60 * 60 * 1000; // 60 minutes in ms

async function getAdjustedPrices() {
  const now = Date.now();
  // Return cached version if still fresh
  if (adjustedPriceCacheTime && (now - adjustedPriceCacheTime) < ADJUSTED_CACHE_TTL) {
    return adjustedPriceCache;
  }
  try {
    console.log('[Cargo] Refreshing ESI adjusted price cache...');
    const r = await axios.get('https://esi.evetech.net/latest/markets/prices/', { timeout: 15000 });
    const fresh = {};
    for (const entry of (r.data || [])) {
      fresh[String(entry.type_id)] = {
        adjusted: entry.adjusted_price || 0,
        average:  entry.average_price  || 0
      };
    }
    adjustedPriceCache     = fresh;
    adjustedPriceCacheTime = now;
    console.log(`[Cargo] Adjusted price cache loaded: ${Object.keys(fresh).length} items`);
  } catch (e) {
    console.warn('[Cargo] Could not refresh adjusted price cache:', e.message);
    // Return whatever we have (could be stale or empty — non-fatal)
  }
  return adjustedPriceCache;
}

// ============================================================
// SESSION 10 — CARGO PASTE ESTIMATOR (Janice Replacement)
// ============================================================
// POST /api/cargo/estimate
//
// Accepts raw EVE cargo paste text (the tab-separated list EVE
// copies when you Ctrl+C from your cargo/inventory window).
//
// EVE paste format is:  "Item Name\tQuantity\n" per line
// Some lines may have extra columns (Volume, etc) — we only
// need columns 0 (name) and 1 (quantity).
//
// FREE TIER:  Uses ESI /markets/prices/ adjusted_price (bulk,
//             cached 60 min, single ESI call, instant after
//             first load). Good enough for quick haul estimates.
//
// PRO TIER:   Uses ESI /markets/10000002/orders/ per item —
//             real Jita highest buy / lowest sell order book.
//             More accurate, especially for high-value hauls.
//
// No login required for either tier.
// ============================================================

app.post('/api/cargo/estimate', async (req, res) => {
  const { pasteText } = req.body;
  if (!pasteText || typeof pasteText !== 'string') {
    return res.status(400).json({ error: 'No paste text provided' });
  }

  // Determine which pricing tier this request gets
  const proTier = isProUser(req);

  // ── Step 1: Parse the EVE cargo paste ──
  // Each line is: "Item Name\tQuantity" (tab separated)
  // EVE sometimes adds more columns after — we ignore those.
  const lines = pasteText.split('\n').map(l => l.trim()).filter(Boolean);
  const parsed = [];

  for (const line of lines) {
    const parts = line.split('\t');
    if (parts.length < 2) continue; // skip lines without a quantity column

    const name = parts[0].trim();
    // EVE formats quantities with commas: "1,234,567" — strip them before parsing
    const qtyStr = parts[1].replace(/,/g, '').trim();
    const qty = parseInt(qtyStr, 10);

    if (!name || isNaN(qty) || qty <= 0) continue;
    parsed.push({ name, qty });
  }

  if (parsed.length === 0) {
    return res.status(400).json({ error: 'Could not parse any items from paste. Make sure you copied from EVE cargo/inventory.' });
  }

  // ── Step 2: Resolve item names → type IDs via ESI search ──
  // ESI /search/?categories=inventory_type&search=Name&strict=true
  // strict=true means exact match only — no fuzzy results
  const nameToTypeId = {};
  const uniqueNames = [...new Set(parsed.map(p => p.name))];

  await Promise.all(uniqueNames.map(async name => {
    try {
      const r = await axios.get('https://esi.evetech.net/latest/search/', {
        params: {
          categories: 'inventory_type',
          search: name,
          strict: 'true',   // exact match
          language: 'en'
        },
        timeout: 8000
      });
      const ids = r.data?.inventory_type;
      if (ids && ids.length > 0) {
        nameToTypeId[name] = String(ids[0]); // take first match
      }
    } catch (e) {
      console.warn(`[Cargo] Could not resolve: ${name}`);
    }
  }));

  const resolvedTypeIds = Object.values(nameToTypeId).filter(Boolean);

  // ── Step 3: Fetch prices — FREE or PRO path ──

  let priceMap = {}; // { typeId: { buy, sell } } — unified shape for both tiers

  if (proTier) {
    // ── PRO: Real Jita order book — highest buy / lowest sell per item ──
    // Calls ESI /markets/10000002/orders/?type_id=X for each resolved item.
    // region 10000002 = The Forge (Jita 4-4 lives here)
    await Promise.all(resolvedTypeIds.map(async typeId => {
      try {
        const r = await axios.get(
          'https://esi.evetech.net/latest/markets/10000002/orders/',
          { params: { type_id: typeId, order_type: 'all' }, timeout: 8000 }
        );
        const orders     = r.data || [];
        const buyOrders  = orders.filter(o =>  o.is_buy_order);
        const sellOrders = orders.filter(o => !o.is_buy_order);
        // Highest buy = best price a buyer will pay (what you get selling instantly)
        const highestBuy = buyOrders.length  > 0 ? Math.max(...buyOrders.map(o => o.price))  : 0;
        // Lowest sell  = cheapest listing (what it costs to buy instantly)
        const lowestSell = sellOrders.length > 0 ? Math.min(...sellOrders.map(o => o.price)) : 0;
        priceMap[typeId] = { buy: highestBuy, sell: lowestSell };
      } catch (e) {
        priceMap[typeId] = { buy: 0, sell: 0 };
      }
    }));
  } else {
    // ── FREE: ESI adjusted_price bulk cache ──
    // Single ESI call cached for 60 minutes — instant for most requests.
    // adjusted_price is CCP's market-weighted estimate, close to real Jita average.
    // We use it for both buy and sell on free tier (no order-book distinction).
    const adjusted = await getAdjustedPrices();
    for (const typeId of resolvedTypeIds) {
      const entry = adjusted[typeId] || {};
      const price = entry.adjusted || entry.average || 0;
      // Free tier: same price shown for buy and sell (adjusted is a midpoint estimate)
      priceMap[typeId] = { buy: price, sell: price };
    }
  }

  // ── Step 4: Build enriched result rows ──
  let totalBuy        = 0;
  let totalSell       = 0;
  let resolvedCount   = 0;
  let unresolvedCount = 0;

  const items = parsed.map(p => {
    const typeId = nameToTypeId[p.name] || null;
    const prices = typeId ? (priceMap[typeId] || { buy: 0, sell: 0 }) : { buy: 0, sell: 0 };

    const buyTotal  = Math.round(prices.buy  * p.qty);
    const sellTotal = Math.round(prices.sell * p.qty);

    if (typeId) {
      totalBuy  += buyTotal;
      totalSell += sellTotal;
      resolvedCount++;
    } else {
      unresolvedCount++;
    }

    return {
      name:      p.name,
      qty:       p.qty,
      typeId,
      buyPrice:  prices.buy,
      sellPrice: prices.sell,
      buyTotal,
      sellTotal,
      resolved:  !!typeId
    };
  });

  // Return results — priceTier tells the UI which mode was used
  // so it can show the upgrade nudge for free users
  res.json({
    items,
    totalBuy,
    totalSell,
    resolvedCount,
    unresolvedCount,
    itemCount:  items.length,
    priceTier:  proTier ? 'jita_live' : 'adjusted', // SESSION 16: UI uses this to show/hide upgrade nudge
    proTier                                          // boolean — simplifies UI logic
  });
});

// ── Manual Session Adjustment: compare cargo paste against active session ──
// POST /api/cargo/session-adjust
// Accepts { charId, pasteTotal } — compares against current session wallet delta
// Returns adjusted net ISK estimate: walletDelta + pasteTotal (for sessions stopped
// before ESI cache cleared — paste cargo value fills the gap)
app.post('/api/cargo/session-adjust', (req, res) => {
  const { charId, pasteTotal } = req.body;
  if (!charId || pasteTotal == null) {
    return res.status(400).json({ error: 'charId and pasteTotal required' });
  }

  const sess = iskSessions.get(charId);
  const char = characters.get(charId);

  if (!sess) {
    // No active session — just return the paste total as a standalone estimate
    return res.json({
      hasSession: false,
      pasteTotal,
      walletDelta: 0,
      adjustedTotal: pasteTotal,
      note: 'No active session found — showing cargo estimate only'
    });
  }

  const walletDelta = sess.currentWallet - sess.startWallet;
  const adjustedTotal = walletDelta + pasteTotal;
  const elapsedMs = Date.now() - sess.startTime;
  const elapsedHrs = elapsedMs / 3600000;
  const adjustedIskPerHour = elapsedHrs > 0 ? Math.round(adjustedTotal / elapsedHrs) : 0;

  res.json({
    hasSession:          true,
    characterName:       char?.name || 'Unknown',
    sessionStartTime:    sess.startTime,
    elapsedMs,
    walletDelta:         Math.round(walletDelta),
    pasteTotal:          Math.round(pasteTotal),
    adjustedTotal:       Math.round(adjustedTotal),
    adjustedIskPerHour,
    note: 'Wallet delta + cargo paste value = estimated true session earnings'
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => { console.log(`[PPG] Server on port ${PORT} | v${CURRENT_VERSION}`); });
