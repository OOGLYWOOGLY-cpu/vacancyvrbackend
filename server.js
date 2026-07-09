require('dotenv').config();
const express = require('express');
const fetch = require('node-fetch');
const { v4: uuidv4 } = require('uuid');

// =========================================================
// CONFIG (from environment variables / Railway variables)
// =========================================================

const PLAYFAB_TITLE_ID = process.env.PLAYFAB_TITLE_ID;
const PLAYFAB_SECRET_KEY = process.env.PLAYFAB_SECRET_KEY;
const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || '';

let LATEST_VERSION = process.env.LATEST_VERSION || '1.0.0';
let MAINTENANCE = process.env.MAINTENANCE === 'true';
let MAINTENANCE_MESSAGE = process.env.MAINTENANCE_MESSAGE || 'Servers are under maintenance.';

const PHOTON_REALTIME_APP_ID = process.env.PHOTON_REALTIME_APP_ID || '';
const PHOTON_VOICE_APP_ID = process.env.PHOTON_VOICE_APP_ID || '';
const PHOTON_REGION = process.env.PHOTON_REGION || 'us';

// Starter ban list. Fine for getting going; swap for a real database
// (Postgres/MongoDB Atlas) once you have real players, so bans persist
// across restarts and work across multiple server instances.
let bannedIds = (process.env.BANNED_IDS || '')
  .split(',')
  .map((id) => id.trim())
  .filter(Boolean);

// =========================================================
// SESSION STORE (in-memory - swap for a real DB in production)
// =========================================================

const SESSION_TTL_SECONDS = 60 * 60; // 1 hour
const sessions = new Map(); // token -> { playFabId, expiresAt }

function createSession(playFabId) {
  const token = uuidv4();
  sessions.set(token, {
    playFabId,
    expiresAt: Date.now() + SESSION_TTL_SECONDS * 1000
  });
  return token;
}

function getSession(token) {
  const session = sessions.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    sessions.delete(token);
    return null;
  }
  return session;
}

function revokeSession(token) {
  sessions.delete(token);
}

// =========================================================
// PLAYFAB VERIFICATION
// =========================================================

// Verifies a client's PlayFab session ticket using the server-side Secret Key.
// Proves the request actually came from a logged-in PlayFab session and
// wasn't spoofed by a modified client just claiming a PlayFabId.
async function verifySessionTicket(sessionTicket) {
  const url = `https://${PLAYFAB_TITLE_ID}.playfabapi.com/Server/AuthenticateSessionTicket`;

  const response = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-SecretKey': PLAYFAB_SECRET_KEY
    },
    body: JSON.stringify({ SessionTicket: sessionTicket })
  });

  const data = await response.json();

  if (data.code !== 200 || !data.data?.UserInfo?.PlayFabId) {
    return null;
  }

  return data.data.UserInfo.PlayFabId;
}

// =========================================================
// ADMIN AUTH MIDDLEWARE
// =========================================================

function requireAdmin(req, res, next) {
  const key = req.headers['x-admin-key'];
  if (!ADMIN_KEY || !key || key !== ADMIN_KEY) {
    return res.status(403).json({ success: false, reason: 'FORBIDDEN' });
  }
  next();
}

// =========================================================
// APP
// =========================================================

const app = express();
app.use(express.json());

app.get('/', (req, res) => {
  res.json({ status: 'ok', service: 'playfab-auth-backend' });
});

// ---- POST /auth ----
// Verifies the client's PlayFab session, enforces version/maintenance/ban,
// and issues a short-lived session token + Photon config.
app.post('/auth', async (req, res) => {
  try {
    const { sessionTicket, playFabId, gameVersion } = req.body;

    if (!sessionTicket || !playFabId) {
      return res.status(400).json({ success: false, reason: 'MISSING_FIELDS' });
    }

    if (MAINTENANCE) {
      return res.json({
        success: false,
        reason: 'MAINTENANCE',
        maintenance: true,
        motd: MAINTENANCE_MESSAGE
      });
    }

    if (gameVersion !== LATEST_VERSION) {
      return res.json({
        success: false,
        reason: 'UPDATE_REQUIRED',
        latestVersion: LATEST_VERSION
      });
    }

    const verifiedId = await verifySessionTicket(sessionTicket);

    if (!verifiedId || verifiedId !== playFabId) {
      return res.status(401).json({ success: false, reason: 'INVALID_SESSION' });
    }

    if (bannedIds.includes(verifiedId)) {
      return res.json({
        success: true,
        banned: true,
        banReason: 'This account has been banned.'
      });
    }

    const sessionToken = createSession(verifiedId);

    return res.json({
      success: true,
      banned: false,
      sessionToken,
      photonRealtime: PHOTON_REALTIME_APP_ID,
      photonVoice: PHOTON_VOICE_APP_ID,
      region: PHOTON_REGION,
      motd: 'Welcome!'
    });
  } catch (err) {
    console.error('Auth route error:', err);
    return res.status(500).json({ success: false, reason: 'SERVER_ERROR' });
  }
});

// ---- GET /heartbeat ----
// Polled by the client every ~30s; lets you revoke access mid-session.
app.get('/heartbeat', (req, res) => {
  const { token } = req.query;

  if (!token) {
    return res.status(400).json({ allowed: false, reason: 'MISSING_TOKEN' });
  }

  const session = getSession(token);
  if (!session) {
    return res.json({ allowed: false, reason: 'SESSION_EXPIRED' });
  }

  if (MAINTENANCE) {
    return res.json({ allowed: false, reason: 'MAINTENANCE' });
  }

  if (bannedIds.includes(session.playFabId)) {
    revokeSession(token);
    return res.json({ allowed: false, reason: 'BANNED' });
  }

  return res.json({ allowed: true });
});

// ---- GET /status, GET /version ----
app.get('/status', (req, res) => {
  res.json({
    latestVersion: LATEST_VERSION,
    maintenance: MAINTENANCE,
    maintenanceMessage: MAINTENANCE ? MAINTENANCE_MESSAGE : ''
  });
});

app.get('/version', (req, res) => {
  res.json({ latestVersion: LATEST_VERSION });
});

// ---- POST /ban, POST /unban (admin only, header: x-admin-key) ----
app.post('/ban', requireAdmin, (req, res) => {
  const { playFabId } = req.body;
  if (!playFabId) {
    return res.status(400).json({ success: false, reason: 'MISSING_PLAYFAB_ID' });
  }
  if (!bannedIds.includes(playFabId)) bannedIds.push(playFabId);
  res.json({ success: true, banned: playFabId });
});

app.post('/unban', requireAdmin, (req, res) => {
  const { playFabId } = req.body;
  bannedIds = bannedIds.filter((id) => id !== playFabId);
  res.json({ success: true, unbanned: playFabId });
});

// ---- POST /maintenance (admin only) - flip maintenance mode without redeploying ----
app.post('/maintenance', requireAdmin, (req, res) => {
  const { enabled, message } = req.body;
  MAINTENANCE = !!enabled;
  if (message) MAINTENANCE_MESSAGE = message;
  res.json({ success: true, maintenance: MAINTENANCE, maintenanceMessage: MAINTENANCE_MESSAGE });
});

// ---- POST /version (admin only) - update latest required version without redeploying ----
app.post('/version', requireAdmin, (req, res) => {
  const { latestVersion } = req.body;
  if (!latestVersion) {
    return res.status(400).json({ success: false, reason: 'MISSING_VERSION' });
  }
  LATEST_VERSION = latestVersion;
  res.json({ success: true, latestVersion: LATEST_VERSION });
});

app.listen(PORT, () => {
  console.log(`Backend listening on port ${PORT}`);
  if (!PLAYFAB_TITLE_ID || !PLAYFAB_SECRET_KEY) {
    console.warn('WARNING: PLAYFAB_TITLE_ID / PLAYFAB_SECRET_KEY not set. Set them in your environment.');
  }
});
