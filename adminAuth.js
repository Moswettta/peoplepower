/**
 * Admin auth with optional TOTP (Google Authenticator compatible).
 * Password-only until admin enables Authenticator from the panel.
 */
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const { load, save, logSecurity } = require('./database');

const DEFAULT_USER = process.env.ADMIN_USER || 'admin';
const DEFAULT_PASS = process.env.ADMIN_PASS || 'admin';
// Optional: set ADMIN_TOTP_SECRET in env (base32) so you control the Authenticator key
// without reading server logs. Generate with: openssl rand -base32 20
const ENV_TOTP_SECRET = (process.env.ADMIN_TOTP_SECRET || '').replace(/\s/g, '').toUpperCase();

function base32Encode(buffer) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i];
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += alphabet[(value << (5 - bits)) & 31];
  return output;
}

function generateSecret() {
  return base32Encode(crypto.randomBytes(20));
}

function hotp(secretBase32, counter) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  const s = secretBase32.replace(/=+$/, '').toUpperCase();
  for (const c of s) {
    const val = alphabet.indexOf(c);
    if (val === -1) continue;
    bits += val.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  const key = Buffer.from(bytes);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0xf;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1000000).padStart(6, '0');
}

function verifyTotp(secret, token, window = 1) {
  if (!secret || !token) return false;
  const clean = String(token).replace(/\s/g, '');
  if (!/^\d{6}$/.test(clean)) return false;
  const step = Math.floor(Date.now() / 1000 / 30);
  for (let w = -window; w <= window; w++) {
    if (hotp(secret, step + w) === clean) return true;
  }
  return false;
}

function otpauthUrl(secret, user) {
  const label = encodeURIComponent('WIT:' + user);
  const issuer = encodeURIComponent('Women in Tech (WIT)');
  return 'otpauth://totp/' + label + '?secret=' + secret + '&issuer=' + issuer + '&digits=6&period=30';
}

async function ensureAdmin() {
  const db = load();
  db.admins = db.admins || [];
  if (db.admins.length === 0) {
    const hasEnvSecret = ENV_TOTP_SECRET && ENV_TOTP_SECRET.length >= 16;
    const secret = hasEnvSecret ? ENV_TOTP_SECRET : null;
    const password_hash = await bcrypt.hash(DEFAULT_PASS, 12);
    const admin = {
      id: crypto.randomUUID(),
      username: DEFAULT_USER,
      password_hash,
      totp_secret: secret,
      totp_enabled: !!hasEnvSecret,
      created_at: new Date().toISOString()
    };
    db.admins.push(admin);
    await save(db);
    console.log('----------------------------------------');
    console.log('ADMIN BOOTSTRAP (change password ASAP)');
    console.log('Username:', DEFAULT_USER);
    console.log('Password:', DEFAULT_PASS);
    if (hasEnvSecret) {
      console.log('TOTP enabled via ADMIN_TOTP_SECRET');
      console.log('otpauth URL:', otpauthUrl(secret, DEFAULT_USER));
    } else {
      console.log('TOTP not required yet. Enable it from the admin panel after login.');
    }
    console.log('----------------------------------------');
    return { created: true, username: DEFAULT_USER, totp_enabled: !!hasEnvSecret };
  }
  return { created: false };
}

async function validateAdmin(username, password, totp) {
  const db = load();
  const admin = (db.admins || []).find((a) => a.username === username);
  if (!admin) return { ok: false, error: 'Invalid credentials' };
  const match = await bcrypt.compare(password || '', admin.password_hash);
  if (!match) return { ok: false, error: 'Invalid credentials' };
  if (admin.totp_enabled) {
    if (!totp) {
      return { ok: false, needs_totp: true, error: 'Authenticator code required' };
    }
    if (!verifyTotp(admin.totp_secret, totp)) {
      return { ok: false, needs_totp: true, error: 'Invalid authenticator code' };
    }
  }
  return {
    ok: true,
    admin: {
      id: admin.id,
      username: admin.username,
      totp_enabled: !!admin.totp_enabled
    }
  };
}

/** Prepare a new TOTP secret for the logged-in admin (not enabled until confirmed). */
function beginTotpSetup(adminId) {
  const db = load();
  const admin = (db.admins || []).find((a) => a.id === adminId);
  if (!admin) return { ok: false, error: 'Admin not found' };
  const secret = generateSecret();
  admin.totp_pending_secret = secret;
  save(db);
  return {
    ok: true,
    secret,
    otpauth_url: otpauthUrl(secret, admin.username)
  };
}

/** Confirm pending secret with a code, then enable TOTP permanently. */
function confirmTotpSetup(adminId, code) {
  const db = load();
  const admin = (db.admins || []).find((a) => a.id === adminId);
  if (!admin) return { ok: false, error: 'Admin not found' };
  const pending = admin.totp_pending_secret;
  if (!pending) return { ok: false, error: 'No authenticator setup in progress. Start setup first.' };
  if (!verifyTotp(pending, code)) {
    return { ok: false, error: 'Invalid authenticator code. Try again.' };
  }
  admin.totp_secret = pending;
  admin.totp_enabled = true;
  delete admin.totp_pending_secret;
  save(db);
  return { ok: true, message: 'Authenticator enabled. It will be required on next login.' };
}

function getAdminSecurityStatus(adminId) {
  const db = load();
  const admin = (db.admins || []).find((a) => a.id === adminId);
  if (!admin) return { ok: false };
  return {
    ok: true,
    totp_enabled: !!admin.totp_enabled,
    username: admin.username
  };
}

function requireAdmin(req, res, next) {
  if (!req.session || !req.session.adminId) {
    return res.status(401).json({ error: 'Admin authentication required' });
  }
  next();
}

module.exports = {
  ensureAdmin,
  validateAdmin,
  requireAdmin,
  verifyTotp,
  otpauthUrl,
  beginTotpSetup,
  confirmTotpSetup,
  getAdminSecurityStatus
};
