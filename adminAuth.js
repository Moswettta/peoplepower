/**
 * Administrator authentication.
 * Admin access uses a username and password only.
 * No Authenticator/TOTP code is required.
 */
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const { load, save } = require('./database');

const DEFAULT_USER = process.env.ADMIN_USER || 'admin';
const DEFAULT_PASS = process.env.ADMIN_PASS || 'admin';

async function ensureAdmin() {
  const db = load();
  db.admins = db.admins || [];
  if (db.admins.length === 0) {
    const password_hash = await bcrypt.hash(DEFAULT_PASS, 12);
    db.admins.push({
      id: crypto.randomUUID(),
      username: DEFAULT_USER,
      password_hash,
      created_at: new Date().toISOString()
    });
    await save(db);
    console.log('----------------------------------------');
    console.log('ADMIN BOOTSTRAP');
    console.log('Username:', DEFAULT_USER);
    console.log('Password:', DEFAULT_PASS);
    console.log('Change the password before production use.');
    console.log('----------------------------------------');
    return { created: true, username: DEFAULT_USER };
  }

  // Migrate older administrator records away from TOTP fields.
  let changed = false;
  for (const admin of db.admins) {
    if (Object.prototype.hasOwnProperty.call(admin, 'totp_secret')) { delete admin.totp_secret; changed = true; }
    if (Object.prototype.hasOwnProperty.call(admin, 'totp_enabled')) { delete admin.totp_enabled; changed = true; }
  }
  if (changed) await save(db);
  return { created: false };
}

async function validateAdmin(username, password) {
  const db = load();
  const admin = (db.admins || []).find((a) => a.username === username);
  if (!admin) return { ok: false, error: 'Invalid credentials' };
  const match = await bcrypt.compare(password || '', admin.password_hash);
  if (!match) return { ok: false, error: 'Invalid credentials' };
  return { ok: true, admin: { id: admin.id, username: admin.username } };
}

function requireAdmin(req, res, next) {
  if (!req.session || !req.session.adminId) {
    return res.status(401).json({ error: 'Admin authentication required' });
  }
  next();
}

module.exports = { ensureAdmin, validateAdmin, requireAdmin };
