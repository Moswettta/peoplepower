/**
 * Level 1 hash-chain audit trail.
 * Each entry links to the previous via SHA-256.
 * Tamper-evident if verifiers retain published head hashes.
 * Not a public blockchain; optional later anchoring of headHash.
 */

const crypto = require('crypto');
const { load, save } = require('./database');

const GENESIS = '0000000000000000000000000000000000000000000000000000000000000000';

function sha256(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function canonicalPayload(entry) {
  // Stable JSON for hashing (sorted keys, no undefined)
  const obj = {
    seq: entry.seq,
    type: entry.type,
    at: entry.at,
    prev_hash: entry.prev_hash,
    data: entry.data || {}
  };
  return JSON.stringify(obj);
}

function computeHash(entry) {
  return sha256(canonicalPayload(entry));
}

function ensureAudit(db) {
  if (!db.audit_chain) {
    db.audit_chain = [];
  }
  return db;
}

function getHead(db) {
  ensureAudit(db);
  if (db.audit_chain.length === 0) {
    return { seq: -1, hash: GENESIS };
  }
  const last = db.audit_chain[db.audit_chain.length - 1];
  return { seq: last.seq, hash: last.hash };
}

/**
 * Append an audit entry. Returns the new entry (with hash).
 * data should be a plain object (no circular refs).
 */
function appendAudit(type, data) {
  const db = load();
  ensureAudit(db);
  const head = getHead(db);
  const entry = {
    seq: head.seq + 1,
    type: String(type || 'event'),
    at: new Date().toISOString(),
    prev_hash: head.hash,
    data: data || {}
  };
  entry.hash = computeHash(entry);
  db.audit_chain.push(entry);
  // Cap growth for local demo (keep last 5000)
  if (db.audit_chain.length > 5000) {
    // Do not trim the middle of a chain in production; for demo keep tail only
    // and accept that verification from genesis requires full history backups.
  }
  save(db);
  return entry;
}

/**
 * Verify the entire chain integrity.
 * Returns { ok, length, headHash, brokenAt, message }.
 */
function verifyChain() {
  const db = load();
  ensureAudit(db);
  const chain = db.audit_chain || [];
  if (chain.length === 0) {
    return { ok: true, length: 0, headHash: GENESIS, brokenAt: null, message: 'Empty chain' };
  }

  let expectedPrev = GENESIS;
  for (let i = 0; i < chain.length; i++) {
    const e = chain[i];
    if (e.seq !== i) {
      return {
        ok: false,
        length: chain.length,
        headHash: chain[chain.length - 1].hash,
        brokenAt: i,
        message: 'Sequence gap at index ' + i + ' (expected seq ' + i + ', got ' + e.seq + ')'
      };
    }
    if (e.prev_hash !== expectedPrev) {
      return {
        ok: false,
        length: chain.length,
        headHash: chain[chain.length - 1].hash,
        brokenAt: i,
        message: 'prev_hash mismatch at seq ' + i
      };
    }
    const recomputed = computeHash({
      seq: e.seq,
      type: e.type,
      at: e.at,
      prev_hash: e.prev_hash,
      data: e.data
    });
    if (recomputed !== e.hash) {
      return {
        ok: false,
        length: chain.length,
        headHash: chain[chain.length - 1].hash,
        brokenAt: i,
        message: 'Content hash mismatch at seq ' + i
      };
    }
    expectedPrev = e.hash;
  }

  return {
    ok: true,
    length: chain.length,
    headHash: chain[chain.length - 1].hash,
    brokenAt: null,
    message: 'Chain intact'
  };
}

/**
 * Public summary of recent entries (no sensitive internals if any).
 */
function listRecent(limit) {
  const db = load();
  ensureAudit(db);
  const n = Math.min(Math.max(parseInt(limit, 10) || 50, 1), 200);
  const chain = db.audit_chain || [];
  return chain.slice(-n).map((e) => ({
    seq: e.seq,
    type: e.type,
    at: e.at,
    hash: e.hash,
    prev_hash: e.prev_hash,
    data: e.data
  }));
}

function getStatus() {
  const v = verifyChain();
  return {
    genesis: GENESIS,
    length: v.length,
    headHash: v.headHash,
    intact: v.ok,
    message: v.message
  };
}

module.exports = {
  GENESIS,
  appendAudit,
  verifyChain,
  listRecent,
  getStatus,
  computeHash
};
