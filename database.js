const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const dataDir = path.join(__dirname, 'data');
const dbPath = path.join(dataDir, 'store.json');

if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

// In-process write queue to reduce concurrent write collisions on store.json.
// For production with multiple processes/servers, use PostgreSQL, MySQL, or MongoDB.
let writeChain = Promise.resolve();
let cache = null;

function defaultStore() {
  return {
    agents: [],
    submissions: [],
    security_log: []
  };
}

function loadSync() {
  if (!fs.existsSync(dbPath)) {
    const initial = defaultStore();
    fs.writeFileSync(dbPath, JSON.stringify(initial, null, 2));
    return initial;
  }
  try {
    return JSON.parse(fs.readFileSync(dbPath, 'utf8'));
  } catch (err) {
    console.error('Failed to read store.json, using empty store:', err.message);
    return defaultStore();
  }
}

function load() {
  if (cache) return JSON.parse(JSON.stringify(cache));
  cache = loadSync();
  return JSON.parse(JSON.stringify(cache));
}

function save(data) {
  // Update in-memory cache immediately so sequential reads see latest data
  cache = JSON.parse(JSON.stringify(data));
  writeChain = writeChain.then(() => {
    return new Promise((resolve, reject) => {
      try {
        const tmp = dbPath + '.tmp.' + process.pid + '.' + Date.now();
        fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
        fs.renameSync(tmp, dbPath);
        resolve();
      } catch (err) {
        reject(err);
      }
    });
  }).catch((err) => {
    console.error('store write failed:', err.message);
  });
  return writeChain;
}

function logSecurity(event, details, ip) {
  const db = load();
  db.security_log = db.security_log || [];
  db.security_log.push({
    id: crypto.randomUUID(),
    event,
    details: details || null,
    ip: ip || null,
    at: new Date().toISOString()
  });
  if (db.security_log.length > 500) {
    db.security_log = db.security_log.slice(-500);
  }
  save(db);
}

function findByFileHash(fileHash) {
  if (!fileHash) return null;
  const db = load();
  return db.submissions.find((s) => s.file_hash === fileHash) || null;
}

function findDuplicateForStation(stationCode, fileHash) {
  if (!stationCode || !fileHash) return null;
  const db = load();
  return (
    db.submissions.find(
      (s) => s.station_code === stationCode && s.file_hash === fileHash
    ) || null
  );
}

function storageMode() {
  if (process.env.DATABASE_URL) return 'external';
  return 'json-file';
}

module.exports = {
  load,
  save,
  logSecurity,
  findByFileHash,
  findDuplicateForStation,
  storageMode,
  dbPath
};
