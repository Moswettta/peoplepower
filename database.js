const fs = require('fs');
const path = require('path');
const mysql = require('mysql2/promise');
const crypto = require('crypto');

const locationsFile = path.join(__dirname, 'data', 'kenya_locations_2022.json');
const pool = mysql.createPool({
  host: process.env.MYSQL_HOST || '127.0.0.1',
  port: Number(process.env.MYSQL_PORT || 3306),
  user: process.env.MYSQL_USER || 'root',
  password: process.env.MYSQL_PASSWORD || '',
  database: process.env.MYSQL_DATABASE || 'wit_election',
  waitForConnections: true,
  connectionLimit: Number(process.env.MYSQL_POOL_SIZE || 10),
  queueLimit: 0,
  charset: 'utf8mb4',
  multipleStatements: true
});

let cache = null;
let locationCache = new Map();
let saveChain = Promise.resolve();

function defaultStore() {
  return { agents: [], submissions: [], security_log: [], audit_chain: [], admins: [], candidates: [] };
}

function json(v) {
  return JSON.stringify(v == null ? {} : v);
}

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id VARCHAR(36) PRIMARY KEY, username VARCHAR(80) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL,
      totp_secret VARCHAR(255) NULL, totp_enabled TINYINT(1) NOT NULL DEFAULT 0,
      totp_pending_secret VARCHAR(255) NULL, created_at DATETIME NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    CREATE TABLE IF NOT EXISTS agents (
      id VARCHAR(36) PRIMARY KEY, full_name VARCHAR(120) NOT NULL, email VARCHAR(120) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL, phone VARCHAR(30) NULL, polling_station_code VARCHAR(30) NULL,
      constituency VARCHAR(100) NULL, county VARCHAR(100) NULL, organization VARCHAR(120) NULL,
      created_at DATETIME NOT NULL, last_login DATETIME NULL, status VARCHAR(30) NOT NULL DEFAULT 'active',
      INDEX idx_agent_station (polling_station_code)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    CREATE TABLE IF NOT EXISTS candidates (
      id VARCHAR(36) PRIMARY KEY, name VARCHAR(160) NOT NULL, party VARCHAR(160) NULL,
      photo_path VARCHAR(255) NULL, active TINYINT(1) NOT NULL DEFAULT 1,
      created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    CREATE TABLE IF NOT EXISTS submissions (
      id VARCHAR(36) PRIMARY KEY, agent_id VARCHAR(36) NULL, station_code VARCHAR(30) NOT NULL,
      station_name VARCHAR(180) NULL, constituency VARCHAR(100) NULL, county VARCHAR(100) NULL,
      votes_json JSON NULL, candidate_ruto INT NOT NULL DEFAULT 0, candidate_odinga INT NOT NULL DEFAULT 0,
      candidate_other INT NOT NULL DEFAULT 0, rejected_votes INT NOT NULL DEFAULT 0, total_valid INT NOT NULL DEFAULT 0,
      image_path VARCHAR(255) NULL, file_hash VARCHAR(64) NULL, notes VARCHAR(600) NULL,
      status VARCHAR(30) NOT NULL DEFAULT 'intake', workflow_stage VARCHAR(30) NOT NULL DEFAULT 'intake',
      created_at DATETIME NOT NULL, ip VARCHAR(100) NULL, is_demo TINYINT(1) NOT NULL DEFAULT 0,
      INDEX idx_sub_station_hash (station_code, file_hash), INDEX idx_sub_hash (file_hash), INDEX idx_sub_stage (workflow_stage)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    CREATE TABLE IF NOT EXISTS security_log (
      id VARCHAR(36) PRIMARY KEY, event VARCHAR(120) NOT NULL, details_json JSON NULL, ip VARCHAR(100) NULL, at DATETIME NOT NULL,
      INDEX idx_security_at (at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    CREATE TABLE IF NOT EXISTS audit_chain (
      seq INT PRIMARY KEY, type VARCHAR(120) NOT NULL, at DATETIME NOT NULL, prev_hash VARCHAR(64) NOT NULL,
      hash VARCHAR(64) NOT NULL, data_json JSON NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    CREATE TABLE IF NOT EXISTS locations (
      polling_station_code VARCHAR(20) PRIMARY KEY, county_code VARCHAR(10) NOT NULL, county_name VARCHAR(100) NOT NULL,
      constituency_code VARCHAR(10) NOT NULL, constituency_name VARCHAR(100) NOT NULL, caw_code VARCHAR(10) NULL,
      caw_name VARCHAR(120) NULL, reg_centre_code VARCHAR(10) NULL, reg_centre_name VARCHAR(180) NULL,
      polling_station_name VARCHAR(180) NOT NULL,
      INDEX idx_location_const (constituency_code), INDEX idx_location_county (county_code),
      INDEX idx_location_name (polling_station_name)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
  `);

  const [locCount] = await pool.query('SELECT COUNT(*) AS n FROM locations');
  if (Number(locCount[0].n) === 0) {
    if (!fs.existsSync(locationsFile)) throw new Error('Missing location dataset: ' + locationsFile);
    const source = JSON.parse(fs.readFileSync(locationsFile, 'utf8'));
    const rows = source.stations || [];
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      for (let i = 0; i < rows.length; i += 1000) {
        const chunk = rows.slice(i, i + 1000);
        const values = chunk.map(r => [r.polling_station_code, r.county_code, r.county_name, r.constituency_code, r.constituency_name, r.caw_code || null, r.caw_name || null, r.reg_centre_code || null, r.reg_centre_name || null, r.polling_station_name || r.polling_station_code]);
        await conn.query(`INSERT IGNORE INTO locations (polling_station_code,county_code,county_name,constituency_code,constituency_name,caw_code,caw_name,reg_centre_code,reg_centre_name,polling_station_name) VALUES ?`, [values]);
      }
      await conn.commit();
    } catch (e) { await conn.rollback(); throw e; } finally { conn.release(); }
    console.log('Imported', rows.length, 'polling-station records into MySQL.');
  }
  await refreshCache();
  await refreshLocationCache();
}

async function refreshCache() {
  const [admins] = await pool.query('SELECT * FROM admins ORDER BY created_at');
  const [agents] = await pool.query('SELECT * FROM agents ORDER BY created_at');
  const [candidates] = await pool.query('SELECT * FROM candidates ORDER BY created_at');
  const [submissions] = await pool.query('SELECT * FROM submissions ORDER BY created_at');
  const [security] = await pool.query('SELECT * FROM security_log ORDER BY at');
  const [audit] = await pool.query('SELECT * FROM audit_chain ORDER BY seq');
  cache = {
    admins: admins.map(normalizeAdmin), agents: agents.map(normalizeAgent), candidates: candidates.map(normalizeCandidate),
    submissions: submissions.map(normalizeSubmission), security_log: security.map(normalizeSecurity), audit_chain: audit.map(normalizeAudit)
  };
}

async function refreshLocationCache() {
  const [rows] = await pool.query('SELECT * FROM locations');
  locationCache = new Map(rows.map(r => [r.polling_station_code, r]));
}

function normalizeDate(v) { return v instanceof Date ? v.toISOString() : v; }
function normalizeAdmin(a) { return { ...a, totp_enabled: !!a.totp_enabled, created_at: normalizeDate(a.created_at) }; }
function normalizeAgent(a) { return { ...a, created_at: normalizeDate(a.created_at), last_login: normalizeDate(a.last_login) }; }
function normalizeCandidate(c) { return { ...c, active: !!c.active, created_at: normalizeDate(c.created_at), updated_at: normalizeDate(c.updated_at) }; }
function normalizeSubmission(s) { return { ...s, votes: s.votes_json ? (typeof s.votes_json === 'string' ? JSON.parse(s.votes_json) : s.votes_json) : {}, is_demo: !!s.is_demo, created_at: normalizeDate(s.created_at) }; }
function normalizeSecurity(s) { return { id: s.id, event: s.event, details: s.details_json ? (typeof s.details_json === 'string' ? JSON.parse(s.details_json) : s.details_json) : null, ip: s.ip, at: normalizeDate(s.at) }; }
function normalizeAudit(a) { return { seq: a.seq, type: a.type, at: normalizeDate(a.at), prev_hash: a.prev_hash, hash: a.hash, data: a.data_json ? (typeof a.data_json === 'string' ? JSON.parse(a.data_json) : a.data_json) : {} }; }

function load() { return JSON.parse(JSON.stringify(cache || defaultStore())); }

async function save(data) {
  cache = JSON.parse(JSON.stringify(data));
  saveChain = saveChain.then(async () => {
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      await conn.query('DELETE FROM admins');
      if (data.admins?.length) await conn.query('INSERT INTO admins (id,username,password_hash,totp_secret,totp_enabled,totp_pending_secret,created_at) VALUES ?', [data.admins.map(a => [a.id,a.username,a.password_hash,a.totp_secret||null,a.totp_enabled?1:0,a.totp_pending_secret||null,new Date(a.created_at)])]);
      await conn.query('DELETE FROM agents');
      if (data.agents?.length) await conn.query('INSERT INTO agents (id,full_name,email,password_hash,phone,polling_station_code,constituency,county,organization,created_at,last_login,status) VALUES ?', [data.agents.map(a => [a.id,a.full_name,a.email,a.password_hash,a.phone||null,a.polling_station_code||null,a.constituency||null,a.county||null,a.organization||null,new Date(a.created_at),a.last_login?new Date(a.last_login):null,a.status||'active'])]);
      await conn.query('DELETE FROM candidates');
      if (data.candidates?.length) await conn.query('INSERT INTO candidates (id,name,party,photo_path,active,created_at,updated_at) VALUES ?', [data.candidates.map(c => [c.id,c.name,c.party||null,c.photo_path||null,c.active===false?0:1,new Date(c.created_at),new Date(c.updated_at||c.created_at)])]);
      await conn.query('DELETE FROM submissions');
      if (data.submissions?.length) await conn.query('INSERT INTO submissions (id,agent_id,station_code,station_name,constituency,county,votes_json,candidate_ruto,candidate_odinga,candidate_other,rejected_votes,total_valid,image_path,file_hash,notes,status,workflow_stage,created_at,ip,is_demo) VALUES ?', [data.submissions.map(s => [s.id,s.agent_id||null,s.station_code,s.station_name||null,s.constituency||null,s.county||null,json(s.votes||{}),Number(s.candidate_ruto||0),Number(s.candidate_odinga||0),Number(s.candidate_other||0),Number(s.rejected_votes||0),Number(s.total_valid||0),s.image_path||null,s.file_hash||null,s.notes||null,s.status||'intake',s.workflow_stage||s.status||'intake',new Date(s.created_at),s.ip||null,s.is_demo?1:0])]);
      await conn.query('DELETE FROM security_log');
      if (data.security_log?.length) await conn.query('INSERT INTO security_log (id,event,details_json,ip,at) VALUES ?', [data.security_log.map(s => [s.id,s.event,json(s.details||{}),s.ip||null,new Date(s.at)])]);
      await conn.query('DELETE FROM audit_chain');
      if (data.audit_chain?.length) await conn.query('INSERT INTO audit_chain (seq,type,at,prev_hash,hash,data_json) VALUES ?', [data.audit_chain.map(a => [a.seq,a.type,new Date(a.at),a.prev_hash,a.hash,json(a.data||{})])]);
      await conn.commit();
    } catch (e) { await conn.rollback(); console.error('MySQL save failed:', e.message); throw e; } finally { conn.release(); }
  });
  return saveChain;
}

function logSecurity(event, details, ip) {
  const db = load();
  db.security_log = db.security_log || [];
  db.security_log.push({ id: crypto.randomUUID(), event, details: details || null, ip: ip || null, at: new Date().toISOString() });
  if (db.security_log.length > 500) db.security_log = db.security_log.slice(-500);
  return save(db);
}

function findByFileHash(fileHash) { if (!fileHash) return null; return (load().submissions || []).find(s => s.file_hash === fileHash) || null; }
function findDuplicateForStation(stationCode, fileHash) { if (!stationCode || !fileHash) return null; return (load().submissions || []).find(s => s.station_code === stationCode && s.file_hash === fileHash) || null; }
function findLocation(stationCode) { return locationCache.get(String(stationCode || '').trim()) || null; }
function searchLocations(q, limit = 30) {
  const needle = String(q || '').trim().toLowerCase();
  if (!needle) return [];
  const out = [];
  for (const r of locationCache.values()) {
    const hay = [r.polling_station_code,r.polling_station_name,r.constituency_name,r.county_name].join(' ').toLowerCase();
    if (hay.includes(needle)) { out.push(r); if (out.length >= limit) break; }
  }
  return out;
}
function locationCounts() { return { polling_stations: locationCache.size, constituencies: new Set([...locationCache.values()].map(r => r.constituency_code)).size }; }
function storageMode() { return 'mysql'; }

function seedDemoSubmissions() {
  const data = load();
  if ((data.submissions || []).length > 0) return false;
  const now = Date.now();
  const samples = [
    { station_code: '001001000100101', candidate_ruto: 412, candidate_odinga: 388, candidate_other: 21, rejected_votes: 9 },
    { station_code: '001002000600101', candidate_ruto: 201, candidate_odinga: 540, candidate_other: 15, rejected_votes: 12 },
    { station_code: '001006003005001', candidate_ruto: 310, candidate_odinga: 295, candidate_other: 40, rejected_votes: 8 }
  ];
  data.submissions = samples.map((s, i) => {
    const loc = findLocation(s.station_code) || {};
    return { id: 'demo-' + (i + 1), agent_id: 'demo-agent', station_code: s.station_code, station_name: loc.polling_station_name, constituency: loc.constituency_name, county: loc.county_name, candidate_ruto: s.candidate_ruto, candidate_odinga: s.candidate_odinga, candidate_other: s.candidate_other, rejected_votes: s.rejected_votes, total_valid: s.candidate_ruto+s.candidate_odinga+s.candidate_other, votes: {}, image_path: null, file_hash: 'demo-hash-' + (i + 1), notes: 'Demo record only. Not official election data.', status: 'approved', workflow_stage: 'approval', created_at: new Date(now - (i + 1) * 3600000).toISOString(), ip: null, is_demo: true };
  });
  save(data);
  return true;
}

module.exports = { pool, initDatabase, load, save, logSecurity, findByFileHash, findDuplicateForStation, findLocation, searchLocations, locationCounts, storageMode, seedDemoSubmissions };
