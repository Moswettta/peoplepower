const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const { v4: uuidv4 } = require('uuid');
const { load, save, logSecurity, findByFileHash, findDuplicateForStation, findLocation, searchLocations, locationCounts, storageMode, seedDemoSubmissions, initDatabase } = require('./database');
const { requireAuth } = require('./middleware/auth');
const { validateVoteTotals, extractFromImage } = require('./ocr');
const { appendAudit, verifyChain, listRecent, getStatus } = require('./audit');
const { ensureAdmin, validateAdmin, requireAdmin, beginTotpSetup, confirmTotpSetup, getAdminSecurityStatus, otpauthUrl } = require('./adminAuth');

const app = express();
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  },
  crossOriginEmbedderPolicy: false,
  hsts: { maxAge: 31536000, includeSubDomains: true }
}));
app.disable('x-powered-by');

const globalLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 300, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many requests. Please try again later.' } });
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20, message: { error: 'Too many authentication attempts. Try again in 15 minutes.' } });
const uploadLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 30, message: { error: 'Upload limit reached. Maximum 30 submissions per hour.' } });
const downloadLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 60, message: { error: 'Download rate limit exceeded.' } });

app.use(globalLimiter);
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: true, limit: '100kb' }));
app.use(cookieParser());
app.use(session({ name: 'pp.sid', secret: SESSION_SECRET, resave: false, saveUninitialized: false, cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', maxAge: 8 * 60 * 60 * 1000 } }));
app.use(express.static(path.join(__dirname, 'public'), { setHeaders: (res) => { res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('X-Frame-Options', 'DENY'); } }));

let _adminKick = false;
app.use(function kickAdmin(req, res, next) {
  if (!_adminKick) {
    _adminKick = true;
    ensureAdmin().then(function () { try { seedDemoSubmissions(); } catch (e) { console.error(e.message); } }).catch(function (err) { console.error('Admin bootstrap failed', err); });
  }
  next();
});

const isServerless = false;
const uploadsDir = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(uploadsDir)) { try { fs.mkdirSync(uploadsDir, { recursive: true }); } catch (e) { console.error(e.message); } }

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadsDir),
  filename: (req, file, cb) => {
    const safeExt = path.extname(file.originalname).toLowerCase().replace(/[^a-z0-9.]/g, '');
    const allowed = ['.jpg', '.jpeg', '.png', '.pdf', '.doc', '.docx'];
    cb(null, uuidv4() + (allowed.includes(safeExt) ? safeExt : '.bin'));
  }
});
const upload = multer({ storage, limits: { fileSize: 8 * 1024 * 1024, files: 1 }, fileFilter: (req, file, cb) => {
  const allowed = ['.jpg', '.jpeg', '.png', '.pdf', '.doc', '.docx'];
  if (allowed.includes(path.extname(file.originalname).toLowerCase())) return cb(null, true);
  cb(new Error('Only jpg, jpeg, png, pdf, doc, docx files are allowed'));
}});

const candidateStorage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadsDir),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, 'candidate-' + uuidv4() + (['.jpg','.jpeg','.png','.webp'].includes(ext) ? ext : '.bin'));
  }
});
const candidateUpload = multer({ storage: candidateStorage, limits: { fileSize: 5 * 1024 * 1024, files: 1 }, fileFilter: (req, file, cb) => {
  const allowed = ['.jpg','.jpeg','.png','.webp'];
  if (allowed.includes(path.extname(file.originalname).toLowerCase())) return cb(null, true);
  cb(new Error('Candidate photo must be jpg, jpeg, png or webp'));
}});

function clean(str, max = 200) {
  if (typeof str !== 'string') return '';
  return str.trim().slice(0, max).replace(/[<>]/g, '');
}

app.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const full_name = clean(req.body.full_name, 120);
    const email = clean(req.body.email, 120).toLowerCase();
    const password = req.body.password || '';
    const phone = clean(req.body.phone, 30);
    const polling_station_code = clean(req.body.polling_station_code || req.body.polling_station, 30);
    const organization = clean(req.body.organization, 120);
    if (!full_name || !email || !password || !polling_station_code) return res.status(400).json({ error: 'Full name, email, password and polling station are required' });
    if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Invalid email format' });
    const location = findLocation(polling_station_code);
    if (!location) return res.status(400).json({ error: 'Polling station code was not found in the location database' });
    const db = load();
    if (db.agents.some(a => a.email === email)) { logSecurity('register_duplicate', { email }, req.ip); return res.status(400).json({ error: 'An agent with this email already exists' }); }
    const passwordHash = await bcrypt.hash(password, 12);
    const id = uuidv4();
    db.agents.push({ id, full_name, email, password_hash: passwordHash, phone: phone || null, polling_station_code: location.polling_station_code, constituency: location.constituency_name, county: location.county_name, organization: organization || 'Women in Tech (WIT)', created_at: new Date().toISOString(), last_login: null, status: 'active' });
    await save(db);
    logSecurity('register_success', { agent_id: id, polling_station_code: location.polling_station_code }, req.ip);
    appendAudit('agent_register', { agent_id: id, polling_station_code: location.polling_station_code });
    res.json({ success: true, message: 'Agent registered successfully. Location details were filled automatically.', location: { polling_station_code: location.polling_station_code, polling_station_name: location.polling_station_name, constituency: location.constituency_name, county: location.county_name } });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Registration failed' }); }
});

app.get('/api/locations/station/:code', (req, res) => {
  const location = findLocation(req.params.code);
  if (!location) return res.status(404).json({ error: 'Polling station not found' });
  res.json(location);
});

app.get('/api/locations/search', (req, res) => {
  const q = clean(req.query.q, 120);
  res.json(searchLocations(q, Math.min(Number(req.query.limit || 30), 100)));
});

app.get('/api/locations/stats', (req, res) => res.json(locationCounts()));

app.get('/api/candidates', (req, res) => {
  const db = load();
  res.json((db.candidates || []).filter(c => c.active !== false));
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const email = clean(req.body.email, 120).toLowerCase();
    const password = req.body.password || '';
    if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
    const db = load();
    const agent = db.agents.find(a => a.email === email && a.status === 'active');
    if (!agent) { logSecurity('login_failed', { email }, req.ip); return res.status(401).json({ error: 'Invalid email or password' }); }
    const match = await bcrypt.compare(password, agent.password_hash);
    if (!match) { logSecurity('login_failed', { email }, req.ip); return res.status(401).json({ error: 'Invalid email or password' }); }
    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ error: 'Session error' });
      req.session.agentId = agent.id; req.session.agentName = agent.full_name; req.session.agentEmail = agent.email;
      agent.last_login = new Date().toISOString(); save(db);
      logSecurity('login_success', { agent_id: agent.id }, req.ip);
      res.json({ success: true, agent: { id: agent.id, full_name: agent.full_name, email: agent.email } });
    });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Login failed' }); }
});

app.post('/api/auth/logout', (req, res) => {
  const agentId = req.session?.agentId;
  req.session.destroy(() => { if (agentId) logSecurity('logout', { agent_id: agentId }, req.ip); res.clearCookie('pp.sid'); res.json({ success: true }); });
});

app.get('/api/auth/me', (req, res) => {
  if (!req.session || !req.session.agentId) return res.json({ authenticated: false });
  res.json({ authenticated: true, agent: { id: req.session.agentId, full_name: req.session.agentName, email: req.session.agentEmail } });
});

app.post('/api/submissions', requireAuth, uploadLimiter, upload.single('form34a'), async (req, res) => {
  try {
    const station_code = clean(req.body.station_code, 30);
    const notes = clean(req.body.notes, 500);
    if (!station_code) return res.status(400).json({ error: 'Polling station code is required' });
    const location = findLocation(station_code);
    if (!location) return res.status(400).json({ error: 'Polling station code was not found in the location database' });
    const db = load();
    const candidateList = (db.candidates || []).filter(c => c.active !== false);
    let votes = {};
    try { votes = typeof req.body.votes_json === 'string' ? JSON.parse(req.body.votes_json) : (req.body.votes || {}); } catch (_) { return res.status(400).json({ error: 'Invalid candidate vote data' }); }
    let totalValid = 0;
    for (const c of candidateList) {
      const v = Math.max(0, parseInt(votes[c.id], 10) || 0);
      if (v > 5000) return res.status(400).json({ error: 'A candidate vote total exceeds the station limit' });
      votes[c.id] = v; totalValid += v;
    }
    const rejected = Math.max(0, parseInt(req.body.rejected_votes) || 0);
    if (totalValid > 5000) return res.status(400).json({ error: 'Total votes exceed reasonable station limit' });
    if (req.body.total_valid && parseInt(req.body.total_valid, 10) !== totalValid) return res.status(400).json({ error: 'Candidate votes do not match declared total valid votes' });
    const id = uuidv4();
    const imagePath = req.file ? '/uploads/' + req.file.filename : null;
    let fileHash = null;
    if (req.file) {
      fileHash = crypto.createHash('sha256').update(fs.readFileSync(req.file.path)).digest('hex');
      const dupStation = findDuplicateForStation(station_code, fileHash);
      if (dupStation) return res.status(409).json({ error: 'This Form 34A image was already submitted for this polling station', existing_id: dupStation.id });
      const dupGlobal = findByFileHash(fileHash);
      if (dupGlobal) return res.status(409).json({ error: 'This exact Form 34A image was already uploaded', existing_id: dupGlobal.id });
    }
    const legacy = { candidate_ruto: 0, candidate_odinga: 0, candidate_other: 0 };
    const names = candidateList.map(c => String(c.name || '').toLowerCase());
    for (const [idKey,v] of Object.entries(votes)) {
      const c = candidateList.find(x => x.id === idKey); if (!c) continue;
      const n = String(c.name || '').toLowerCase();
      if (n.includes('ruto')) legacy.candidate_ruto = v;
      else if (n.includes('odinga')) legacy.candidate_odinga = v;
      else legacy.candidate_other += v;
    }
    db.submissions.push({ id, agent_id: req.session.agentId, station_code: location.polling_station_code, station_name: location.polling_station_name, constituency: location.constituency_name, county: location.county_name, votes, ...legacy, rejected_votes: rejected, total_valid: totalValid, image_path: imagePath, file_hash: fileHash, notes: notes || null, status: 'intake', workflow_stage: 'intake', created_at: new Date().toISOString(), ip: req.ip });
    await save(db);
    logSecurity('submission_created', { submission_id: id, station_code, file_hash: fileHash }, req.ip);
    const auditEntry = appendAudit('submission', { submission_id: id, station_code, file_hash: fileHash, total_valid: totalValid, rejected_votes: rejected, agent_id: req.session.agentId });
    res.json({ success: true, submission_id: id, audit_seq: auditEntry.seq, audit_hash: auditEntry.hash, message: 'Form 34A submission received and placed in Intake.' });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Submission failed' }); }
});

app.get('/api/submissions', (req, res) => {
  try {
    const db = load();
    res.json((db.submissions || []).slice().sort((a, b) => (b.created_at || '').localeCompare(a.created_at || '')).slice(0, 300).map(s => ({ id: s.id, station_code: s.station_code, station_name: s.station_name, constituency: s.constituency, county: s.county, votes: s.votes || {}, candidate_ruto: s.candidate_ruto, candidate_odinga: s.candidate_odinga, candidate_other: s.candidate_other, rejected_votes: s.rejected_votes, total_valid: s.total_valid, has_file: !!s.image_path, status: s.status, workflow_stage: s.workflow_stage, created_at: s.created_at })));
  } catch (err) { res.status(500).json({ error: 'Failed to fetch submissions' }); }
});

app.get('/api/submissions/:id/download', downloadLimiter, (req, res) => {
  try {
    const db = load();
    const sub = (db.submissions || []).find(s => s.id === req.params.id);
    if (!sub || !sub.image_path) return res.status(404).json({ error: 'File not found' });
    const rel = String(sub.image_path).replace(/^\/+/, '');
    let filePath;
    const publicRoot = path.join(__dirname, 'public');
    if (rel.startsWith('samples/')) {
      filePath = path.join(publicRoot, rel);
      if (!filePath.startsWith(path.join(publicRoot, 'samples'))) {
        logSecurity('path_traversal_attempt', { id: req.params.id }, req.ip);
        return res.status(400).json({ error: 'Invalid path' });
      }
    } else if (rel.startsWith('uploads/')) {
      filePath = path.join(uploadsDir, path.basename(rel));
      if (!filePath.startsWith(uploadsDir)) {
        logSecurity('path_traversal_attempt', { id: req.params.id }, req.ip);
        return res.status(400).json({ error: 'Invalid path' });
      }
    } else {
      return res.status(400).json({ error: 'Invalid file path' });
    }
    if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'File missing on server' });
    logSecurity('file_download', { submission_id: sub.id }, req.ip);
    res.download(filePath, 'form34a-' + (sub.station_code || sub.id) + path.extname(filePath));
  } catch (err) { console.error(err); res.status(500).json({ error: 'Download failed' }); }
});

app.get('/api/tally', (req, res) => {
  try {
    const db = load();
    const valid = (db.submissions || []).filter(s => s.status === 'approved');
    const totals = {};
    for (const s of valid) for (const [candidateId,v] of Object.entries(s.votes || {})) totals[candidateId] = (totals[candidateId] || 0) + (Number(v) || 0);
    res.json({ stations_reported: valid.length, candidate_totals: totals, total_rejected: valid.reduce((x,r)=>x+(r.rejected_votes||0),0), total_valid_votes: valid.reduce((x,r)=>x+(r.total_valid||0),0), agents_count: (db.agents || []).length, candidates: (db.candidates || []).filter(c=>c.active!==false) });
  } catch (err) { res.status(500).json({ error: 'Failed to compute tally' }); }
});

app.post('/api/ocr', requireAuth, uploadLimiter, upload.single('form34a'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Upload a Form 34A image for OCR' });
    const result = await extractFromImage(req.file.path);
    logSecurity('ocr_attempt', { ok: result.ok, file: req.file.filename }, req.ip);
    res.json({ ok: result.ok, error: result.error || null, text: result.text || '', fields: result.fields || null, confidence: result.confidence || null, note: 'OCR output is advisory only.' });
  } catch (err) { console.error(err); res.status(500).json({ error: 'OCR failed' }); }
});

app.post('/api/admin/login', authLimiter, async (req, res) => {
  try {
    const username = clean(req.body.username, 80);
    const password = req.body.password || '';
    const totp = clean(req.body.totp, 10);
    const result = await validateAdmin(username, password, totp);
    if (!result.ok) { logSecurity('admin_login_failed', { username }, req.ip); return res.status(401).json({ error: result.error || 'Login failed', needs_totp: !!result.needs_totp }); }
    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ error: 'Session error' });
      req.session.adminId = result.admin.id; req.session.adminUser = result.admin.username;
      logSecurity('admin_login_success', { admin_id: result.admin.id }, req.ip);
      appendAudit('admin_login', { admin_id: result.admin.id });
      res.json({ success: true, admin: result.admin });
    });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Admin login failed' }); }
});

app.post('/api/admin/logout', (req, res) => {
  const id = req.session && req.session.adminId;
  req.session.destroy(() => { if (id) logSecurity('admin_logout', { admin_id: id }, req.ip); res.clearCookie('pp.sid'); res.json({ success: true }); });
});

app.get('/api/admin/me', (req, res) => {
  if (!req.session || !req.session.adminId) return res.json({ authenticated: false });
  res.json({ authenticated: true, admin: { id: req.session.adminId, username: req.session.adminUser } });
});

app.get('/api/admin/security', requireAdmin, (req, res) => { res.json(getAdminSecurityStatus(req.session.adminId)); });
app.post('/api/admin/totp/setup', requireAdmin, (req, res) => { const result = beginTotpSetup(req.session.adminId); if (!result.ok) return res.status(400).json(result); res.json(result); });
app.get('/api/admin/totp/qr', requireAdmin, async (req, res) => {
  try {
    const db = load();
    const admin = (db.admins || []).find((a) => a.id === req.session.adminId);
    const secret = admin && (admin.totp_pending_secret || (admin.totp_enabled && admin.totp_secret));
    if (!secret) return res.status(400).json({ error: 'Start Authenticator setup first' });
    const otpUrl = otpauthUrl(secret, admin.username);
    const qrApi = 'https://api.qrserver.com/v1/create-qr-code/?size=220x220&ecc=M&format=png&data=' + encodeURIComponent(otpUrl);
    const resp = await fetch(qrApi);
    if (!resp.ok) throw new Error('QR service error');
    const buf = Buffer.from(await resp.arrayBuffer());
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', 'no-store');
    res.send(buf);
  } catch (err) {
    console.error('QR generate failed', err.message);
    res.status(502).json({ error: 'Could not generate QR code. Use the manual key instead.' });
  }
});
app.post('/api/admin/totp/confirm', requireAdmin, (req, res) => {
  const code = clean(req.body.totp || req.body.code, 10);
  const result = confirmTotpSetup(req.session.adminId, code);
  if (!result.ok) return res.status(400).json(result);
  logSecurity('admin_totp_enabled', { admin_id: req.session.adminId }, req.ip);
  res.json(result);
});

app.get('/api/admin/candidates', requireAdmin, (req, res) => { res.json(load().candidates || []); });
app.post('/api/admin/candidates', requireAdmin, candidateUpload.single('photo'), async (req, res) => {
  try {
    const name = clean(req.body.name, 160); const party = clean(req.body.party, 160);
    if (!name) return res.status(400).json({ error: 'Candidate name is required' });
    const db = load(); const now = new Date().toISOString(); const id = uuidv4();
    db.candidates.push({ id, name, party: party || null, photo_path: req.file ? '/uploads/' + req.file.filename : null, active: true, created_at: now, updated_at: now });
    await save(db); logSecurity('admin_candidate_created',{candidate_id:id},req.ip); res.json({ success:true, candidate: db.candidates[db.candidates.length-1] });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Candidate creation failed' }); }
});
app.patch('/api/admin/candidates/:id', requireAdmin, async (req,res)=>{
  try { const db=load(); const c=(db.candidates||[]).find(x=>x.id===req.params.id); if(!c) return res.status(404).json({error:'Candidate not found'}); if(req.body.name!==undefined)c.name=clean(req.body.name,160); if(req.body.party!==undefined)c.party=clean(req.body.party,160)||null; if(req.body.active!==undefined)c.active=!!req.body.active; c.updated_at=new Date().toISOString(); await save(db); res.json({success:true,candidate:c}); }
  catch(e){res.status(500).json({error:'Candidate update failed'});}
});
app.delete('/api/admin/candidates/:id', requireAdmin, async (req,res)=>{
  try { const db=load(); const i=(db.candidates||[]).findIndex(x=>x.id===req.params.id); if(i<0)return res.status(404).json({error:'Candidate not found'}); db.candidates.splice(i,1); await save(db); res.json({success:true}); } catch(e){res.status(500).json({error:'Candidate deletion failed'});}
});

app.patch('/api/admin/submissions/:id/stage', requireAdmin, async (req,res)=>{
  const allowed=['intake','review','approval','approved','rejected'];
  const stage=clean(req.body.stage,20).toLowerCase(); if(!allowed.includes(stage)) return res.status(400).json({error:'Invalid workflow stage'});
  const db=load(); const s=(db.submissions||[]).find(x=>x.id===req.params.id); if(!s)return res.status(404).json({error:'Submission not found'});
  s.workflow_stage=stage; s.status=stage; await save(db); appendAudit('submission_stage_change',{submission_id:s.id,stage,admin_id:req.session.adminId}); res.json({success:true,stage});
});

app.get('/api/admin/submissions', requireAdmin, (req, res) => {
  try {
    const db = load();
    const rows = (db.submissions || []).slice().sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
    res.json(rows.map(s => ({
      id: s.id, station_code: s.station_code, station_name: s.station_name, constituency: s.constituency, county: s.county,
      candidate_ruto: s.candidate_ruto, candidate_odinga: s.candidate_odinga, candidate_other: s.candidate_other,
      rejected_votes: s.rejected_votes, total_valid: s.total_valid, has_file: !!s.image_path, image_path: s.image_path,
      file_hash: s.file_hash, status: s.status, workflow_stage: s.workflow_stage, votes: s.votes || {}, notes: s.notes, is_demo: !!s.is_demo, created_at: s.created_at
    })));
  } catch (err) { res.status(500).json({ error: 'Failed to list submissions' }); }
});

app.delete('/api/admin/submissions/:id', requireAdmin, (req, res) => {
  try {
    const db = load();
    const id = req.params.id;
    const idx = (db.submissions || []).findIndex(s => s.id === id);
    if (idx === -1) return res.status(404).json({ error: 'Submission not found' });
    const removed = db.submissions[idx];
    db.submissions.splice(idx, 1);
    save(db);
    logSecurity('admin_delete_submission', { submission_id: id, station_code: removed.station_code }, req.ip);
    appendAudit('submission_deleted', { submission_id: id, station_code: removed.station_code, admin_id: req.session.adminId });
    res.json({ success: true, message: 'Submission deleted', id });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Delete failed' }); }
});

app.get('/api/admin/dashboard', requireAdmin, (req, res) => {
  try {
    const db = load();
    res.json({ agents: (db.agents || []).length, submissions: (db.submissions || []).length, security_events: (db.security_log || []).length, storage: storageMode(), location_counts: locationCounts(), candidates: (db.candidates || []).filter(c=>c.active!==false), agents_list: (db.agents || []).slice(-100).map(a => ({ full_name: a.full_name, email: a.email, county: a.county, created_at: a.created_at })).reverse(), recent_submissions: (db.submissions || []).slice(-100).reverse().map(s => ({ station_code: s.station_code, total_valid: s.total_valid, file_hash: s.file_hash, status: s.status, created_at: s.created_at })), security_log: (db.security_log || []).slice(-100).reverse() });
  } catch (err) { res.status(500).json({ error: 'Dashboard failed' }); }
});

app.get('/api/audit/status', (req, res) => { try { res.json(getStatus()); } catch (err) { res.status(500).json({ error: 'Audit status failed' }); } });
app.get('/api/audit/verify', (req, res) => { try { res.json(verifyChain()); } catch (err) { res.status(500).json({ error: 'Audit verify failed' }); } });
app.get('/api/audit/recent', (req, res) => { try { res.json({ entries: listRecent(req.query.limit || 50) }); } catch (err) { res.status(500).json({ error: 'Audit list failed' }); } });
app.get('/api/system', (req, res) => { let audit = null; try { audit = getStatus(); } catch (e) { audit = { error: 'unavailable' }; } res.json({ storage: storageMode(), ocr: process.env.OCR_PROVIDER || 'tesseract (optional)', audit, location_counts: locationCounts(), note: 'MySQL is the primary application database. Location data is seeded from the supplied 2022 polling-station PDF.' }); });

app.get('/admin', (req, res) => { res.sendFile(path.join(__dirname, 'public', 'admin.html')); });
app.get('/admin.html', (req, res) => { res.redirect(301, '/admin'); });
app.get('/', (req, res) => { res.sendFile(path.join(__dirname, 'public', 'index.html')); });
app.get('*', (req, res) => { if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Not found' }); res.sendFile(path.join(__dirname, 'public', 'index.html')); });

app.use((err, req, res, next) => {
  if (err.message && err.message.includes('Only')) return res.status(400).json({ error: err.message });
  if (err instanceof multer.MulterError) return res.status(400).json({ error: err.message });
  console.error(err);
  res.status(500).json({ error: 'Server error' });
});

module.exports = app;

if (!isServerless) {
  initDatabase().then(() => ensureAdmin()).then(() => {
    try { seedDemoSubmissions(); } catch (e) { console.error(e.message); }
    app.listen(PORT, () => {
      console.log('Women in Tech (WIT) platform running at http://localhost:' + PORT);
      console.log('MySQL storage enabled.');
      console.log('Admin console: http://localhost:' + PORT + '/admin');
    });
  }).catch((err) => { console.error('Admin bootstrap failed', err); process.exit(1); });
} else {
  ensureAdmin().then(() => { try { seedDemoSubmissions(); } catch (e) { console.error(e.message); } }).catch((err) => console.error('Admin bootstrap failed', err));
}
