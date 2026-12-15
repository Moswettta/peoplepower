const { load } = require('../database');

function getCurrentAgent(req) {
  if (!req.session || !req.session.agentId) return null;
  const db = load();
  return (db.agents || []).find(a => a.id === req.session.agentId && a.status === 'active') || null;
}

function requireAuth(req, res, next) {
  const agent = getCurrentAgent(req);
  if (agent) {
    req.agent = agent;
    return next();
  }
  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ error: 'Authentication required. Please log in.' });
  }
  return res.redirect('/?login=1');
}

function requireRole(...roles) {
  return (req, res, next) => {
    const agent = req.agent || getCurrentAgent(req);
    if (!agent) return res.status(401).json({ error: 'Authentication required. Please log in.' });
    if (!roles.includes(agent.role || 'intake')) {
      return res.status(403).json({ error: 'You do not have permission to perform this action.' });
    }
    req.agent = agent;
    next();
  };
}

function requireAuthOptional(req, res, next) {
  next();
}

module.exports = { requireAuth, requireRole, requireAuthOptional, getCurrentAgent };
