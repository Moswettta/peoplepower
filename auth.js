function requireAuth(req, res, next) {
  if (req.session && req.session.agentId) {
    return next();
  }
  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ error: 'Authentication required. Please log in.' });
  }
  return res.redirect('/?login=1');
}

function requireAuthOptional(req, res, next) {
  next();
}

module.exports = { requireAuth, requireAuthOptional };
