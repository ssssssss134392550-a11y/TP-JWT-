const jwt = require('jsonwebtoken');
const signingKey = require('node:crypto').randomBytes(32);
const issuer = 'classroom';
const audience = 'course-api';
function issueToken(user) {
  return jwt.sign({ role: user.role }, signingKey, {
    subject: user.username, issuer, audience, algorithm: 'HS256', expiresIn: '60s'
  });
}
function readToken(req) {
  const match = /^Bearer (\S+)$/i.exec(req.get('Authorization') || '');
  if (!match) return null;
  try {
    const claims = jwt.verify(match[1], signingKey, {
      algorithms: ['HS256'], issuer, audience
    });
    if (typeof claims.exp !== 'number' || typeof claims.sub !== 'string'
        || !claims.sub || !['student', 'teacher'].includes(claims.role))
      return null;
    return { username: claims.sub, role: claims.role };
  } catch {
    return null;
  }
}
module.exports = { issueToken, readToken };
