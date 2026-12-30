const express = require('express');
const session = require('express-session');
const { randomBytes } = require('node:crypto');
const { accounts, passwordMatches } = require('./accounts');
const { issueToken, readToken } = require('./tokens');
const app = express();
const secret = randomBytes(32).toString('hex');
app.use(express.json({ limit: '2kb' }));
app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (req.method === 'POST' && req.get('origin') !== 'http://127.0.0.1:3000')
    return res.sendStatus(403);
  next();
});
app.get('/', (req, res) => res.sendFile(__dirname + '/portal.html'));

// 1. Authenticate a username and password. Return a safe user or null.
function authenticate(username, password) {
    if (!username || !password || typeof username !== 'string' || typeof password !== 'string')
    return null;
  const account = accounts.find(a => a.username === username);
  if (!account) return null;
  if (!passwordMatches(password, account)) return null;
  return { username: account.username, role: account.role };
}

// 2. Register Express sessions before the session routes.
// TODO 2. Add app.use here.
app.use('/session', session({
  name: 'lab.sid', secret,
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', maxAge: 10 * 60 * 1000 }
}));

// 3. Create a session only after checking the credentials.
app.post('/session/login', (req, res, next) => {
  // TODO 3. Replace this placeholder.
    const user = authenticate(req.body?.username, req.body?.password);
  if (!user) return res.sendStatus(401);
  req.session.regenerate(err => {
    if (err) return next(err);
    req.session.user = user;
    res.json(user);
  });
});

// 4. Authenticate later requests.
function requireSession(req, res, next) {
    if (!req.session.user) return res.sendStatus(401);
  req.user = req.session.user;
  next();
  // TODO 4. Replace this placeholder.
  
}

// 5. Authorize teachers only.
function teacherOnly(req, res, next) {
  // TODO 5. Replace this placeholder.
    if (req.user.role !== 'teacher') return res.sendStatus(403);
  next();
  
}

function profile(req, res) { res.json(req.user); }
function grades(req, res) { res.json({ message: 'Teacher dashboard' }); }
app.get('/session/me', requireSession, profile);
app.get('/session/grades', requireSession, teacherOnly, grades);

// 6. End the session.
app.post('/session/logout', (req, res, next) => {
  // TODO 6. Replace this placeholder.
    req.session.destroy(err => {
    if (err) return next(err);
    res.clearCookie('lab.sid').sendStatus(204);
  });
  
});

// 7. Reuse authentication with JWTs. Keep the two methods independent.
app.post('/jwt/login', (req, res) => {
  // TODO 7. Replace this placeholder.
  return res.sendStatus(401);
});
function requireJWT(req, res, next) {
  // TODO 7b. Verify the token and pass the user to the next function.
  return res.sendStatus(401);
}
app.get('/jwt/me', requireJWT, profile);
app.get('/jwt/grades', requireJWT, teacherOnly, grades);

app.listen(3000, '127.0.0.1', () => console.log('Open http://127.0.0.1:3000'));
