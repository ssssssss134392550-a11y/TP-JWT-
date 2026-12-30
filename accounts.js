// Fixed classroom fixtures. Use only the supplied fictional passwords.
const { randomBytes, scryptSync, timingSafeEqual } = require('node:crypto');
function hash(password, salt) {
  return scryptSync(password, salt, 32, { N: 32768, r: 8, p: 3, maxmem: 67108864 });
}
function fixture(username, role, password) {
  const salt = randomBytes(16);
  return { username, role, salt, digest: hash(password, salt) };
}
const accounts = [
  fixture('sam', 'student', 'Learn-42'),
  fixture('mina', 'teacher', 'Teach-73')
];
function passwordMatches(password, account) {
  return timingSafeEqual(hash(password, account.salt), account.digest);
}
module.exports = { accounts, passwordMatches };
