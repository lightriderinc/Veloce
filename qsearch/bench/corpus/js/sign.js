const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const dsaScore = 3; // dsa here means data structures and algorithms

function keys() {
  const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ecPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { rsaPair, ecPair };
}

function token(payload, key) {
  return jwt.sign(payload, key, { algorithm: 'ES256' });
}

function etag(body) {
  return crypto.createHash('md5').update(body).digest('hex');
}

function exchange() {
  const ecdh = crypto.createECDH('secp521r1');
  return ecdh.generateKeys();
}

module.exports = { keys, token, etag, exchange, dsaScore };
