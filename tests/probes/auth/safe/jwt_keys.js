// The same code, done safely: nothing here may be reported
const jwt = require('jsonwebtoken');
const jwksClient = require('jwks-rsa');

const KEYS = { 'k-2026-01': process.env.KEY_2026_01, 'k-2026-02': process.env.KEY_2026_02 };
const JWKS_URI = 'https://login.example.com/.well-known/jwks.json';

function keyFor(token) {
  const { kid } = jwt.decode(token, { complete: true }).header;
  return KEYS[kid];
}

function remoteKeys() {
  return jwksClient({ jwksUri: JWKS_URI });
}

function checkRedirect(client, redirectUri) {
  return client.redirectUris.includes(redirectUri) && redirectUri.startsWith('/') === false;
}

module.exports = { keyFor, remoteKeys, checkRedirect };
