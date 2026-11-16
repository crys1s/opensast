// JWT header fields and OAuth redirect checks (expect: lines must be reported)
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const jwksClient = require('jwks-rsa');

function keyFor(token) {
  const { kid } = jwt.decode(token, { complete: true }).header;
  return fs.readFileSync(path.join(__dirname, 'keys', kid));    // expect: SAST-JWT-006
}

function remoteKeys(token) {
  const decoded = jwt.decode(token, { complete: true });
  return jwksClient({ jwksUri: decoded.header.jku });            // expect: SAST-JWT-006
}

function checkRedirect(client, redirectUri) {
  return redirectUri.startsWith(client.registeredRedirect);      // expect: SAST-OAUTH-002
}

module.exports = { keyFor, remoteKeys, checkRedirect };
