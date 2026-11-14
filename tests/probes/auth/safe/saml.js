// The same node-saml strategy, done safely: nothing here may be reported
const { Strategy } = require('passport-saml');
module.exports = new Strategy({
  wantAssertionsSigned: true,
  acceptedClockSkewMs: 5000,
  validateInResponseTo: 'always',
}, (profile, done) => done(null, profile));
