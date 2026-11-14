// node-saml / passport-saml (expect: lines must be reported)
const { Strategy } = require('passport-saml');
module.exports = new Strategy({
  wantAssertionsSigned: false,                              // expect: SAST-SAML-001
  acceptedClockSkewMs: -1,                                  // expect: SAST-SAML-002
  validateInResponseTo: false,                              // expect: SAST-SAML-002
}, (profile, done) => done(null, profile));
