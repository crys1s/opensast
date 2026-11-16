// samlify / node-saml service provider and a hand-rolled xml-crypto check (expect: lines must be reported)
const saml = require('samlify');
const { SignedXml } = require('xml-crypto');
const { DOMParser } = require('@xmldom/xmldom');

const sp = saml.ServiceProvider({
  wantAuthnResponseSigned: false,                           // expect: SAST-SAML-001
  wantLogoutRequestSigned: false,                           // expect: SAST-SAML-002
  signatureAlgorithm: 'http://www.w3.org/2000/09/xmldsig#rsa-sha1', // expect: SAST-SAML-003
});

function userFromResponse(xml, idpCert) {
  const doc = new DOMParser().parseFromString(xml);
  const signature = doc.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature')[0];
  const sig = new SignedXml({ publicCert: idpCert });
  sig.loadSignature(signature);
  if (!sig.checkSignature(xml)) throw new Error('bad signature');
  return doc.getElementsByTagName('saml:NameID')[0].textContent; // expect: SAST-SAML-004
}

module.exports = { sp, userFromResponse };
