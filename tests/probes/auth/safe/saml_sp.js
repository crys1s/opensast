// The same service provider, done safely: nothing here may be reported
const saml = require('samlify');
const { SignedXml } = require('xml-crypto');
const { DOMParser } = require('@xmldom/xmldom');

const sp = saml.ServiceProvider({
  wantAuthnResponseSigned: true,
  wantLogoutRequestSigned: true,
  signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
});

function userFromResponse(xml, idpCert) {
  const doc = new DOMParser().parseFromString(xml);
  const signature = doc.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature')[0];
  const sig = new SignedXml({ publicCert: idpCert });
  sig.loadSignature(signature);
  if (!sig.checkSignature(xml)) throw new Error('bad signature');
  const signed = new DOMParser().parseFromString(sig.getSignedReferences()[0]);
  return signed.getElementsByTagName('saml:NameID')[0].textContent;
}

module.exports = { sp, userFromResponse };
