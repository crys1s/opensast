# The same check, done safely: only what the signature covers is read
from lxml import etree
from signxml import XMLVerifier

NS = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion"}


def user_from_response(xml: bytes, idp_cert: str) -> str:
    root = etree.fromstring(xml)
    signed = XMLVerifier().verify(root, x509_cert=idp_cert).signed_xml
    return signed.find(".//saml:Subject/saml:NameID", NS).text
