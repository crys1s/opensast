# signxml: the assertion read from the parsed document after verify() (expect: lines must be reported)
from lxml import etree
from signxml import XMLVerifier

NS = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion"}


def user_from_response(xml: bytes, idp_cert: str) -> str:
    root = etree.fromstring(xml)
    XMLVerifier().verify(root, x509_cert=idp_cert)
    return root.find(".//saml:Assertion/saml:Subject/saml:NameID", NS).text  # expect: SAST-SAML-004
