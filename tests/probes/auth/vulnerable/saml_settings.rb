# ruby-saml settings (expect: lines must be reported)
def saml_settings
  settings = OneLogin::RubySaml::Settings.new
  settings.idp_sso_service_url = "https://idp.example.com/sso"
  settings.idp_cert_fingerprint = "9E:65:2E:03:06:8D:80:F2:86:C7:6C:77:A1:D9:14:97:0A:4D:F4:4D" # expect: SAST-SAML-003
  settings.idp_cert_fingerprint_algorithm = XMLSecurity::Document::SHA1   # expect: SAST-SAML-003
  settings.allowed_clock_drift = 3600                                    # expect: SAST-SAML-002
  settings
end
