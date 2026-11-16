# The same ruby-saml settings, done safely: nothing here may be reported
def saml_settings
  settings = OneLogin::RubySaml::Settings.new
  settings.idp_sso_service_url = "https://idp.example.com/sso"
  settings.idp_cert = File.read(Rails.root.join("config", "idp.pem"))
  settings.idp_cert_fingerprint_algorithm = XMLSecurity::Document::SHA256
  settings.allowed_clock_drift = 60
  settings
end
