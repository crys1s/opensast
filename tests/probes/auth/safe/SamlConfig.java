// The same Spring Security SAML setup, done safely: nothing here may be reported
import org.springframework.security.saml2.provider.service.authentication.OpenSaml4AuthenticationProvider;

class SamlConfig {
    OpenSaml4AuthenticationProvider provider() {
        OpenSaml4AuthenticationProvider p = new OpenSaml4AuthenticationProvider();
        p.setAssertionValidator(OpenSaml4AuthenticationProvider.createDefaultAssertionValidator());
        return p;
    }

    void legacy(org.springframework.security.saml.metadata.ExtendedMetadata md) {
        md.setRequireLogoutRequestSigned(true);
    }
}
