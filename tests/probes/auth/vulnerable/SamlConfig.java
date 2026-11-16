// Spring Security SAML (expect: lines must be reported)
import org.springframework.security.saml2.provider.service.authentication.OpenSaml4AuthenticationProvider;
import org.springframework.security.saml2.core.Saml2ResponseValidatorResult;

class SamlConfig {
    OpenSaml4AuthenticationProvider provider() {
        OpenSaml4AuthenticationProvider p = new OpenSaml4AuthenticationProvider();
        p.setAssertionValidator(token -> Saml2ResponseValidatorResult.success()); // expect: SAST-SAML-001
        return p;
    }

    void legacy(org.springframework.security.saml.metadata.ExtendedMetadata md) {
        md.setRequireLogoutRequestSigned(false);              // expect: SAST-SAML-002
    }
}
