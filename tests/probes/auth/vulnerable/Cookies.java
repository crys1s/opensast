import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;

// Servlet cookies and SAML (expect: lines must be reported)
public class Cookies {
    void login(HttpServletResponse response, String id) {
        Cookie session = new Cookie("SESSIONID", id);       // expect: SAST-CONF-007
        response.addCookie(session);                        // expect: SAST-CONF-004
    }

    void saml(org.opensaml.Config config) {
        config.setWantAssertionsSigned(false);              // expect: SAST-SAML-001
    }
}
