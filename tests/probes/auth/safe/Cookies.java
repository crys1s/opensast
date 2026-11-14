import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;

// The same servlet code, done safely: nothing here may be reported
public class Cookies {
    void login(HttpServletResponse response, String id) {
        Cookie session = new Cookie("SESSIONID", id);
        session.setHttpOnly(true);
        session.setSecure(true);
        response.addCookie(session);
    }

    void saml(org.opensaml.Config config) {
        config.setWantAssertionsSigned(true);
    }
}
