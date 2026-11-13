package x;
import javax.servlet.http.*;
import java.util.UUID;
public class Tokens {
  public void login(HttpServletRequest req, HttpServletResponse resp) {
    String sid = UUID.randomUUID() + "-" + System.currentTimeMillis();
    resp.addCookie(new Cookie("SESSIONID", sid));
    resp.addCookie(new Cookie("lastVisit", String.valueOf(System.currentTimeMillis())));
    long tokenExpiry = System.currentTimeMillis() + 3600_000;
    req.getSession().setAttribute("exp", tokenExpiry);
  }
}
