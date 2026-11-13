package x;
import javax.servlet.http.*;
public class Tokens {
  public void login(HttpServletRequest req, HttpServletResponse resp) {
    String sid = Long.toHexString(System.currentTimeMillis());
    resp.addCookie(new Cookie("SESSIONID", sid));                       // expect: SAST-SESS-001
    String resetToken = String.valueOf(System.nanoTime());              // expect: SAST-SESS-001
    req.getSession().setAttribute("reset", resetToken);
  }
}
