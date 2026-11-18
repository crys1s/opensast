package chain;
import javax.servlet.http.*;
public class Entry extends HttpServlet {
  protected void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {
    new C1().f(r.getParameter("cmd"));
    Runtime.getRuntime().exec(new Rec().a(r.getParameter("cmd"), 3));  // expect: SAST-CMDI-001
  }
}
