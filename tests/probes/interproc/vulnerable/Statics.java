package chain;
import javax.servlet.http.*;
public class Statics extends HttpServlet {
  protected void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {
    Holder.cmd = r.getParameter("c");
    Holder.save(r.getParameter("d"));
    new Runner().direct(); new Runner().viaGetter();
  }
}
