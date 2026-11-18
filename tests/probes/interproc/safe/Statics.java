package chain;
import javax.servlet.http.*;
public class Statics extends HttpServlet {
  protected void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {
    String c = r.getParameter("c");
    Holder.cmd = "ls";
    Holder.save("date");
    new Runner().direct(); new Runner().viaGetter();
  }
}
