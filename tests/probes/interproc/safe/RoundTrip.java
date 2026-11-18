package chain;
import javax.servlet.http.*; import java.io.*;
public class RoundTrip extends HttpServlet {
  protected void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {
    String c = r.getParameter("c");
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    ObjectOutput out = new ObjectOutputStream(bytes);
    out.writeObject("ls");
    new Unpack().run(bytes.toByteArray());
  }
}
