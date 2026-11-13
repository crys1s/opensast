package x;
import java.util.*;
import javax.servlet.http.*;
public class Sizes extends HttpServlet {
  public void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
    int n = Integer.parseInt(req.getParameter("n"));
    String name = req.getParameter("name");
    List<String> copy = new ArrayList<String>(Arrays.asList(name.split(",")));
    for (int i = 0; i < name.length(); i++) {
      copy.add("x");
    }
    if (n > 0 && n <= 100) {
      List<String> items = new ArrayList<String>(n);
      Thread.sleep(n);
      for (int i = 0; i < n; i++) {
        items.add("x");
      }
    }
  }
}
