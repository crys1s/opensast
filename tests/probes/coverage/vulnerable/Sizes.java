package x;
import java.util.*;
import javax.servlet.http.*;
public class Sizes extends HttpServlet {
  public void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
    int n = Integer.parseInt(req.getParameter("n"));
    List<String> items = new ArrayList<String>(n);                  // expect: SAST-ALLOC-001
    Thread.sleep(n);                                                // expect: SAST-DOS-001
    for (int i = 0; i < n; i++) {                                   // expect: SAST-DOS-001
      items.add("x");
    }
  }
}
