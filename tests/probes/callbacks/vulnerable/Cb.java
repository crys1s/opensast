import javax.servlet.http.*;
import java.util.function.Consumer;

public class Cb extends HttpServlet {
    static void each(String v, Consumer<String> f) { f.accept(v); }

    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws java.io.IOException {
        String c = req.getParameter("c");
        each(c, x -> {
            try {
                Runtime.getRuntime().exec(x);   // expect: SAST-CMDI-001
            } catch (java.io.IOException e) { }
        });
    }
}
