import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;
import javax.servlet.http.*;

class Checks extends HttpServlet {
    private static final Set<String> KINDS = new HashSet<>();
    private static final Pattern NAME = Pattern.compile("[a-z0-9_]+");

    static boolean allowed(String s) { return KINDS.contains(s); }
    static void require(String s) { if (!NAME.matcher(s).find()) throw new IllegalArgumentException(s); }

    protected void doPost(HttpServletRequest r, HttpServletResponse s) { KINDS.add(r.getParameter("kind")); }

    protected void doGet(HttpServletRequest r, HttpServletResponse s) throws java.io.IOException {
        String kind = r.getParameter("kind");
        if (!allowed(kind)) return;
        Runtime.getRuntime().exec("report " + kind);     // expect: SAST-CMDI-001
        String name = r.getParameter("name");
        require(name);
        Runtime.getRuntime().exec("report " + name);     // expect: SAST-CMDI-001
    }
}
