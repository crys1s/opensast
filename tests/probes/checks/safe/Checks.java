import java.util.Set;
import java.util.regex.Pattern;
import javax.servlet.http.*;

class Checks extends HttpServlet {
    private static final Set<String> KINDS = Set.of("day", "week");
    private static final Pattern NAME = Pattern.compile("[a-z0-9_]+");

    static boolean allowed(String s) { return KINDS.contains(s); }
    static void require(String s) { if (!NAME.matcher(s).matches()) throw new IllegalArgumentException(s); }

    protected void doGet(HttpServletRequest r, HttpServletResponse s) throws java.io.IOException {
        String kind = r.getParameter("kind");
        if (!allowed(kind)) return;
        Runtime.getRuntime().exec("report " + kind);
        String name = r.getParameter("name");
        require(name);
        Runtime.getRuntime().exec("report " + name);
    }
}
