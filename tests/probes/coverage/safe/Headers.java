package x;
import javax.servlet.*;
import javax.servlet.http.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;

public class Headers implements Filter {
  private String baseUrl = System.getenv("PUBLIC_URL");

  void configure(HttpSecurity http) throws Exception {
    http.headers().frameOptions().sameOrigin();
  }

  void tomcat(org.apache.catalina.connector.Connector connector) {
    connector.setAllowTrace(false);
  }

  String forgot(HttpServletRequest req, String token) {
    String resetUrl = baseUrl + "/reset?t=" + token;
    return resetUrl;
  }

  public void doFilter(ServletRequest r, ServletResponse s, FilterChain chain) throws java.io.IOException, ServletException {
    HttpServletRequest req = (HttpServletRequest) r;
    String path = req.getServletPath();
    if (path.startsWith("/admin") && req.getSession().getAttribute("admin") == null) {
      ((HttpServletResponse) s).sendError(403);
      return;
    }
    chain.doFilter(r, s);
  }
}
