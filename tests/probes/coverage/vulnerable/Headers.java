package x;
import javax.servlet.*;
import javax.servlet.http.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;

public class Headers implements Filter {
  void configure(HttpSecurity http) throws Exception {
    http.headers().frameOptions().disable();                                  // expect: SAST-HDR-001
  }

  void legacy(HttpSecurity http) throws Exception {
    http.headers(h -> h.disable());                                           // expect: SAST-HDR-002
  }

  void tomcat(org.apache.catalina.connector.Connector connector) {
    connector.setAllowTrace(true);                                            // expect: SAST-HDR-003
  }

  String forgot(HttpServletRequest req, String token) {
    String resetUrl = "https://" + req.getHeader("Host") + "/reset?t=" + token;  // expect: SAST-RESET-001
    return resetUrl;
  }

  public void doFilter(ServletRequest r, ServletResponse s, FilterChain chain) throws java.io.IOException, ServletException {
    HttpServletRequest req = (HttpServletRequest) r;
    if (req.getRequestURI().startsWith("/admin") && req.getSession().getAttribute("admin") == null) {  // expect: SAST-AUTHZ-004
      ((HttpServletResponse) s).sendError(403);
      return;
    }
    chain.doFilter(r, s);
  }
}
