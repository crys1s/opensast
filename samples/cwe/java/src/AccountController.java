// Deliberately vulnerable Spring/Servlet code: one example per CWE on the Mend list for Java.
package demo;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.sql.*;
import java.util.Random;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.naming.InitialContext;
import javax.servlet.http.*;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.*;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.*;

@RestController
public class AccountController {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(AccountController.class);
    private static final String DB_PASSWORD = "Sup3rS3cret!";                     // CWE-798

    @GetMapping("/file")
    public String file(@RequestParam String name) throws IOException {
        return new String(Files.readAllBytes(Paths.get("/data/" + name)));      // CWE-22 / CWE-73
    }

    @GetMapping("/ping")
    public void ping(@RequestParam String host) throws IOException {
        Runtime.getRuntime().exec("ping -c1 " + host);                          // CWE-78
    }

    @GetMapping("/user")
    public void user(HttpServletRequest request, HttpServletResponse response, Connection conn) throws Exception {
        String id = request.getParameter("id");
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM users WHERE id = '" + id + "'");         // CWE-89
        response.getWriter().println("<p>" + id + "</p>");                      // CWE-79
        response.setHeader("X-User", id);                                       // CWE-113
        log.info("user lookup " + id);                                          // CWE-117
        String.format(id, 1);                                                   // CWE-134
        response.sendRedirect(request.getParameter("next"));                    // CWE-601
        new URL(request.getParameter("url")).openStream();                      // CWE-918
        new Socket(request.getParameter("host"), 25);                           // CWE-941 / CWE-319
        request.getSession().setAttribute("role", request.getParameter("role")); // CWE-501
        String price = request.getParameter("price");                           // CWE-472
        System.setProperty("app.mode", request.getParameter("mode"));           // CWE-15
        Class.forName(request.getParameter("type"));                            // CWE-470
        new InitialContext().lookup(request.getParameter("jndi"));              // CWE-74
        new SpelExpressionParser().parseExpression(request.getParameter("expr")); // CWE-917 / CWE-94
        Thread.sleep(Long.parseLong(request.getParameter("delay")));            // CWE-400
        String password = request.getParameter("password");                     // CWE-244
        log.debug("password=" + password);                                      // CWE-532
    }

    @PostMapping("/ldap")
    public void ldap(@RequestParam String uid, javax.naming.directory.DirContext ctx) throws Exception {
        ctx.search("dc=example,dc=com", "(uid=" + uid + ")", null);             // CWE-90
    }

    @PostMapping("/xpath")
    public Object xpath(@RequestParam String name) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        return xpath.evaluate("//user[@name='" + name + "']", null);            // CWE-643
    }

    @PostMapping("/upload")
    public void upload(@RequestParam("file") org.springframework.web.multipart.MultipartFile file) throws Exception {
        file.transferTo(new File("/uploads/" + file.getOriginalFilename()));    // CWE-434
    }

    @PostMapping("/import")
    public Object load(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory.newInstance();                                   // CWE-611
        return new ObjectInputStream(request.getInputStream()).readObject();    // CWE-502
    }

    @PostMapping("/profile")
    public void profile(@RequestBody Profile profile) { }                      // CWE-20

    public void crypto(String token, String signature, String expected) throws Exception {
        MessageDigest.getInstance("MD5");                                       // CWE-328
        Cipher.getInstance("DES/CBC/PKCS5Padding");                             // CWE-327
        Cipher.getInstance("RSA/ECB/PKCS1Padding");                             // CWE-780
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);                                                   // CWE-326
        KeyGenerator kg = KeyGenerator.getInstance("AES");                      // CWE-325
        new Random(42L);                                                        // CWE-335 / CWE-338
        new IvParameterSpec(new byte[16]);                                      // CWE-1204
        new PBEKeySpec("pw".toCharArray(), new byte[8], 1000, 256);             // CWE-916
        if (signature.equals(expected)) { }                                     // CWE-208
        String sessionToken = Long.toString(new Random().nextLong());           // CWE-338
        com.auth0.jwt.JWT.decode(token);                                        // CWE-347
        HttpsURLConnection.setDefaultHostnameVerifier(NoopHostnameVerifier.INSTANCE); // CWE-297
        new java.net.URL("http://api.example.org/v1").openConnection();
        Thread.currentThread().stop();                                          // CWE-676
    }

    void cookies(HttpServletResponse response) {
        Cookie c = new Cookie("session", "abc");
        c.setHttpOnly(false);                                                   // CWE-1004
        response.addCookie(c);
    }

    void errors(HttpServletResponse response) throws IOException {
        try {
            throw new IOException("boom");
        } catch (IOException e) {
            e.printStackTrace();                                                // CWE-209
            response.getWriter().print(System.getProperty("java.version"));     // CWE-497
        }
    }

    void prefs(android.content.SharedPreferences.Editor editor, String token) {
        editor.putString("auth_token", token);                                  // CWE-312
    }

    void webview(android.webkit.WebView view) {
        view.addJavascriptInterface(new Object(), "bridge");                    // CWE-749
    }

    class TrustAll implements javax.net.ssl.X509TrustManager {                  // CWE-295
        public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { }
    }
}
