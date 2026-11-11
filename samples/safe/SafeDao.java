import java.sql.*;
import java.security.MessageDigest;

public class SafeDao {
    public String find(Connection conn, String id) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT name FROM users WHERE id = ?");
        ps.setString(1, id);
        return ps.executeQuery().getString(1);
    }

    public byte[] digest(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public int page(javax.servlet.http.HttpServletRequest request, Connection conn) throws Exception {
        int n = Integer.parseInt(request.getParameter("page"));
        // sast-ignore SAST-SQLI-002 -- n is an int, reviewed 2026-10-21
        return conn.createStatement().executeQuery("SELECT * FROM t LIMIT 10 OFFSET " + n).getInt(1);
    }
}
