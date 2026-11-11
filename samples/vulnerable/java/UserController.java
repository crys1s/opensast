package com.example;

import java.io.*;
import java.security.MessageDigest;
import java.sql.*;
import javax.crypto.Cipher;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {
    private static final String DB_PASSWORD = "Pr0dPassw0rd!2024";

    @GetMapping("/user")
    public String getUser(@RequestParam String id, Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        String sql = "SELECT * FROM users WHERE id = '" + id + "'";
        ResultSet rs = stmt.executeQuery(sql);
        return rs.getString(1);
    }

    @GetMapping("/safe")
    public String safeUser(@RequestParam String id, Connection conn) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, id);
        return ps.executeQuery().getString(1);
    }

    public void servlet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String file = request.getParameter("file");
        FileInputStream in = new FileInputStream("/var/data/" + file);
        String cmd = request.getParameter("cmd");
        Runtime.getRuntime().exec("sh -c " + cmd);
        response.getWriter().println("<p>" + request.getParameter("name") + "</p>");
        response.sendRedirect(request.getParameter("next"));
    }

    public Object load(InputStream body) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(body);
        return ois.readObject();
    }

    public byte[] crypto(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
        return md.digest(data);
    }
}
