<%@ page import="java.sql.*" %>
<html><body>
<%
  String id = request.getParameter("id");
  Connection c = DriverManager.getConnection("jdbc:h2:mem:");
  ResultSet r = c.createStatement().executeQuery("SELECT * FROM users WHERE id = " + id); // expect: SAST-SQLI-001
%>
<p>User <%= id %></p>  <%-- expect: SAST-XSS-001 | --%>
<p>${param.name}</p>   <%-- expect: SAST-XSS-001 | --%>
</body></html>
