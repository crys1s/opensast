<%@ page import="java.sql.*, org.owasp.encoder.Encode" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<html><body>
<%
  String id = request.getParameter("id");
  Connection c = DriverManager.getConnection("jdbc:h2:mem:");
  PreparedStatement s = c.prepareStatement("SELECT * FROM users WHERE id = ?");
  s.setString(1, id);
  ResultSet r = s.executeQuery();
%>
<p>User <%= Encode.forHtml(id) %></p>
<c:set var="again" value="<%= id %>"/>
<p><c:out value="${param.name}"/></p>
</body></html>
