<%
' Classic ASP (VBScript)
Dim id, conn, rs
id = Request.QueryString("id")
Set conn = Server.CreateObject("ADODB.Connection")
conn.Execute "DELETE FROM orders WHERE id = " & id
Response.Write "Deleted " & id
token = Rnd()
On Error Resume Next
%>
