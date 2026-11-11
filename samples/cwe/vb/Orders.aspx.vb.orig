' Deliberately vulnerable VB.NET code-behind: CWEs from the Mend list for VB.Net.
Imports System.Data.SqlClient
Imports System.Diagnostics
Imports System.IO

Partial Class Orders
    Inherits System.Web.UI.Page

    Private Const DbPassword As String = "Orders#2024!"

    Protected Sub Page_Load(sender As Object, e As EventArgs) Handles Me.Load
        Dim id As String = Request.QueryString("id")
        Dim text As String = File.ReadAllText("C:\data\" & id)
        Process.Start("cmd.exe", "/c dir " & id)
        Dim cmd As New SqlCommand("SELECT * FROM Orders WHERE Id = '" & id & "'", conn)
        searcher.Filter = "(cn=" & id & ")"
        Response.AddHeader("X-Order", id)
        logger.Info("order " & id)
        Session("order") = Request.Form("order")
        Response.Write("<b>" & id & "</b>")
        Execute(Request("script"))
        Response.Redirect(Request("next"))
        Dim client As New System.Net.WebClient()
        client.DownloadString(Request("feed"))
        Dim tcp As New TcpClient(Request("host"), 25)
        Dim nodes = doc.SelectNodes("//order[@id='" & id & "']")
        Thread.Sleep(CInt(Request("wait")))
        Dim price = Request.Form("price")
        Upload.PostedFile.SaveAs(Server.MapPath("~/files/" & Upload.FileName))
        Dim obj = New BinaryFormatter().Deserialize(Request.InputStream)
        Dim settings As New XmlReaderSettings()
        settings.DtdProcessing = DtdProcessing.Parse
        Dim rsa As New RSACryptoServiceProvider(1024)
        Dim token As String = CStr(Rnd())
        Dim kdf As New Rfc2898DeriveBytes(id, New Byte(7) {}, 1000)
        Dim userPassword As String = Request.Form("password")
        Dim cookie As New HttpCookie("session", "x")
        cookie.HttpOnly = False
        Try
            DoWork()
        Catch ex As Exception
            Response.Write(ex.Message)
        End Try
    End Sub

    <ValidateInput(False)>
    Public Function Comment(text As String) As ActionResult
        Return View()
    End Function

    Private Declare Function GetTickCount Lib "kernel32" () As Long
End Class
