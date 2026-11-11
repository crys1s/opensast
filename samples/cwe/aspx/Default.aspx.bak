<%@ Page Language="C#" ValidateRequest="false" EnableViewStateMac="false" %>
<%-- Deliberately vulnerable Web Forms page: CWEs from the Mend list for ASP.NET --%>
<script runat="server">
    private const string AdminPassword = "Adm1n-2024!";

    protected void Page_Load(object sender, EventArgs e)
    {
        string name = Request.QueryString["name"];
        string file = File.ReadAllText(Server.MapPath("~/data/" + name));
        Process.Start("cmd.exe", "/c type " + name);
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", conn);
        var searcher = new DirectorySearcher("(cn=" + name + ")");
        Response.AppendHeader("X-Name", name);
        _logger.LogWarning("page for " + name);
        Session["last"] = Request.Form["last"];
        new WebClient().DownloadString(Request["url"]);
        new TcpClient(Request["host"], 25);
        Regex.IsMatch("abc", Request["pattern"]);
        doc.SelectSingleNode("//user[@name='" + name + "']");
        Thread.Sleep(int.Parse(Request["delay"]));
        Response.Redirect(Request["returnUrl"]);
        CSharpScript.EvaluateAsync(Request["code"]);
        Engine.Razor.RunCompile(Request["tpl"], "k");
        var price = Request.Form["price"];
        upload.PostedFile.SaveAs(Server.MapPath("~/uploads/" + upload.FileName));
        var obj = new BinaryFormatter().Deserialize(Request.InputStream);
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        var rsa = new RSACryptoServiceProvider(1024);
        var r = new Random();
        var kdf = new Rfc2898DeriveBytes(name, new byte[8], 1000);
        string userPassword = Request.Form["password"];
        new HttpClient().GetAsync("http://partner.example.org/api");
        try { } catch (Exception ex) { Response.Write(ex.ToString()); }
        unsafe { }
    }
</script>
<html><body>
  <p>Hello <%= Request.QueryString["name"] %></p>
</body></html>
