// Deliberately vulnerable ASP.NET Core / Xamarin code: one example per CWE on the Mend list for C#.
using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.AspNetCore.Mvc; using RazorEngine; using System.Threading;

public class AccountController : Controller
{
    private const string ConnectionPassword = "Pr0d-P@ssw0rd!";                 // CWE-798
    private readonly ILogger _logger;

    [HttpGet("file")]
    public IActionResult ReadFile([FromQuery] string name)
    {
        return Content(System.IO.File.ReadAllText("/data/" + name));          // CWE-22 / CWE-73
    }

    [HttpGet("ping")]
    public void Ping([FromQuery] string host)
    {
        Process.Start("cmd.exe", "/c ping " + host);                          // CWE-78
    }

    [HttpGet("user")]
    public IActionResult User([FromQuery] string id, SqlConnection conn)
    {
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Id = '" + id + "'", conn);  // CWE-89
        Response.Headers.Add("X-User", id);                                   // CWE-113
        _logger.LogInformation("lookup " + id);                               // CWE-117
        HttpContext.Session.SetString("user", id);                            // CWE-501
        return Content("<p>" + Html.Raw(id) + "</p>");                        // CWE-79
    }

    [HttpGet("ldap")]
    public void Ldap([FromQuery] string uid)
    {
        var searcher = new DirectorySearcher("(uid=" + uid + ")");            // CWE-90
    }

    [HttpPost("script")]
    public async void Script([FromBody] string code)
    {
        await CSharpScript.EvaluateAsync(code);                               // CWE-94
        Engine.Razor.RunCompile(code, "key");                                 // CWE-1336
    }

    [HttpGet("go")]
    public IActionResult Go([FromQuery] string url)
    {
        new HttpClient().GetStringAsync(url);                                 // CWE-918
        new TcpClient(url, 25);                                               // CWE-941
        Thread.Sleep(int.Parse(Request.Query["ms"]));                         // CWE-400
        new Regex(Request.Query["pattern"]);                                  // CWE-1333
        var doc = new XmlDocument();
        doc.SelectNodes("//user[@name='" + url + "']");                       // CWE-643
        return Redirect(url);                                                 // CWE-601
    }

    [HttpPost("upload")]
    public void Upload(IFormFile file)
    {
        var path = Path.Combine("/uploads", file.FileName);                   // CWE-434
        var price = Request.Form["price"];                                    // CWE-472
    }

    [HttpPost("import")]
    public object Import()
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };  // CWE-611
        return new BinaryFormatter().Deserialize(Request.Body);               // CWE-502
    }

    [ValidateInput(false)]                                                    // CWE-20
    public IActionResult Comment(string text) => View();

    public IActionResult Error(Exception ex)
    {
        return Content(ex.StackTrace);
    }

    public IActionResult Fail()
    {
        try { throw new Exception(); }
        catch (Exception ex) { return BadRequest(ex.ToString()); }            // CWE-209
    }

    public IActionResult Env() => Json(Environment.GetEnvironmentVariables()); // CWE-200

    void Crypto(string password)
    {
        var rsa = new RSACryptoServiceProvider(1024);                         // CWE-326
        var token = new Random().Next();                                      // CWE-338
        var kdf = new Rfc2898DeriveBytes(password, new byte[8], 1000);        // CWE-916
        string userPassword = password;                                       // CWE-244
        var client = new HttpClient();
        client.GetAsync("http://api.example.org/data");                       // CWE-319
        ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, e) => true;  // CWE-295
        unsafe { }                                                            // CWE-676
    }

    void Cookies()
    {
        Response.Cookies.Append("session", "x", new CookieOptions { Secure = false, HttpOnly = false });  // CWE-614 / CWE-1004
    }

    void Mobile(Android.Webkit.WebView view)
    {
        Preferences.Set("auth_token", "abc");                                 // CWE-312
        view.AddJavascriptInterface(new Bridge(), "bridge");                  // CWE-749
    }
}
