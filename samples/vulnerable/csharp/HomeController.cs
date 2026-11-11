using System.Data.SqlClient;
using System.Diagnostics;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;

public class HomeController : Controller
{
    public IActionResult Search([FromQuery] string term, SqlConnection conn)
    {
        var cmd = new SqlCommand("SELECT * FROM Products WHERE Name = '" + term + "'", conn);
        cmd.ExecuteReader();
        return Content("ok");
    }

    public IActionResult Run([FromQuery] string arg)
    {
        Process.Start("cmd.exe", "/c dir " + arg);
        return Redirect(arg);
    }

    public void Weak()
    {
        var md5 = MD5.Create();
        var bf = new BinaryFormatter();
    }
}
