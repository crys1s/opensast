using System.Text.RegularExpressions;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class ChecksController : Controller
{
    static bool NameOk(string s) { return Regex.IsMatch(s, @"[a-z0-9_]+"); }
    static void Require(string s) { if (!NameOk(s)) throw new System.ArgumentException(s); }

    public IActionResult A(string name)
    {
        if (!NameOk(name)) return BadRequest();
        return Content(System.IO.File.ReadAllText("/srv/" + name));  // expect: SAST-PATH-001
    }

    public IActionResult B(string name)
    {
        Require(name);
        return Content(System.IO.File.ReadAllText("/srv/" + name));  // expect: SAST-PATH-001
    }
}
