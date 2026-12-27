using System.IO;
using Microsoft.AspNetCore.Mvc;

public class BodyController : ControllerBase
{
    [HttpPost]
    public string Read()
    {
        using var reader = new StreamReader(Request.Query["file"]); // expect: SAST-PATH-001
        return "ok" + reader.ReadToEnd().Length;
    }
}
