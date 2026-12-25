using Microsoft.AspNetCore.Mvc;
using System.IO;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    [HttpGet, Authorize]
    public IActionResult List() { return Ok(_db.Orders); }

    [HttpPost] // expect: SAST-ACL-002
    [TypeFilter(typeof(LogActionAttribute))]
    public IActionResult Add([FromBody] Order model) { _db.Save(model); return Ok(); }

    [HttpGet("file"), Authorize]
    public IActionResult Read([FromQuery] string name)
    {
        using var reader = new StreamReader(name); // expect: SAST-PATH-001
        return Ok(reader.ReadToEnd().Length);
    }

    [HttpGet("asset"), Authorize]
    public IActionResult Asset([FromQuery] string name)
    {
        var root = Path.GetFullPath("wwwroot/ui") + Path.DirectorySeparatorChar;
        var full = root + name;                                             // "..\" is still in it
        if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return NotFound();
        return Ok(File.ReadAllText(full).Length); // expect: SAST-PATH-001
    }

    [HttpGet("done"), Authorize]
    public IActionResult Done() { return Redirect(Request.Query["next"]); } // expect: SAST-REDIR-001
}
