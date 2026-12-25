using Microsoft.AspNetCore.Mvc;
using System.IO;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    [HttpGet, Authorize]
    public IActionResult List() { return Ok(_db.Orders); }

    [HttpPost]
    [TypeFilter(typeof(PermissionCheckAttribute), Arguments = new object[] { "Add" })]
    public IActionResult Add([FromBody] Order model) { _db.Save(model); return Ok(); }

    [HttpDelete("{id}")]
    [ServiceFilter<ApiKeyFilter>]
    public IActionResult Delete(string id) { _db.Delete(id, User.Identity.Name); return Ok(); }

    [HttpPut("{id}")]
    [RequirePermission("orders.edit")]
    public IActionResult Edit(string id, [FromBody] Order model) { _db.Save(model); return Ok(); }

    [HttpPost("import")]
    [Authorize]
    public IActionResult Import(IFormFile file)
    {
        using var stream = file.OpenReadStream();
        using var reader = new StreamReader(stream);
        return Ok(reader.ReadToEnd().Length);
    }

    [HttpGet("done"), Authorize]
    public IActionResult Done() { return Redirect(Request.PathBase + "/ui"); }

    [HttpGet("asset"), Authorize]
    public IActionResult Asset([FromQuery] string name)
    {
        var root = Path.GetFullPath("wwwroot/ui") + Path.DirectorySeparatorChar;
        var full = Path.GetFullPath(root + name);
        if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return NotFound();
        return Ok(File.ReadAllText(full).Length);
    }

    [HttpGet("image"), Authorize]
    public IActionResult Image([FromQuery] string name)
    {
        var root = Path.GetFullPath("wwwroot/img");
        var full = Path.GetFullPath(Path.Combine(root, name));
        if (full != root && !full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return NotFound();
        return Ok(File.ReadAllText(full).Length);
    }

    private string Snapshot(string dir) { return Path.Combine(dir, SnapshotStore.FileName("v2")); }
}

public class AdminController : Controller
{
    public IActionResult Logoff() { HttpContext.SignOutAsync(); return Redirect("Login"); }

    [HttpPost, Authorize]
    public IActionResult ChangePassword([FromBody] Passwords model) { _users.Change(model); return Ok(); }
}
