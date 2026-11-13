using System;
using Microsoft.AspNetCore.Mvc;

public class TokensController : Controller
{
    [HttpPost("/login")]
    public IActionResult Login()
    {
        var sid = Guid.NewGuid().ToString("N") + DateTime.Now.Ticks;
        Response.Cookies.Append("SessionId", sid);
        Response.Cookies.Append("LastVisit", DateTime.UtcNow.ToString("o"));
        var tokenExpiry = DateTime.UtcNow.AddHours(1);
        return Ok(tokenExpiry);
    }
}
