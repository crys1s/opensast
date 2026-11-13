using System;
using Microsoft.AspNetCore.Mvc;

public class TokensController : Controller
{
    [HttpPost("/login")]
    public IActionResult Login()
    {
        var sid = DateTime.Now.Ticks.ToString("x");
        Response.Cookies.Append("SessionId", sid);                         // expect: SAST-SESS-001
        string resetToken = Environment.TickCount.ToString();               // expect: SAST-SESS-001
        return Ok(resetToken.Length);
    }
}
