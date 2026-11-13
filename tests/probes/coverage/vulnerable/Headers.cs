using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

public class Startup
{
    public void Configure(IApplicationBuilder app)
    {
        app.Use(async (ctx, next) =>
        {
            await next();
            ctx.Response.Headers.Remove("X-Frame-Options");                      // expect: SAST-HDR-001
        });
    }

    public void Forms(Microsoft.AspNetCore.Http.Features.FormOptions o)
    {
        o.MultipartBodyLengthLimit = long.MaxValue;                                 // expect: SAST-DOS-003
    }
}

public class AccountController : Controller
{
    public IActionResult ForgotPassword(string email, string token)
    {
        var resetLink = $"https://{Request.Host}/Account/Reset?token={token}";     // expect: SAST-RESET-001
        Mailer.Send(email, resetLink);
        return Ok();
    }
}
