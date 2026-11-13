using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;

public class Startup
{
    public void Configure(IApplicationBuilder app)
    {
        app.Use(async (ctx, next) =>
        {
            ctx.Response.Headers["X-Frame-Options"] = "DENY";
            await next();
        });
    }

    public void Forms(Microsoft.AspNetCore.Http.Features.FormOptions o)
    {
        o.MultipartBodyLengthLimit = 10 * 1024 * 1024;
    }
}

public class AccountController : Controller
{
    private readonly IConfiguration config;
    public AccountController(IConfiguration c) { config = c; }

    public IActionResult ForgotPassword(string email, string token)
    {
        var resetLink = $"{config["PublicUrl"]}/Account/Reset?token={token}";
        Mailer.Send(email, resetLink);
        return Ok();
    }
}
