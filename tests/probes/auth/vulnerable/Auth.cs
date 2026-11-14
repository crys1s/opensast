// ASP.NET Core (expect: lines must be reported)
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddAuthentication().AddJwtBearer(o => o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateLifetime = false,                                         // expect: SAST-JWT-004
        });
    }
}

[IgnoreAntiforgeryToken]                                    // expect: SAST-AUTHZ-001
public class ImportController : Controller
{
}
