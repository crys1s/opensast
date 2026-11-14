// The same ASP.NET Core code, done safely: nothing here may be reported
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddAuthentication().AddJwtBearer(o => o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateLifetime = true,
        });
    }
}

[AutoValidateAntiforgeryToken]
public class ImportController : Controller
{
}
