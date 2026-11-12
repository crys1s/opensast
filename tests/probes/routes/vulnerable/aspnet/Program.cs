using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapGet("/me", (ClaimsPrincipal user) => user.Identity!.Name).RequireAuthorization();
app.MapPost("/api/login", (LoginDto dto, AuthService auth) => auth.Login(dto.User, dto.Password));
app.MapPost("/api/transfers", (TransferDto dto, Bank bank) => bank.Transfer(dto.From, dto.To, dto.Amount));
app.Run();

[ApiController]
[Route("api/[controller]")]
public class DocumentsController : ControllerBase
{
    private readonly AppDb _db;
    public DocumentsController(AppDb db) { _db = db; }

    [Authorize]
    [HttpGet("{id}")]
    public IActionResult Get(int id) => Ok(_db.Documents.Find(id));

    [Authorize]
    [HttpPost("admin/rebuild")]
    public IActionResult Rebuild() { _db.Rebuild(); return Ok(); }
}
