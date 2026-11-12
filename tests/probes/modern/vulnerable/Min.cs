using Microsoft.AspNetCore.Builder; using Microsoft.EntityFrameworkCore; using System.Diagnostics;
var app = WebApplication.Create();
app.MapGet("/u", (string id, AppDb db, HttpContext ctx) => {
    var rows = db.Users.FromSqlRaw("select * from users where id = " + id).ToList();   // expect: SAST-SQLI-001
    db.Database.ExecuteSqlRaw($"delete from t where id = {id}");                       // expect: SAST-SQLI-001
    Process.Start("cmd.exe", "/c " + id);                                              // expect: SAST-CMDI-001
    return Results.Redirect(ctx.Request.Query["next"]);                                // expect: SAST-REDIR-001
});
app.MapPost("/fetch", async (FetchRequest req, HttpClient http) => await http.GetStringAsync(req.Url));  // expect: SAST-SSRF-001
public record FetchRequest(string Url);
