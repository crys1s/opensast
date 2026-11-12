using Microsoft.AspNetCore.Builder; using Microsoft.EntityFrameworkCore; using System.Diagnostics;
var app = WebApplication.Create();
app.MapGet("/u", (int id, AppDb db, HttpContext ctx) => {
    var rows = db.Users.FromSqlRaw("select * from users where id = " + id).ToList();
    db.Database.ExecuteSqlInterpolated($"delete from t where id = {id}");
    Process.Start("cmd.exe", "/c whoami");
    return Results.LocalRedirect("/home");
});
app.MapPost("/fetch", async (FetchRequest req, HttpClient http) => await http.GetStringAsync("https://api.example.com/x"));
public record FetchRequest(string Url);
