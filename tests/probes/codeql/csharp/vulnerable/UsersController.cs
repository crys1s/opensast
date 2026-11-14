// Sinks only the CodeQL packs model (opensast/packs/codeql/csharp): Dapper, called as a static
// method and as the extension method it usually is.
using System.Threading.Tasks;
using System.Data.SqlClient;
using Dapper;
using Microsoft.AspNetCore.Mvc;

namespace App
{
    public class UsersController : Controller
    {
        public async Task<IActionResult> Find(string name)
        {
            using var conn = new SqlConnection("cs");
            var a = await conn.QueryFirstAsync<string>("SELECT Name FROM Users WHERE Name = '" + name + "'");  // expect: SAST-SQLI-001
            var b = await SqlMapper.QueryFirstAsync<string>(conn, "SELECT Name FROM Users WHERE Name = '" + name + "'");  // expect: SAST-SQLI-001
            return Ok(a + b);
        }
    }
}
