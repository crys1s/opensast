// The same Dapper calls with parameters instead of string building.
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
            var a = await conn.QueryFirstAsync<string>("SELECT Name FROM Users WHERE Name = @name", new { name });
            var b = await SqlMapper.QueryFirstAsync<string>(conn, "SELECT Name FROM Users WHERE Name = @name", new { name });
            var p = new DynamicParameters();
            p.Add("name", name);
            var c = await conn.QueryFirstAsync<string>("SELECT Name FROM Users WHERE Name = @name", p);
            return Ok(a + b + c);
        }
    }
}
