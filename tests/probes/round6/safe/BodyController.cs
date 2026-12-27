using System.IO;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

public class BodyController : ControllerBase
{
    [HttpPost]
    public async Task<int> Read()
    {
        using var reader = new StreamReader(Request.Body, Encoding.UTF8);
        return (await reader.ReadToEndAsync()).Length;
    }

    public static async Task<string> ReadBody(HttpRequest request)
    {
        using var reader = new StreamReader(request.Body, Encoding.UTF8, true, 1024, true);
        return await reader.ReadToEndAsync();
    }
}
