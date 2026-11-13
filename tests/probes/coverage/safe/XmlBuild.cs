using System.Security;
using System.Xml;
using Microsoft.AspNetCore.Mvc;

public class XmlBuildController : Controller
{
    [HttpPost("/x")]
    public IActionResult X(string name, string body)
    {
        var doc = new XmlDocument();
        doc.LoadXml("<user><name>" + SecurityElement.Escape(name) + "</name><role>user</role></user>");
        doc.LoadXml(body);
        return Ok();
    }
}
