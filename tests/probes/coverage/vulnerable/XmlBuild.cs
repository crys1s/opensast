using System.Xml;
using Microsoft.AspNetCore.Mvc;

public class XmlBuildController : Controller
{
    [HttpPost("/x")]
    public IActionResult X(string name)
    {
        var doc = new XmlDocument();
        doc.LoadXml("<user><name>" + name + "</name><role>user</role></user>");   // expect: SAST-XMLI-001
        return Ok();
    }
}
