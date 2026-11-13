package x;
import org.springframework.web.bind.annotation.*;
import javax.xml.parsers.*;
import org.xml.sax.InputSource;
import java.io.StringReader;
import org.apache.commons.text.StringEscapeUtils;
@RestController
public class XmlBuild {
  @PostMapping("/x")
  public Object x(@RequestParam String name, @RequestBody String body) throws Exception {
    DocumentBuilder db = DocumentBuilderFactory.newInstance().newDocumentBuilder();
    String xml = "<user><name>" + StringEscapeUtils.escapeXml11(name) + "</name><role>user</role></user>";
    db.parse(new InputSource(new StringReader(xml)));
    return db.parse(new InputSource(new StringReader(body)));
  }
}
