package x;
import org.springframework.web.bind.annotation.*;
import javax.xml.parsers.*;
import org.xml.sax.InputSource;
import java.io.StringReader;
@RestController
public class XmlBuild {
  @PostMapping("/x")
  public Object x(@RequestParam String name) throws Exception {
    DocumentBuilder db = DocumentBuilderFactory.newInstance().newDocumentBuilder();
    String xml = "<user><name>" + name + "</name><role>user</role></user>";
    return db.parse(new InputSource(new StringReader(xml)));   // expect: SAST-XMLI-001
  }
}
