package x;
import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.HtmlUtils;
@RestController
public class Spring {
  JdbcTemplate jdbc; RestTemplate rest = new RestTemplate();
  @GetMapping(value = "/a", produces = "application/json")
  public String a(@RequestParam String q, @PathVariable int id) throws Exception {
    jdbc.queryForList("select * from t where id=?", id);
    rest.getForObject("https://api.example.com/x", String.class);
    Runtime.getRuntime().exec(new String[]{"ls", "-l"});
    return "{\"n\": " + id + "}";
  }
  @GetMapping("/b")
  public String b(@RequestParam String q) {
    return "<b>" + HtmlUtils.htmlEscape(q) + "</b>";
  }
}
