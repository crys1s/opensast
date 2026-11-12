package x;
import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.client.RestTemplate;
import java.io.*;
@RestController
public class Spring {
  JdbcTemplate jdbc; RestTemplate rest = new RestTemplate();
  @GetMapping("/a")
  public String a(@RequestParam String q, @PathVariable String id) throws Exception {
    jdbc.queryForList("select * from t where id=" + id);                 // expect: SAST-SQLI-001
    rest.getForObject(q, String.class);                                  // expect: SAST-SSRF-001
    Runtime.getRuntime().exec(new String[]{"sh","-c", q});               // expect: SAST-CMDI-001
    org.apache.logging.log4j.LogManager.getLogger().info("q=" + q);      // expect: SAST-LOG-001
    return "<b>" + q + "</b>";                                           // expect: SAST-XSS-001
  }
}
