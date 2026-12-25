import java.nio.file.*;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class Typed {
    JdbcTemplate jdbc;

    @GetMapping("/a")
    public Object a(@RequestParam List<String> ids) {
        return jdbc.queryForList("SELECT * FROM t WHERE id=" + ids);   // expect: SAST-SQLI-001
    }

    @GetMapping("/p")
    public byte[] notNormalised(@RequestParam String name) throws Exception {
        Path base = Paths.get("/srv/files");
        Path f = base.resolve(name);
        if (!f.startsWith(base)) {
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(f);   // expect: SAST-PATH-001
    }

    @GetMapping("/r")
    public byte[] anyRoot(@RequestParam String name) throws Exception {
        Path f = Paths.get(name).normalize();
        if (!f.startsWith("/")) {
            throw new SecurityException("relative");
        }
        return Files.readAllBytes(f);   // expect: SAST-PATH-001
    }

    @GetMapping("/m")
    public void stored(@RequestParam String v) throws Exception {
        Map<String, String> m = new HashMap<>();
        m.put("cmd", v);
        Runtime.getRuntime().exec(m.get("cmd"));   // expect: SAST-CMDI-001
    }
}
