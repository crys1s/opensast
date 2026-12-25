import java.io.File;
import java.nio.file.*;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class Typed {
    enum Color { RED, BLUE }
    static final Map<String, String> TOOLS = Map.of("a", "ls", "b", "pwd");
    JdbcTemplate jdbc;

    @GetMapping("/a") public Object a(@RequestParam long id) { return jdbc.queryForList("SELECT * FROM t WHERE id=" + id); }
    @GetMapping("/b") public Object b(@RequestParam Long id) { return jdbc.queryForList("SELECT * FROM t WHERE id=" + id); }
    @GetMapping("/c") public Object c(@PathVariable int id) { return jdbc.queryForList("SELECT * FROM t WHERE id=" + id); }
    @GetMapping("/d") public Object d(@RequestParam UUID id) { return jdbc.queryForList("SELECT * FROM t WHERE id='" + id + "'"); }
    @GetMapping("/e") public Object e(@RequestParam Color c) { return jdbc.queryForList("SELECT * FROM t WHERE c='" + c + "'"); }
    @GetMapping("/f") public Object f(@RequestParam Optional<Long> id) { return jdbc.queryForList("SELECT * FROM t WHERE id=" + id.get()); }

    @GetMapping("/p")
    public byte[] path(@RequestParam String name) throws Exception {
        Path base = Paths.get("/srv/files");
        Path f = base.resolve(name).normalize();
        if (!f.startsWith(base)) {
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(f);
    }

    @GetMapping("/m")
    public void lookup(@RequestParam String k) throws Exception {
        Runtime.getRuntime().exec(TOOLS.getOrDefault(k, "ls"));
    }
}
