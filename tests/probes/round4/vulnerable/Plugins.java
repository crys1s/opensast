import java.nio.file.*;
import java.util.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class Plugins {
    private static final Map<String, String> CATALOGUE = new HashMap<>();

    @GetMapping("/plugins/{id}")
    public byte[] get(@PathVariable String id) throws Exception {
        String version = CATALOGUE.get(id);
        if (version == null) {
            CATALOGUE.put(id, "1.0");
        }
        return Files.readAllBytes(Paths.get("plugins", id + "-" + version + ".jar")); // expect: SAST-PATH-001
    }
}
