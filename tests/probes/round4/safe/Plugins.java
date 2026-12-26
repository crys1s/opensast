import java.nio.file.*;
import java.util.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class Plugins {
    private static final Map<String, String> CATALOGUE = Map.of("a", "1.0");

    @GetMapping("/plugins/{id}")
    public byte[] get(@PathVariable String id) throws Exception {
        String version = CATALOGUE.get(id);
        if (version == null) {
            return null;
        }
        return Files.readAllBytes(Paths.get("plugins", id + "-" + version + ".jar"));
    }
}
