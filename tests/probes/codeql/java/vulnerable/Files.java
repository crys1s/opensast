package app;

// Sinks only the CodeQL packs model (opensast/packs/codeql/java): Spring resources,
// Apache Commons Exec, OkHttp. Each expect: line is reported with the packs and not without them.
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.PathResource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.apache.commons.exec.CommandLine;
import okhttp3.OkHttpClient;
import okhttp3.Request;

@RestController
public class Files {
    private final OkHttpClient client = new OkHttpClient();

    @GetMapping("/a")
    public Object a(@RequestParam String name) {
        return new FileSystemResource("/data/" + name);           // expect: SAST-PATH-001
    }

    @GetMapping("/b")
    public Object b(@RequestParam String name) {
        return new PathResource("/data/" + name);                 // expect: SAST-PATH-001
    }

    @GetMapping("/c")
    public Object c(@RequestParam String cmd) {
        return CommandLine.parse(cmd);                            // expect: SAST-CMDI-001
    }

    @GetMapping("/d")
    public void d(@RequestParam String url) throws Exception {
        client.newCall(new Request(url));                         // expect: SAST-SSRF-001
    }
}
