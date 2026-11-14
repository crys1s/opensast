package app;

// The same calls with values the request does not control, or a number.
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
    private static final String STATUS = "https://status.example.com/health";
    private final OkHttpClient client = new OkHttpClient();

    @GetMapping("/a")
    public Object a(@RequestParam String id) {
        return new FileSystemResource("/data/" + Integer.parseInt(id) + ".txt");
    }

    @GetMapping("/b")
    public Object b() {
        return new PathResource("/data/index.txt");
    }

    @GetMapping("/c")
    public Object c() {
        return CommandLine.parse("ls -l /data");
    }

    @GetMapping("/d")
    public void d() throws Exception {
        client.newCall(new Request(STATUS));
    }
}
