import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.*

enum class Colour { RED, BLUE }

@RestController
class TypedK(val jdbc: JdbcTemplate) {
    @GetMapping("/a") fun a(@RequestParam id: Long) = jdbc.queryForList("SELECT * FROM t WHERE id=$id")
    @GetMapping("/b") fun b(@RequestParam id: Int?) = jdbc.queryForList("SELECT * FROM t WHERE id=$id")
    @GetMapping("/c") fun c(@RequestParam c: Colour) = jdbc.queryForList("SELECT * FROM t WHERE c='$c'")
}
