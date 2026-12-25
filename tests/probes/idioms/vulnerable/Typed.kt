import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.*

@RestController
class TypedK(val jdbc: JdbcTemplate) {
    @GetMapping("/a") fun a(@RequestParam id: String) = jdbc.queryForList("SELECT * FROM t WHERE id='$id'")   // expect: SAST-SQLI-001
}
