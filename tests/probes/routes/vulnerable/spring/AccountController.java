package probe;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {
    private final AccountRepository repo;

    AccountController(AccountRepository repo) { this.repo = repo; }

    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{id}")
    public Account get(@PathVariable Long id) {
        return repo.findById(id).orElseThrow();
    }

    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) {
        repo.deleteById(id);
    }

    @PreAuthorize("isAuthenticated()")
    @PostMapping("/admin/reindex")
    public void reindex() {
        repo.reindex();
    }
}
