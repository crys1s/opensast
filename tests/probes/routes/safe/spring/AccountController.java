package probe;

import java.security.Principal;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {
    private final AccountRepository repo;

    AccountController(AccountRepository repo) { this.repo = repo; }

    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{id}")
    public Account get(@PathVariable Long id, Principal principal) {
        return repo.findByIdAndOwner(id, principal.getName()).orElseThrow();
    }

    @PreAuthorize("isAuthenticated()")
    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id, Principal principal) {
        repo.deleteByIdAndOwner(id, principal.getName());
    }

    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/admin/reindex")
    public void reindex() {
        repo.reindex();
    }
}
