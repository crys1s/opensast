package demo;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;

public class SecurityConfig {
    protected void configure(HttpSecurity http) throws Exception {
        http.csrf().disable()                                                   // CWE-352
            .authorizeRequests().anyRequest().permitAll();                      // CWE-284
    }

    public NoOpPasswordEncoder encoder() {                                      // CWE-256
        return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
    }
}
