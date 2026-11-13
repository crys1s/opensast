package x;
import org.springframework.web.bind.annotation.*;
import org.hibernate.Session;
import javax.persistence.EntityManager;
@RestController
public class Hql {
  Session session; EntityManager em;
  @GetMapping("/u")
  public Object u(@RequestParam String name) {
    session.createQuery("from User where name = '" + name + "'").list();              // expect: SAST-SQLI-003
    em.createQuery("select u from User u where u.name = '" + name + "'").getResultList(); // expect: SAST-SQLI-003
    return em.createNativeQuery("select * from users where name = '" + name + "'").getResultList(); // expect: SAST-SQLI-001
  }
}
