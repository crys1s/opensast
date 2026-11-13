package x;
import org.springframework.web.bind.annotation.*;
import org.hibernate.Session;
import javax.persistence.EntityManager;
@RestController
public class Hql {
  Session session; EntityManager em;
  @GetMapping("/u")
  public Object u(@RequestParam String name) {
    session.createQuery("from User where name = :name").setParameter("name", name).list();
    return em.createQuery("select u from User u where u.name = :n").setParameter("n", name).getResultList();
  }
}
