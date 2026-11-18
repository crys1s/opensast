package chain;
import javax.servlet.http.*; import java.sql.*; import javax.sql.DataSource; import org.hibernate.SessionFactory;
import javax.persistence.EntityManagerFactory;
public class Chains extends HttpServlet {
  DataSource ds; SessionFactory sf; EntityManagerFactory emf;
  protected void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {
    String p = r.getParameter("p");
    DriverManager.getConnection("jdbc:x").createStatement().executeQuery("select * from t where a=" + p);  // expect: SAST-SQLI-001
    ds.getConnection().prepareStatement("select * from t where a=" + p);                                 // expect: SAST-SQLI-001
    sf.openSession().createQuery("from T where a=" + p);                                                 // expect: SAST-SQLI-003
    emf.createEntityManager().createQuery("select t from T t where a=" + p);                             // expect: SAST-SQLI-003
  }
}
