package chain;
import javax.servlet.http.*; import java.sql.*; import javax.sql.DataSource; import org.hibernate.SessionFactory;
import javax.persistence.EntityManagerFactory;
public class Chains extends HttpServlet {
  DataSource ds; SessionFactory sf; EntityManagerFactory emf;
  protected void doGet(HttpServletRequest r, HttpServletResponse s) throws Exception {
    String p = r.getParameter("p");
    PreparedStatement ps = DriverManager.getConnection("jdbc:x").prepareStatement("select * from t where a=?");
    ps.setString(1, p); ps.executeQuery();
    ds.getConnection().prepareStatement("select * from t where a=?");
    sf.openSession().createQuery("from T where a=:a").setParameter("a", p);
    emf.createEntityManager().createQuery("select t from T t where a=:a").setParameter("a", p);
  }
}
