using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;
public enum Shade { Light, Dark }
public class TypedController : Controller {
    public void A(Shade s) { new SqlCommand("SELECT * FROM t WHERE s='" + s + "'", new SqlConnection("x")).ExecuteReader(); }
}
