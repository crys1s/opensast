using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;
public class TypedController : Controller {
    public void A(string s) { new SqlCommand("SELECT * FROM t WHERE s='" + s + "'", new SqlConnection("x")).ExecuteReader(); }   // expect: SAST-SQLI-001
}
