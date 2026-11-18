package chain;
public class Rec {
  String a(String x, int n) { return n > 0 ? b(x, n - 1) : "ls"; }
  String b(String x, int n) { return a(x, n); }
}
