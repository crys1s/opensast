package chain;
public class C9 {
  void f(String x) throws Exception {
    Runtime.getRuntime().exec(x);                  // expect: SAST-CMDI-001
  }
}
