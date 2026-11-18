package chain;
public class Runner {
  void direct() throws Exception { Runtime.getRuntime().exec(Holder.cmd); }       // expect: SAST-CMDI-001
  void viaGetter() throws Exception { Runtime.getRuntime().exec(Holder.saved()); } // expect: SAST-CMDI-001
}
