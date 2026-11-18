package chain;
public class Runner {
  void direct() throws Exception { Runtime.getRuntime().exec(Holder.cmd); }
  void viaGetter() throws Exception { Runtime.getRuntime().exec(Holder.saved()); }
}
