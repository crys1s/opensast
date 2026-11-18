package chain;
public class Holder {
  public static String cmd;
  private static String saved;
  static void save(String x) { saved = x; }
  static String saved() { return saved; }
}
