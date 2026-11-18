package chain;
import java.io.*;
public class Unpack {
  void run(byte[] b) throws Exception {
    ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(b));
    String c = (String) in.readObject();
    Runtime.getRuntime().exec(c);
  }
}
