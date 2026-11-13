package x;
import java.sql.*;
import java.net.PasswordAuthentication;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
public class Creds {
  public void connect() throws Exception {
    String pw = System.getenv("DB_PASSWORD");
    Connection c = DriverManager.getConnection("jdbc:x", "sa", pw);
    PasswordAuthentication a = new PasswordAuthentication("u", pw.toCharArray());
  }
  public byte[] encrypt(byte[] text, byte[] keyBytes) throws Exception {
    SecretKeySpec spec = new SecretKeySpec(keyBytes, "AES");
    byte[] iv = new byte[16];
    new SecureRandom().nextBytes(iv);
    Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    cipher.init(Cipher.ENCRYPT_MODE, spec, new IvParameterSpec(iv));
    return cipher.doFinal(text);
  }
}
