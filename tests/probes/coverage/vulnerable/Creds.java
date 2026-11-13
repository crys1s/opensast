package x;
import java.sql.*;
import java.net.PasswordAuthentication;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
public class Creds {
  public void connect() throws Exception {
    String pw = "s3cretPw";
    Connection c = DriverManager.getConnection("jdbc:x", "sa", pw);            // expect: SAST-SECRET-001
    PasswordAuthentication a = new PasswordAuthentication("u", pw.toCharArray()); // expect: SAST-SECRET-001
  }
  public byte[] encrypt(byte[] text) throws Exception {
    String key = "0123456789abcdef";
    SecretKeySpec spec = new SecretKeySpec(key.getBytes("UTF-8"), "AES");      // expect: SAST-CRYPTO-007
    byte[] iv = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    cipher.init(Cipher.ENCRYPT_MODE, spec, new IvParameterSpec(iv));           // expect: SAST-CRYPTO-012
    return cipher.doFinal(text);
  }
}
