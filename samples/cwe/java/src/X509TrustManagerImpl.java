package demo;
public class X509TrustManagerImpl {
    javax.net.ssl.X509TrustManager tm = new javax.net.ssl.X509TrustManager() {      // CWE-295
        public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { }
        public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) { }
        public java.security.cert.X509Certificate[] getAcceptedIssuers() { return null; }
    };
}
