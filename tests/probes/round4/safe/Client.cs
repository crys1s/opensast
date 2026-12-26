using System;
public class Client {
    private string accessToken; private DateTime nextTokenRefresh;
    public void Renew() {
        nextTokenRefresh = DateTime.UtcNow;
    }
}
