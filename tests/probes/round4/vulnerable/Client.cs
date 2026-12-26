using System;
public class Client {
    private string accessToken; private DateTime nextTokenRefresh;
    public void Renew() {
        accessToken = DateTime.UtcNow.Ticks.ToString(); // expect: SAST-SESS-001
    }
}
