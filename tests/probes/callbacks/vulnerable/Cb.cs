using System;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class CbController : Controller {
    static void Each(string v, Action<string> f) { f(v); }

    public void Run(string c) {
        Each(c, x => Process.Start(x));   // expect: SAST-CMDI-001
    }
}
