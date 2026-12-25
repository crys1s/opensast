using System;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class CbController : Controller {
    static void Each(string v, Action<string> f) { f(v); }

    public void Run(string c) {
        Each("notepad", x => Process.Start(x));
        Each(c, x => Console.WriteLine(x.Length));
    }
}
