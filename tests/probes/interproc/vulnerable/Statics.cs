using Microsoft.AspNetCore.Mvc; using System.Diagnostics;
public static class Shared { public static string Cmd; }
public class SetController : Controller { public void Set(string c) { Shared.Cmd = c; new Job().Run(); } }
public class Job { public void Run() { Process.Start(Shared.Cmd); } }   // expect: SAST-CMDI-001
