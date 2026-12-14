// AI IP Guard self-test. Process closure tests use isolated test executables.
//   dotnet run --project tests\ClaudeIpGuard.SelfTest [-- <folder for UI screenshots>]
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using ClaudeIpGuard.Core;
using ClaudeIpGuard.Localization;
using ClaudeIpGuard.UI;

int failures = 0;
void Check(bool ok, string name)
{
    Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}");
    if (!ok) failures++;
}

var tempData = Path.Combine(Path.GetTempPath(), "ClaudeIpGuardSelfTest");
AppPaths.DataDirectory = tempData;

Check(ProcessGuard.DesktopAppName("ChatGPT", @"C:\WindowsApps\OpenAI.Codex_1\app\ChatGPT.exe") == "Codex", "Codex package takes precedence");
Check(ProcessGuard.DesktopAppName("helper", @"C:\WindowsApps\OpenAI.ChatGPT-Desktop_1\helper.exe") == "ChatGPT", "ChatGPT package helper");
Check(ProcessGuard.DesktopAppName("codex", @"C:\Users\x\AppData\Local\OpenAI\Codex\bin\123\codex.exe") == "Codex", "Codex desktop backend");
Check(ProcessGuard.DesktopAppName("chatgpt", null) == "ChatGPT", "ChatGPT without path");
Check(ProcessGuard.DesktopAppName("codex", @"C:\tools\bin\codex.exe") == null, "standalone Codex CLI is not a desktop app");
if (args.Contains("--desktop-only"))
{
    var guard = new ProcessGuard();
    foreach (bool enabled in new[] { true, false })
    {
        var targets = guard.FindTargets(new AppSettings { KillDesktopApp = enabled, KillCli = false });
        Console.WriteLine($"Desktop enabled={enabled}, Non-Claude desktop processes={targets.Count(t => t.App != "claude")}");
        if (!enabled) Check(targets.Count == 0, "desktop disabled");
    }
    Check(ProcessGuard.IsCodexLauncher("\"C:\\Program Files\\node.exe\" \"C:\\npm\\@openai\\codex\\bin\\codex.js\" resume"), "Codex npm launcher");
    Check(!ProcessGuard.IsCodexLauncher("node other.js /@openai/codex/bin/codex.js"), "unrelated Node argument ignored");

    // Hold an unrelated shell open while each other shell runs a harmless loopback ping as codex.exe.
    var testDir = Directory.CreateTempSubdirectory("GuardCli").FullName;
    var fakeCli = Path.Combine(testDir, "codex.exe");
    var bundled = Path.Combine(Directory.CreateDirectory(Path.Combine(testDir, "Codex")).FullName, "codex.exe");
    File.Copy(Path.Combine(Environment.SystemDirectory, "ping.exe"), fakeCli);
    File.Copy(fakeCli, bundled);
    var cases = new List<(string Shell, string Command, string Path)> {
        ("cmd.exe", @"/d /k .\codex.exe -n 30 127.0.0.1", fakeCli),
        ("powershell.exe", $"-NoProfile -NonInteractive -Command \"& '{bundled}' -n 30 127.0.0.1; Start-Sleep 30\"", bundled)
    };
    if (args.Contains("--node"))
    {
        var bin = Directory.CreateDirectory(Path.Combine(testDir, "@openai", "codex", "bin"));
        var script = Path.Combine(bin.FullName, "codex.js");
        File.WriteAllText(script, "setTimeout(() => {}, 30000);");
        cases.Add(("cmd.exe", $"/d /k node.exe \"{script}\"", script));
    }
    Process Shell(string exe, string arguments) => Process.Start(new ProcessStartInfo(exe, arguments)
        { WorkingDirectory = testDir, CreateNoWindow = true, UseShellExecute = false,
          RedirectStandardInput = true, RedirectStandardOutput = true })!;
    using var unrelated = Shell("cmd.exe", "/d /k");
    try
    {
        foreach (var (exe, command, expected) in cases)
        {
            var label = $"{exe} / {Path.GetFileName(expected)}";
            using var owner = Shell(exe, command);
            try
            {
                TargetProcess? target = null;
                bool detected = SpinWait.SpinUntil(() =>
                {
                    target = guard.FindTargets(new AppSettings { KillDesktopApp = false, KillCli = true })
                        .SingleOrDefault(t => t.App == "Codex" && t.Kind == TargetKind.Cli &&
                            (t.Name == "node" ? ProcessGuard.NodeCommandLine(t.Pid)?.Contains(expected) == true :
                                string.Equals(ProcessGuard.GetImagePath(t.Pid), expected, StringComparison.OrdinalIgnoreCase)));
                    return target != null;
                }, 6000);
                Check(detected && !owner.HasExited && !unrelated.HasExited, $"{label}: CLI detected with both shells open");
                if (target == null) continue;
                using var cli = Process.GetProcessById(target.Pid);
                Check(ProcessGuard.CloseTarget(target) && cli.WaitForExit(3000) && owner.WaitForExit(3000)
                    && !unrelated.HasExited, $"{label}: closes Codex and only its launching shell");
            }
            finally
            {
                if (!owner.HasExited) owner.Kill(true);
                owner.WaitForExit(3000);
            }
        }
    }
    finally
    {
        if (!unrelated.HasExited) unrelated.Kill();
        unrelated.WaitForExit(3000);
        Directory.Delete(testDir, recursive: true);
    }

    // Only the unique test executables can be closed. Never target a real desktop app or shell.
    var id = Guid.NewGuid().ToString("N")[..10];
    var folder = Path.Combine(tempData, id, "Programs", "Codex");
    Directory.CreateDirectory(folder);
    var app = Path.Combine(folder, $"app{id}.exe");
    var child = Path.Combine(tempData, id, $"child{id}.exe");
    File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), app);
    File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), child);
    Process Launch() => Process.Start(new ProcessStartInfo(app, $"/d /c \"\"{child}\" /d /c set /p wait=\"")
        { CreateNoWindow = true, UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true })!;
    using var root = Launch();
    try
    {
        var location = new SimulatedLocator("GB", false);
        var config = new AppSettings { AllowedCountries = new() { "GB" }, SyncTimeZone = false };
        using var testEngine = new GuardEngine(() => config, location, new ProcessGuard(new[] { Path.GetFileName(app) }));
        testEngine.Start();
        Check(SpinWait.SpinUntil(() => testEngine.State == GuardState.Allowed, 6000) && !root.HasExited, "allowed country leaves app running");
        Thread.Sleep(250);
        using var terminal = Process.GetProcessesByName($"child{id}").Single();
        Check(guard.FindTargets(new AppSettings { KillCli = false }).Any(t => t.Pid == root.Id && t.App == "Codex"), "real process scan detects simulated Codex");
        location.Country = "FR";
        testEngine.CheckNow();
        Check(root.WaitForExit(6000) && terminal.WaitForExit(3000), "blocked country closes app and child process");
        using var reopened = Launch();
        if (!reopened.WaitForExit(4000)) { reopened.Kill(true); Check(false, "reopened app was left running"); }
        else Check(true, "blocked country closes reopened app");
    }
    finally
    {
        if (!root.HasExited) root.Kill(true);
        root.WaitForExit(3000);
        foreach (var shell in Process.GetProcessesByName($"child{id}"))
            using (shell) shell.WaitForExit(3000);
        Directory.Delete(Path.Combine(tempData, id), true);
    }
    return failures == 0 ? 0 : 1;
}

if (args.Contains("--notepad-only"))
{
    await TestNotepad();
    return failures == 0 ? 0 : 1;
}

// 1. Settings + password
{
    var store = new SettingsStore("t.json", tempData);
    var s = new AppSettings();
    PasswordHasher.SetPassword(s, "secret1");
    store.Save(s);
    var loaded = store.Load();
    Check(PasswordHasher.Verify(loaded, "secret1"), "password verifies after save/load");
    Check(!PasswordHasher.Verify(loaded, "wrong"), "wrong password rejected");
    Check(!File.ReadAllText(store.FilePath).Contains("secret1"), "password not stored in plain text");
    Check(loaded.AllowedCountries.Contains("DE") && !loaded.AllowedCountries.Contains("US"), "default list is Europe");
    var all = Countries.Regions.SelectMany(r => r.Countries).ToList();
    Console.WriteLine($"      country list: {all.Count} countries in {Countries.Regions.Count} regions");
    Check(all.Count >= 245 && all.Select(c => c.Code).Distinct().Count() == all.Count, "full world list, no duplicate codes");
    Check(EuropeCountries.Default.Length == 53, "Europe region has 53 entries");

    var picker = new CountryPicker();
    picker.SetSelection(new[] { "GB", "US", "CA", "DE" });
    Check(picker.SelectedCodes.SequenceEqual(new[] { "CA", "DE", "GB", "US" }), "picker: pick UK, USA, Canada, Germany");
    var na = picker.Regions.First(r => r.Countries.Any(c => c.Code == "US"));
    Check(na.IsChecked == null && na.CountText == "2/6", "picker: region shows partial selection");
    na.IsChecked = true;
    Check(na.IsChecked == true && picker.SelectedCodes.Contains("MX"), "picker: ticking a region selects all its countries");
    na.IsChecked = false;
    Check(!picker.SelectedCodes.Contains("US") && picker.SelectedCodes.Contains("GB"), "picker: unticking a region clears only that region");
    picker.SearchText = "japan";
    Check(picker.Regions.Count(r => r.Visibility == Visibility.Visible) == 1, "picker: search filters to matching region");
    picker.SetVisible(true);
    picker.SearchText = "";
    Check(picker.SelectedCodes.SequenceEqual(new[] { "DE", "GB", "JP" }), "picker: select all applies to search results only");
}

// 2. Classification of Claude processes
Check(ProcessGuard.IsDesktopPath(@"C:\Program Files\WindowsApps\Claude_4.4212.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe"), "Store desktop path detected");
Check(ProcessGuard.IsDesktopPath(@"C:\Users\x\AppData\Local\AnthropicClaude\app-1.0\claude.exe"), "classic desktop path detected");
Check(!ProcessGuard.IsDesktopPath(@"C:\Users\x\.local\bin\claude.exe"), "CLI path is not desktop");
Check(ProcessGuard.IsClaudeCliCommandLine(@"node C:\npm\node_modules\@anthropic-ai\claude-code\cli.js"), "npm CLI command line detected");
Check(ProcessGuard.IsDesktopPath(@"C:\Program Files\WindowsApps\Claude_4.23118.0.0_x64__pzs8sxrjxfjjc\app\resources\cowork-svc.exe"), "desktop helper with another name detected");
Check(ProcessGuard.IsDesktopBundledCliPath(@"C:\Users\x\AppData\Roaming\Claude\claude-code\2.1.317\a33aa5518497\claude.exe"), "desktop's bundled Claude Code detected");
Check(ProcessGuard.IsDesktopBundledCliPath(@"C:\Users\x\AppData\Local\Claude-Data\claude_pzs8sxrjxfjjc\claude-code\2.1.330\9424831ad51c\claude.exe"), "desktop's bundled Claude Code (new folder) detected");
Check(!ProcessGuard.IsDesktopBundledCliPath(@"C:\Users\x\.local\bin\claude.exe"), "standalone CLI is not desktop-bundled");
Check(!ProcessGuard.IsDesktopBundledCliPath(@"C:\Users\x\.vscode\extensions\anthropic.claude-code-2.1.332-win32-x64\resources\native-binary\claude.exe"), "VS Code extension's Claude Code is not desktop-bundled");
{
    // Read-only: every claude.exe running now (user session) must be found. Nothing is killed here.
    var found = new ProcessGuard().FindTargets(new AppSettings { KillDesktopApp = true, KillCli = true })
        .Select(t => t.Pid).ToHashSet();
    var running = new List<int>();
    foreach (var p in System.Diagnostics.Process.GetProcessesByName("claude"))
        using (p) if (p.SessionId != 0) running.Add(p.Id);
    Check(running.All(found.Contains), $"finds all running claude.exe ({running.Count} running, {found.Count} targets)");
    Check(!found.Contains(Environment.ProcessId), "never targets itself");
}
{
    // Fake desktop install: copies of cmd.exe (as claude.exe) and ping.exe (as a helper with another
    // name) in a folder that looks like the desktop app's. Only these fake processes are killed.
    var fakeDir = Path.Combine(tempData, "Programs", "Claude");
    Directory.CreateDirectory(fakeDir);
    var fakeClaude = Path.Combine(fakeDir, "claude.exe");
    var fakeHelper = Path.Combine(fakeDir, "helper-svc.exe");
    File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), fakeClaude, true);
    File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), fakeHelper, true);

    Process StartFake() => Process.Start(new ProcessStartInfo(fakeClaude, $"/c \"\"{fakeHelper}\" -n 60 127.0.0.1\"")
        { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
    List<int> FakePids()
    {
        var pids = new List<int>();
        foreach (var p in Process.GetProcesses())
            using (p)
                try { if (p.MainModule?.FileName.StartsWith(fakeDir, StringComparison.OrdinalIgnoreCase) == true) pids.Add(p.Id); }
                catch { }
        return pids;
    }

    var first = StartFake();
    Thread.Sleep(1000);
    first.Kill(entireProcessTree: false); // leaves its helper behind with no parent
    first.WaitForExit();
    using var second = StartFake();
    Thread.Sleep(1000);
    try
    {
        var fake = FakePids();
        var targets = new ProcessGuard().FindTargets(new AppSettings { KillDesktopApp = true, KillCli = false });
        var desktopPids = targets.Where(t => t.Kind == TargetKind.Desktop).Select(t => t.Pid).ToHashSet();
        Check(fake.Count == 3, $"fake desktop started (claude + helper, plus a helper left behind): {fake.Count} processes");
        Check(fake.All(desktopPids.Contains), "finds every fake desktop process, incl. other-named and orphaned helpers");
    }
    finally
    {
        foreach (var pid in FakePids())
            try { using var p = Process.GetProcessById(pid); p.Kill(true); p.WaitForExit(3000); } catch { }
        first.Dispose();
    }
    Check(FakePids().Count == 0, "fake desktop processes cleaned up");
}
{
    // Can this (non-admin) user stop Claude's service? Only asks Windows for the right; does not stop it.
    var scm = OpenSCManager(null, null, 0x1 /* connect */);
    var svc = scm == IntPtr.Zero ? IntPtr.Zero : OpenService(scm, ProcessGuard.DesktopServiceName, 0x24 /* query status + stop */);
    int err = Marshal.GetLastWin32Error();
    if (svc != IntPtr.Zero) Check(true, $"this user may stop {ProcessGuard.DesktopServiceName} (not stopped)");
    else if (err == 1060) Console.WriteLine($"      skip: {ProcessGuard.DesktopServiceName} is not installed");
    else Check(false, $"this user may stop {ProcessGuard.DesktopServiceName}: Windows error {err}");
    if (svc != IntPtr.Zero) CloseServiceHandle(svc);
    if (scm != IntPtr.Zero) CloseServiceHandle(scm);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr OpenService(IntPtr scm, string name, uint access);
    [DllImport("advapi32.dll")]
    static extern bool CloseServiceHandle(IntPtr handle);
}

// The guard must not run as a child of Claude (it would be closed together with Claude)
Check(SelfLaunch.IsClaude("claude.exe", @"C:\Users\x\.local\bin\claude.exe"), "self-launch: Claude Code CLI is a Claude parent");
Check(SelfLaunch.IsClaude("Claude.exe", @"C:\Program Files\WindowsApps\Claude_4.1_x64__abc\app\Claude.exe"), "self-launch: Claude desktop is a Claude parent");
Check(!SelfLaunch.IsClaude("explorer.exe", @"C:\Windows\explorer.exe") && !SelfLaunch.IsClaude("ClaudeIpGuard.exe", @"C:\Program Files\Claude IP Guard\ClaudeIpGuard.exe"),
    "self-launch: Explorer and the guard itself are not");
Console.WriteLine($"      self-launch: this self-test was started from inside Claude: {SelfLaunch.StartedByClaude()}");

// VPN detection (any VPN) and the kill switch filter plan (nothing is changed here)
{
    Check(VpnDetector.ParseProxy("http://127.0.0.1:12334") == "127.0.0.1:12334", "vpn: proxy \"http://127.0.0.1:12334\" read");
    Check(VpnDetector.ParseProxy("http=127.0.0.1:8080;https=127.0.0.1:8443") == "127.0.0.1:8443", "vpn: per-protocol proxy -> the https one");
    Check(VpnDetector.ParseProxy("127.0.0.1:10808") == "127.0.0.1:10808" && VpnDetector.ParseProxy("") == null, "vpn: plain host:port read, empty ignored");
    Check(VpnDetector.IsPublic(System.Net.IPAddress.Parse("198.51.100.10")) && !VpnDetector.IsPublic(System.Net.IPAddress.Parse("192.168.1.1")) &&
          !VpnDetector.IsPublic(System.Net.IPAddress.Parse("10.8.0.1")) && !VpnDetector.IsPublic(System.Net.IPAddress.Parse("127.0.0.1")),
        "vpn: public vs local addresses");

    // Windows' own "hardware" flag decides what gets blocked, never adapter names.
    var adapters = VpnDetector.Adapters();
    var vpnLike = new System.Text.RegularExpressions.Regex("TAP|TUN|Wintun|WireGuard|OpenVPN|VPN|Wi-Fi Direct", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
    Console.WriteLine($"      adapters here: {string.Join("; ", adapters.Select(a => $"{a.Name}={(a.Hardware ? "hardware" : "virtual")}"))}");
    Check(adapters.Where(a => a.Hardware).All(a => !vpnLike.IsMatch(a.Description)), "vpn: no VPN/virtual adapter counts as hardware");
    var vpn = VpnDetector.Detect();
    Console.WriteLine($"      VPN here: tunnel={vpn.TunnelAdapter?.Name ?? "-"} proxy={vpn.Proxy ?? "-"} programs={string.Join(", ", vpn.Programs.Select(Path.GetFileName))} servers={vpn.Servers.Count}");
    if (vpn.TunnelAdapter != null) Check(!vpn.TunnelAdapter.Hardware && vpn.Programs.Count > 0, "vpn: tunnel found and its VPN program identified");

    // The proxy path must follow Windows' proxy setting as it is now (not a copy taken when the app started).
    var proxyType = typeof(GeoIpService).Assembly.GetType("ClaudeIpGuard.Core.CurrentWindowsProxy")!;
    var currentProxy = (System.Net.IWebProxy)Activator.CreateInstance(proxyType)!;
    var winProxy = VpnDetector.WindowsProxy();
    var used = currentProxy.GetProxy(new Uri("https://api.ipify.org"));
    Check(winProxy == null ? used == null : used?.Authority == winProxy, $"geo: proxy path uses the current Windows proxy ({winProxy ?? "none"})");

    // UDP-only VPNs (v2ray with Hysteria2/TUIC...): known cores are recognized among programs with UDP sockets.
    Check(new[] { "xray", "v2ray", "sing-box", "HiddifyCli", "mihomo-windows-amd64", "clash-verge", "nekobox_core", "tun2socks", "hysteria2" }.All(VpnDetector.IsKnownVpnCore) &&
          !new[] { "chrome", "svchost", "msedge", "claude", "OpenVPNConnect", "node" }.Any(VpnDetector.IsKnownVpnCore),
        "vpn: v2ray-family cores recognized, other programs not");
    var udp = (HashSet<int>)typeof(VpnDetector).GetMethod("UdpOwnerPids", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.Invoke(null, null)!;
    var alive = udp.Count(pid => { try { using var p = Process.GetProcessById(pid); return true; } catch { return false; } });
    Check(udp.Count > 0 && alive >= udp.Count * 9 / 10, $"vpn: UDP table read ({udp.Count} programs with UDP sockets, {alive} running)");

    Check(KillSwitch.StructSizes() == (200, 40, 72), $"kill switch: filter structures match Windows (x64) {KillSwitch.StructSizes()}");
    var hw = adapters.Where(a => a.Hardware).ToList();
    var plan = KillSwitch.Plan(new[] { @"C:\VPN\vpn.exe" }, hw);
    Check(plan.Count == 6 && plan.Count(p => !p.Permit) == 2 && plan.All(p => p.Permit ? p.Weight > 1 : p.Weight == 1),
        "kill switch: per IP version 1 block + 2 allow filters, allows win over the block");
    Check(plan.Where(p => !p.Permit).All(p => p.Kind == "adapters" && p.Values.SequenceEqual(hw.Select(a => a.Name))),
        "kill switch: blocks only hardware adapters (Wi-Fi/Ethernet), never a VPN adapter");
    Check(plan.Any(p => p.Kind == "programs" && p.Values.Contains(@"C:\VPN\vpn.exe")) &&
          plan.Any(p => p.Kind == "lan" && !p.IPv6 && p.Values.Contains("192.168.0.0/16") && p.Values.Contains("255.255.255.255/32")),
        "kill switch: VPN program and local network (router, DNS, DHCP) allowed");
    Console.WriteLine($"      kill switch now: {(KillSwitch.Read().On ? "on" : "off")}");

    // A firewall rule that doesn't exist must read as "none", not as an error (that error stopped "Turn on").
    var find = typeof(KillSwitch).GetMethod("FindLegacyRule", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
    object policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true)!)!;
    object? missing = null;
    Exception? findError = null;
    try { missing = find.Invoke(null, new[] { policy, "Claude IP Guard test rule that does not exist" }); }
    catch (System.Reflection.TargetInvocationException ex) { findError = ex.InnerException; }
    Check(findError == null && missing == null, "kill switch: missing old firewall rule reads as none" + (findError != null ? ": " + findError.Message : ""));
}

// Time zone: IP location -> Windows time zone (dry run, the real time zone is not changed here)
Check(TimeZoneSync.ToWindowsId("Europe/London") == "GMT Standard Time", "England (Europe/London) -> GMT Standard Time");
Check(TimeZoneSync.ToWindowsId("Asia/Tehran") == "Iran Standard Time", "Iran (Asia/Tehran) -> Iran Standard Time");
Check(TimeZoneSync.ToWindowsId("America/New_York") == "Eastern Standard Time", "New York -> Eastern Standard Time");
Check(TimeZoneSync.ToWindowsId("Not/AZone") == null && TimeZoneSync.ToWindowsId(null) == null, "unknown time zone -> nothing");
{
    var tzs = new TimeZoneSync(dryRun: true);
    var target = TimeZoneInfo.Local.Id == "Tokyo Standard Time" ? "Europe/Paris" : "Asia/Tokyo";
    var first = tzs.Apply(target);
    var second = tzs.Apply(target);
    Check(first.Outcome == TzOutcome.Changed && second.Outcome == TzOutcome.AlreadySet, "time zone changed once, then left alone");
    Check(tzs.Apply(null).Outcome == TzOutcome.Unknown, "no time zone from the IP service: nothing changed");
}

// Browser data: fake Chrome + Firefox profiles in a temp folder (real browsers are only read, never cleaned)
{
    var root = Path.Combine(tempData, "browsers");
    if (Directory.Exists(root)) Directory.Delete(root, true);
    var local = Path.Combine(root, "Local");
    var roaming = Path.Combine(root, "Roaming");
    void Put(string path, string text) { Directory.CreateDirectory(Path.GetDirectoryName(path)!); File.WriteAllText(path, text); }

    var chrome = Path.Combine(local, @"Google\Chrome\User Data");
    Put(Path.Combine(chrome, "Local State"),
        """{"variations_country":"gb","variations_permanent_consistency_country":["156.0","ir"],"profile":{"info_cache":{"Default":{"name":"Person 1"}}},"keep_me":1}""");
    var cp = Path.Combine(chrome, "Default");
    Put(Path.Combine(cp, "Preferences"),
        """{"profile":{"content_settings":{"exceptions":{"geolocation":{"https://maps.example,*":{"setting":1}},"cookies":{"a":1}}}},"keep_me":2}""");
    Put(Path.Combine(cp, @"Cache\Cache_Data\f_000001"), new string('x', 5000));
    void CookieDb(string path, bool firefox, params (string Host, string Name)[] cookies)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Pooling=False");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = firefox
            ? "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, host TEXT, name TEXT, value TEXT)"
            : "CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB)";
        cmd.ExecuteNonQuery();
        foreach (var (host, name) in cookies)
        {
            cmd.CommandText = firefox ? "INSERT INTO moz_cookies (host, name, value) VALUES ($h, $n, 'v')" : "INSERT INTO cookies (host_key, name, value) VALUES ($h, $n, 'v')";
            cmd.Parameters.Clear();
            cmd.Parameters.AddWithValue("$h", host);
            cmd.Parameters.AddWithValue("$n", name);
            cmd.ExecuteNonQuery();
        }
    }
    List<string> CookieNames(string path, bool firefox)
    {
        using var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Pooling=False;Mode=ReadOnly");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = firefox ? "SELECT name FROM moz_cookies ORDER BY name" : "SELECT name FROM cookies ORDER BY name";
        var names = new List<string>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) names.Add(r.GetString(0));
        return names;
    }
    CookieDb(Path.Combine(cp, @"Network\Cookies"), false,
        (".booking.com", "country_code"), (".weather.example", "geo_city"), (".shop.example", "currency"),
        (".github.com", "user_session"), (".google.com", "SID"), ("www.google.com", "__Secure-1PSID"), (".news.example", "_ga"));
    Put(Path.Combine(cp, @"Local Storage\leveldb\000004.log"), "xx_https://web.telegram.org\0\u0001token");
    Put(Path.Combine(cp, "History"), "history");
    Put(Path.Combine(cp, @"Local Storage\leveldb\000003.log"), "storage");
    Put(Path.Combine(cp, @"IndexedDB\https_site.example_0.indexeddb.leveldb\000003.log"), "site idb");
    Put(Path.Combine(cp, @"IndexedDB\chrome-extension_abc_0.indexeddb.leveldb\000003.log"), "extension idb");
    Put(Path.Combine(cp, "Login Data"), "passwords");
    Put(Path.Combine(cp, "Bookmarks"), "bookmarks");

    var fp = Path.Combine(roaming, @"Mozilla\Firefox\Profiles\abc.default-release");
    Put(Path.Combine(fp, "prefs.js"), "user_pref(\"browser.search.region\", \"IR\");\r\nuser_pref(\"browser.startup.page\", 3);\r\n");
    CookieDb(Path.Combine(fp, "cookies.sqlite"), true, (".weather.example", "loc"), (".mail.example", "sessionid"));
    Put(Path.Combine(fp, @"storage\default\https+++site.example\ls\data.sqlite"), "site");
    Put(Path.Combine(fp, @"storage\default\moz-extension+++abc\idb\x.sqlite"), "extension");
    Put(Path.Combine(fp, "places.sqlite"), "bookmarks and history");
    Put(Path.Combine(local, @"Mozilla\Firefox\Profiles\abc.default-release\cache2\entries\ABC"), new string('y', 3000));

    var scanner = new BrowserDataScanner(local, roaming);
    var found = scanner.Scan("GB");
    BrowserDataItem? Find(string browser, BrowserDataKind kind) => found.FirstOrDefault(i => i.Browser.Name == browser && i.Kind == kind);
    var chromeCountry = Find("Google Chrome", BrowserDataKind.CountryMemory);
    Check(scanner.FindBrowsers().Select(b => b.Name).SequenceEqual(new[] { "Google Chrome", "Mozilla Firefox" }), "browser data: finds the fake Chrome and Firefox");
    Check(chromeCountry is { Risk: BrowserDataRisk.Problem } && chromeCountry.Countries.SequenceEqual(new[] { "GB", "IR" }),
        "browser data: Chrome remembers Iran while IP is UK -> problem");
    Check(Find("Google Chrome", BrowserDataKind.LocationPermissions) is { Count: 1, Risk: BrowserDataRisk.Warning }, "browser data: 1 site allowed to see location");
    Check(new[] { BrowserDataKind.Cache, BrowserDataKind.SiteStorage, BrowserDataKind.Cookies, BrowserDataKind.History }
        .All(k => Find("Google Chrome", k) != null), "browser data: Chrome cache, site storage, cookies, history found");
    Check(Find("Google Chrome", BrowserDataKind.Cache)!.ProfileName == "Person 1", "browser data: profile shown by its name");
    Check(Find("Mozilla Firefox", BrowserDataKind.CountryMemory) is { Risk: BrowserDataRisk.Problem } &&
          Find("Mozilla Firefox", BrowserDataKind.Cache) != null && Find("Mozilla Firefox", BrowserDataKind.Cookies) != null,
        "browser data: Firefox region, cache, cookies found");
    Check(scanner.Scan("IR").First(i => i.Kind == BrowserDataKind.CountryMemory && i.Browser.Name == "Mozilla Firefox").Risk == BrowserDataRisk.Info,
        "browser data: remembered country = IP country -> not a problem");

    // Location cookies only: every sign-in cookie must survive.
    var chromeLoc = Find("Google Chrome", BrowserDataKind.LocationCookies);
    Check(chromeLoc is { Count: 3, CanSignOut: false } && chromeLoc.Sites.SequenceEqual(new[] { "booking.com", "shop.example", "weather.example" }),
        "browser data: 3 location cookies found (country_code, geo_city, currency)");
    var chromeAll = Find("Google Chrome", BrowserDataKind.Cookies);
    Check(chromeAll is { CanSignOut: true, SiteTotal: 6 } && chromeAll.Sites.SequenceEqual(new[] { "github.com", "google.com" }),
        "browser data: all cookies -> sign-out list is exactly github.com, google.com");
    Check(chromeAll!.OtherSites.SequenceEqual(new[] { "booking.com", "news.example", "shop.example", "weather.example" }),
        "browser data: all cookies -> the other 4 cookie sites are listed too");
    Check(Find("Google Chrome", BrowserDataKind.SiteStorage) is { CanSignOut: true } storageItem &&
          storageItem.Sites.Contains("web.telegram.org") && storageItem.Sites.Contains("site.example"),
        "browser data: site storage lists its sites (web.telegram.org, site.example)");
    var cacheOnly = scanner.Clean(new[] { Find("Mozilla Firefox", BrowserDataKind.Cache)! });
    Check(cacheOnly.Cleaned == 1 && !Directory.Exists(Path.Combine(local, @"Mozilla\Firefox\Profiles\abc.default-release\cache2"))
        && File.Exists(Path.Combine(fp, "cookies.sqlite")) && File.Exists(Path.Combine(fp, "places.sqlite"))
        && Directory.Exists(Path.Combine(cp, "Cache")), "Firefox cache only leaves cookies, bookmarks and Chrome intact");
    found = scanner.Scan("GB");
    var locOnly = scanner.Clean(found.Where(i => i.Kind == BrowserDataKind.LocationCookies));
    Check(locOnly.Cleaned == 2, "browser data: location cookies cleared in Chrome and Firefox");
    Check(CookieNames(Path.Combine(cp, @"Network\Cookies"), false).ToHashSet().SetEquals(new[] { "SID", "_ga", "__Secure-1PSID", "user_session" }),
        "browser data: Chrome sign-in cookies kept (SID, __Secure-1PSID, user_session)");
    Check(CookieNames(Path.Combine(fp, "cookies.sqlite"), true).SequenceEqual(new[] { "sessionid" }), "browser data: Firefox sign-in cookie kept");
    Check(scanner.Scan("GB").All(i => i.Kind != BrowserDataKind.LocationCookies), "browser data: no location cookies left");
    found = scanner.Scan("GB");

    var result = scanner.Clean(found);
    Check(result.Cleaned == found.Count && result.FilesSkipped == 0, $"browser data: cleared {result.Cleaned}/{found.Count} items");
    var state = File.ReadAllText(Path.Combine(chrome, "Local State"));
    Check(!state.Contains("variations_country") && !state.Contains("variations_permanent") && state.Contains("keep_me"), "browser data: Chrome country removed, other settings kept");
    var prefs = File.ReadAllText(Path.Combine(cp, "Preferences"));
    Check(!prefs.Contains("maps.example") && prefs.Contains("\"cookies\":{\"a\":1}") && prefs.Contains("keep_me"), "browser data: location permission removed, other settings kept");
    Check(!Directory.Exists(Path.Combine(cp, "Cache")) && !File.Exists(Path.Combine(cp, @"Network\Cookies")) && !File.Exists(Path.Combine(cp, "History")),
        "browser data: Chrome cache, cookies, history deleted");
    Check(File.Exists(Path.Combine(cp, "Login Data")) && File.Exists(Path.Combine(cp, "Bookmarks")) &&
          Directory.Exists(Path.Combine(cp, @"IndexedDB\chrome-extension_abc_0.indexeddb.leveldb")) &&
          !Directory.Exists(Path.Combine(cp, @"IndexedDB\https_site.example_0.indexeddb.leveldb")),
        "browser data: passwords, bookmarks, extension data kept");
    var ffPrefs = File.ReadAllText(Path.Combine(fp, "prefs.js"));
    Check(!ffPrefs.Contains("region") && ffPrefs.Contains("browser.startup.page"), "browser data: Firefox region removed, other prefs kept");
    Check(File.Exists(Path.Combine(fp, "places.sqlite")) && Directory.Exists(Path.Combine(fp, @"storage\default\moz-extension+++abc")) &&
          !Directory.Exists(Path.Combine(fp, @"storage\default\https+++site.example")) && !File.Exists(Path.Combine(fp, "cookies.sqlite")),
        "browser data: Firefox bookmarks + extension data kept, site data deleted");
    Check(scanner.Scan("GB").Count == 0, "browser data: nothing left after clearing");

    // Read-only look at this PC's real browsers.
    var real = new BrowserDataScanner().Scan("GB");
    foreach (var g in real.GroupBy(i => i.Browser.Name))
        Console.WriteLine($"      real {g.Key}: " + string.Join(", ", g.GroupBy(i => i.Kind).Select(k =>
            k.Key + (k.Key == BrowserDataKind.CountryMemory ? "=" + string.Join("/", k.SelectMany(i => i.Countries)) : $" {k.Sum(i => i.Bytes) / 1048576} MB"))));
}

// 3. Live IP lookup
using (var geo = new GeoIpService())
{
    try
    {
        var r = await geo.LocateAsync(false, CancellationToken.None);
        Console.WriteLine($"      live result: {r.Ip} -> {r.CountryName} ({r.CountryCode}), {r.City}, via {r.Provider}");
        Check(r.CountryCode.Length == 2, "live IP + country lookup");
        // Direct path: IP and country both without any proxy (the case that failed after switching v2ray -> OpenVPN).
        using (var geoDirect = new GeoIpService())
        {
            var d = await geoDirect.LocateAsync(true, CancellationToken.None);
            Console.WriteLine($"      direct path: {d.Ip} -> {d.CountryName} ({d.CountryCode}) via {d.Provider}");
            Check(d.CountryCode.Length == 2, "live direct-path IP + country lookup (no proxy at all)");
        }
        var liveTz = TimeZoneSync.ToWindowsId(r.TimeZone);
        Console.WriteLine($"      live time zone: {r.TimeZone ?? "(none)"} -> {liveTz ?? "(none)"}; Windows now: {TimeZoneInfo.Local.Id}");
        Check(liveTz != null, "live lookup gives a time zone Windows knows");
        var sw = Stopwatch.StartNew();
        await geo.LocateAsync(false, CancellationToken.None);
        Console.WriteLine($"      second (cached country) lookup took {sw.ElapsedMilliseconds} ms");
    }
    catch (Exception ex)
    {
        Check(false, "live IP + country lookup: " + ex.Message);
    }
}

// 4. Use an isolated copy so the guard never targets the user's Notepad windows.
async Task TestNotepad()
{
    var testName = "np" + Guid.NewGuid().ToString("N")[..12];
    var dir = Directory.CreateTempSubdirectory(testName);
    string CopyNotepad(DirectoryInfo folder, string name)
    {
        var target = Path.Combine(folder.FullName, name + ".exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "notepad.exe"), target);
        foreach (var locale in Directory.EnumerateDirectories(Environment.SystemDirectory, "??-??"))
        {
            var mui = Path.Combine(locale, "notepad.exe.mui");
            if (File.Exists(mui))
                File.Copy(mui, Path.Combine(folder.CreateSubdirectory(Path.GetFileName(locale)).FullName, name + ".exe.mui"));
        }
        return target;
    }
    var exe = CopyNotepad(dir, testName);
    Process? pad = null;
    void StartTestNotepad()
    {
        if (pad is { HasExited: false }) throw new InvalidOperationException("Previous test Notepad is still running");
        pad?.Dispose();
        pad = Process.Start(new ProcessStartInfo(exe) { UseShellExecute = false, WindowStyle = ProcessWindowStyle.Hidden })!;
    }
    async Task<bool> NotepadAliveAfter(int ms)
    {
        await Task.Delay(ms);
        return pad is { HasExited: false };
    }
    try
    {
        var guard = new ProcessGuard();
        foreach (var name in new[] { "Gemini", "Antigravity", "Antigravity IDE" })
        {
            var folder = dir.CreateSubdirectory(name == "Gemini" ? @"Google\Gemini\app-1.10.4" : @"Programs\" + name);
            var fake = CopyNotepad(folder, name);
            using var probe = Process.Start(new ProcessStartInfo(fake) { UseShellExecute = false, WindowStyle = ProcessWindowStyle.Hidden })!;
            try
            {
                await Task.Delay(400);
                var target = guard.FindTargets(new AppSettings { KillCli = false }).SingleOrDefault(t => t.Pid == probe.Id);
                Check(target?.App == name && target.Kind == TargetKind.Desktop, $"Notepad identified as {name}");
                Check(!guard.FindTargets(new AppSettings { KillDesktopApp = false }).Any(t => t.Pid == probe.Id),
                    $"{name} ignored with desktop disabled");
                Check(target != null && ProcessGuard.CloseTarget(target) && probe.WaitForExit(3000), $"closed simulated {name}");
            }
            finally { if (!probe.HasExited) { probe.Kill(); probe.WaitForExit(3000); } }
        }
        Check(ProcessGuard.DesktopAppName("chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe") == null &&
              ProcessGuard.DesktopAppName("gemini", @"C:\tools\gemini.exe") == null, "unrelated browser and CLI left alone");

        var settings = new AppSettings { AllowedCountries = new() { "GB", "US", "CA", "DE" } };
        var locator = new SimulatedLocator("FR", false);
        using var engine = new GuardEngine(() => settings, locator, new ProcessGuard(new[] { testName }), new TimeZoneSync(dryRun: true));
        var log = new List<string>();
        engine.Activity += e => log.Add(Loc.Instance.Format(e.Key, e.Args));

        StartTestNotepad();
        await Task.Delay(800);
        Check(pad is { HasExited: false }, "test Notepad running before enforcement");
        engine.Start();
        Check(!await NotepadAliveAfter(3000), "France (not picked): target closed");
        StartTestNotepad();
        Check(!await NotepadAliveAfter(2500), "relaunched target closed again while blocked");

        locator.Country = "US";
        engine.CheckNow();
        await Task.Delay(1000);
        StartTestNotepad();
        Check(await NotepadAliveAfter(3000), "United States (picked): target left running");

        locator.Country = "CA";
        engine.CheckNow();
        Check(await NotepadAliveAfter(2500), "Canada (picked): target left running");

        locator.Country = "DE";
        engine.CheckNow();
        Check(await NotepadAliveAfter(2500), "Germany (picked): target left running");

        locator.Fail = true;
        engine.CheckNow();
        Check(!await NotepadAliveAfter(3000), "lookup failure + fail-safe: target closed");

        settings.FailSafeBlock = false;
        StartTestNotepad();
        Check(await NotepadAliveAfter(2500), "lookup failure without fail-safe: target left running");
        settings.FailSafeBlock = true;

        engine.Pause();
        Check(await NotepadAliveAfter(2500), "paused: target left running");
        engine.Resume();
        Check(!await NotepadAliveAfter(2500), "resumed: target closed");
        Check(engine.KillCount >= 4, $"kill counter = {engine.KillCount}");
        Check(log.Any(l => l.StartsWith("Time zone set") && l.Contains("Paris") && l.Contains("France")), "engine: France IP -> Paris time zone");
        Check(log.Any(l => l.StartsWith("Time zone set") && l.Contains("Eastern Time")), "engine: USA IP -> US Eastern time zone");
        Check(log.Any(l => l.StartsWith("Time zone set") && l.Contains("Berlin")), "engine: Germany IP -> Berlin time zone");

        // Proxy mode: desktop app through the proxy (Germany, allowed), Claude Code goes out directly (Iran, not allowed).
        locator.Fail = false;
        locator.Country = "DE";
        locator.DirectCountry = "IR";
        engine.CheckNow();
        await Task.Delay(1500);
        Check(!engine.BlockDesktop && engine.BlockCli && engine.State == GuardState.Blocked,
            "proxy mode: desktop app allowed (proxy in Germany), Claude Code blocked (direct from Iran)");
        Check(log.Any(l => l.StartsWith("Terminal connection blocked") && l.Contains("Iran")), "proxy mode: Claude Code's direct path logged");
        locator.DirectCountry = null;
        engine.CheckNow();
        await Task.Delay(1500);
        Check(!engine.ShouldBlock && !engine.CliPathDiffers, "no proxy: one path again, allowed");

        Console.WriteLine("      activity log:");
        foreach (var line in log) Console.WriteLine("        " + line);

    }
    finally
    {
        if (pad is { HasExited: false }) { pad.Kill(); pad.WaitForExit(3000); }
        pad?.Dispose();
        dir.Delete(true);
    }
}
await TestNotepad();

// 5. Render the dashboard (English + Persian) to PNG files
var shotDir = args.Length > 0 ? args[0] : null;
if (shotDir != null)
{
    var thread = new Thread(() =>
    {
        try
        {
            var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            app.Resources = new ResourceDictionary { Source = new Uri("pack://application:,,,/ClaudeIpGuard;component/UI/Theme.xaml") };
            // Like the real app: code after "await" comes back to the UI thread.
            SynchronizationContext.SetSynchronizationContext(
                new System.Windows.Threading.DispatcherSynchronizationContext(System.Windows.Threading.Dispatcher.CurrentDispatcher));
            var uiSettings = new AppSettings { AllowedCountries = new() { "GB", "US", "CA", "DE" } };
            var host = new FakeHost(uiSettings);
            var uiEngine = new GuardEngine(() => uiSettings, new SimulatedLocator("DE", false), new ProcessGuard(new[] { "no-such-process" }));
            var vm = new MainViewModel(uiEngine, host, testMode: false);
            var win = new MainWindow(vm, host) { Left = -20000, Top = -20000, ShowActivated = false, Width = 1040, Height = 700 };
            win.Show();
            uiEngine.Start();
            Pump(2500);
            Save(win, Path.Combine(shotDir, "dashboard-en.png"));
            win.NavSettings.IsChecked = true;
            Pump(300);
            foreach (var r in vm.Editor.Picker.Regions.Take(2)) r.IsExpanded = true;
            Pump(300);
            win.PageSettings.ScrollToVerticalOffset(330);
            Pump(300);
            Save(win, Path.Combine(shotDir, "settings-en.png"));
            vm.Editor.Picker.SearchText = "korea";
            Pump(300);
            Save(win, Path.Combine(shotDir, "settings-search.png"));
            vm.Editor.Picker.SearchText = "";
            Loc.Instance.Language = "fa";
            Pump(400);
            Save(win, Path.Combine(shotDir, "settings-fa.png"));
            Loc.Instance.Language = "en";
            win.NavActivity.IsChecked = true;
            Pump(300);
            Save(win, Path.Combine(shotDir, "activity-en.png"));
            win.NavPrivacy.IsChecked = true;   // starts the leak check automatically
            var waitUntil = DateTime.Now.AddSeconds(40);
            Pump(500);
            while (!vm.Privacy.CanRun && DateTime.Now < waitUntil) Pump(300);
            Pump(300);
            Console.WriteLine($"      leak check: {vm.Privacy.Summary}");
            foreach (var item in vm.Privacy.Items) Console.WriteLine($"        [{item.StatusText}] {item.Title}: {item.Detail}");
            if (vm.Privacy.Items.Count < 8) throw new Exception($"leak check returned only {vm.Privacy.Items.Count} items");
            Save(win, Path.Combine(shotDir, "privacy-en.png"));
            Loc.Instance.Language = "fa";
            Pump(400);
            Save(win, Path.Combine(shotDir, "privacy-fa.png"));
            Loc.Instance.Language = "en";
            // Browser data page (reads this PC's real browsers; nothing is cleared)
            win.NavBrowser.IsChecked = true;
            Pump(500);
            waitUntil = DateTime.Now.AddSeconds(40);
            while ((!vm.BrowserData.CanAct || !vm.BrowserData.HasRun) && DateTime.Now < waitUntil) Pump(300);
            Pump(500);
            Console.WriteLine($"      browser data: {vm.BrowserData.Summary}");
            Console.WriteLine($"      banner: {vm.BrowserData.BannerText}");
            Save(win, Path.Combine(shotDir, "browser-en.png"));
            Loc.Instance.Language = "fa";
            Pump(400);
            Save(win, Path.Combine(shotDir, "browser-fa.png"));
            Loc.Instance.Language = "en";
            win.NavDashboard.IsChecked = true;
            Pump(400);
            Save(win, Path.Combine(shotDir, "dashboard-banner-en.png"));
            Loc.Instance.Language = "fa";
            win.NavDashboard.IsChecked = true;
            uiEngine.Pause();
            Pump(500);
            Save(win, Path.Combine(shotDir, "dashboard-fa-paused.png"));
            Loc.Instance.Language = "en";
            uiEngine.Dispose();
            win.AllowClose = true;
            win.Close();
            Console.WriteLine("PASS  UI rendered to " + shotDir);
        }
        catch (Exception ex)
        {
            Console.WriteLine("FAIL  UI render: " + ex);
            failures++;
        }
    });
    thread.SetApartmentState(ApartmentState.STA);
    thread.Start();
    thread.Join();
}

Console.WriteLine(failures == 0 ? "ALL TESTS PASSED" : $"{failures} TEST(S) FAILED");
return failures == 0 ? 0 : 1;

static void Pump(int ms)
{
    var end = DateTime.Now.AddMilliseconds(ms);
    while (DateTime.Now < end)
    {
        var frame = new System.Windows.Threading.DispatcherFrame();
        System.Windows.Threading.Dispatcher.CurrentDispatcher.BeginInvoke(
            System.Windows.Threading.DispatcherPriority.Background, new Action(() => frame.Continue = false));
        System.Windows.Threading.Dispatcher.PushFrame(frame);
        Thread.Sleep(30);
    }
}

static void Save(Window win, string path)
{
    var content = (FrameworkElement)win.Content;
    var dpi = VisualTreeHelper.GetDpi(content);
    var rtb = new RenderTargetBitmap((int)(content.ActualWidth * dpi.DpiScaleX), (int)(content.ActualHeight * dpi.DpiScaleY),
        dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
    content.UpdateLayout();
    rtb.Render(content);
    BitmapSource img = rtb;
    // RenderTargetBitmap draws right-to-left content mirrored; flip it back.
    if (win.FlowDirection == FlowDirection.RightToLeft)
        img = new TransformedBitmap(rtb, new ScaleTransform(-1, 1));
    var enc = new PngBitmapEncoder();
    enc.Frames.Add(BitmapFrame.Create(img));
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    using var fs = File.Create(path);
    enc.Save(fs);
}

sealed class FakeHost : IAppHost
{
    public FakeHost(AppSettings s) => Settings = s;
    public AppSettings Settings { get; }
    public bool VerifyPassword(Window? owner, string reasonKey) => true;
    public bool ChangePassword(Window? owner) => true;
    public void SaveSettings(AppSettings settings) { }
    public void SaveLanguage(string language) { }
    public void RequestExit(Window? owner) { }
}
