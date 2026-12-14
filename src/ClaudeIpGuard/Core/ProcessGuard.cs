using System.ComponentModel;
using System.Diagnostics;
using System.ServiceProcess;
using System.Runtime.InteropServices;
using System.Text;

namespace ClaudeIpGuard.Core;

public enum TargetKind { Desktop, Cli, Custom }

public sealed record TargetProcess(int Pid, string Name, TargetKind Kind, string App = "claude");

public sealed record KillReport(TargetKind Kind, string Name, int Count);

/// <summary>Finds and closes protected desktop apps and their command-line clients.</summary>
public sealed class ProcessGuard
{
    public const string DesktopServiceName = "CoworkVMService";

    readonly string[]? _overrideTargets;
    DateTime _nextServiceAttempt = DateTime.MinValue;

    /// <summary>Raised when Windows refuses to stop the desktop app's service (needs admin).</summary>
    public event Action<string>? ServiceStopDenied;

    /// <param name="overrideTargets">Test mode: close these process names instead of Claude (e.g. "notepad").</param>
    public ProcessGuard(IEnumerable<string>? overrideTargets = null)
    {
        _overrideTargets = overrideTargets?
            .Select(n => n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? n[..^4] : n)
            .ToArray();
    }

    public IReadOnlyList<KillReport> KillTargets(AppSettings settings)
    {
        var counts = new Dictionary<(TargetKind, string), int>();
        // Desktop first: killing its process tree also closes the Claude Code it started.
        foreach (var target in FindTargets(settings).OrderBy(t => t.Kind))
        {
            try
            {
                if (!CloseTarget(target)) continue;
                var key = (target.Kind, target.Kind == TargetKind.Custom ? target.Name : target.App);
                counts[key] = counts.GetValueOrDefault(key) + 1;
            }
            catch (ArgumentException)
            {
                // Already gone (closed together with its parent).
            }
            catch (Exception ex)
            {
                CrashLog.Write($"Could not close {target.Name} (pid {target.Pid})", ex);
            }
        }

        if (_overrideTargets == null && settings.KillDesktopApp && StopDesktopService() > 0)
        {
            var key = (TargetKind.Desktop, "claude");
            counts[key] = counts.GetValueOrDefault(key) + 1;
        }

        return counts.Select(kv => new KillReport(kv.Key.Item1, kv.Key.Item2, kv.Value)).ToList();
    }

    internal static bool CloseTarget(TargetProcess target)
    {
        using var p = Process.GetProcessById(target.Pid);
        if (p.HasExited || !p.ProcessName.Equals(target.Name, StringComparison.OrdinalIgnoreCase)) return false;
        if (target.App == "Codex" && target.Name.Equals("node", StringComparison.OrdinalIgnoreCase)
            && !IsCodexLauncher(NodeCommandLine(p.Id) ?? "")) return false;
        using var shell = target.App == "Codex" && target.Kind == TargetKind.Cli ? LaunchingShell(p) : null;
        p.Kill(entireProcessTree: true);
        // Never kill a terminal host or the shell's other child processes.
        if (shell != null && !shell.HasExited) shell.Kill();
        return true;
    }

    static Process? LaunchingShell(Process child)
    {
        Process? parent = null;
        try
        {
            // PROCESS_BASIC_INFORMATION ends with the process and parent IDs.
            var info = new byte[6 * IntPtr.Size];
            if (NtQueryInformationProcess(child.Handle, 0, info, info.Length, out _) != 0)
                return null;
            parent = Process.GetProcessById(BitConverter.ToInt32(info, 5 * IntPtr.Size));
            if (parent.SessionId == child.SessionId && parent.StartTime <= child.StartTime &&
                parent.ProcessName.ToLowerInvariant() is "cmd" or "powershell" or "pwsh" or "bash" or "sh" or "zsh" or "fish" or "nu")
                return parent;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            // A missing or inaccessible parent must not prevent closing Codex itself.
        }
        parent?.Dispose();
        return null;
    }

    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr process, int infoClass, [Out] byte[]? info,
        int length, out int returned);

    public List<TargetProcess> FindTargets(AppSettings settings)
    {
        var list = new List<TargetProcess>();

        if (_overrideTargets != null)
        {
            foreach (var name in _overrideTargets)
                foreach (var p in Process.GetProcessesByName(name))
                    using (p) list.Add(new TargetProcess(p.Id, name, TargetKind.Custom));
            return list;
        }

        if (settings.KillDesktopApp || settings.KillCli)
        {
            // Look at every process, not only claude.exe: the desktop app also starts helpers with
            // other names from its install folder, and all of them must go (as in Task Manager).
            int self = Environment.ProcessId;
            foreach (var p in Process.GetProcesses())
            {
                using (p)
                {
                    try
                    {
                        // Session 0 = Windows services (e.g. cowork-svc.exe). Those are stopped through
                        // the service manager in StopDesktopService, not killed.
                        if (p.Id == self || p.Id <= 4 || p.SessionId == 0) continue;
                        bool namedClaude = p.ProcessName.Equals("claude", StringComparison.OrdinalIgnoreCase);
                        var path = GetImagePath(p.Id);
                        var desktop = DesktopAppName(p.ProcessName, path);
                        if (p.ProcessName.Equals("codex", StringComparison.OrdinalIgnoreCase))
                        {
                            // The desktop installation also exposes its binary on PATH.
                            using var shell = desktop == null ? null : LaunchingShell(p);
                            if (desktop == null || shell != null)
                            {
                                if (settings.KillCli)
                                    list.Add(new TargetProcess(p.Id, p.ProcessName, TargetKind.Cli, "Codex"));
                                continue;
                            }
                        }
                        if (desktop is string app)
                        {
                            if (settings.KillDesktopApp)
                                list.Add(new TargetProcess(p.Id, p.ProcessName, TargetKind.Desktop, app));
                            continue;
                        }
                        if (settings.KillCli && p.ProcessName.Equals("node", StringComparison.OrdinalIgnoreCase)
                            && NodeCommandLine(p.Id) is string cmd)
                        {
                            if (IsCodexLauncher(cmd))
                                list.Add(new TargetProcess(p.Id, p.ProcessName, TargetKind.Cli, "Codex"));
                            else if (IsClaudeCliCommandLine(cmd))
                                list.Add(new TargetProcess(p.Id, p.ProcessName, TargetKind.Cli));
                            continue;
                        }
                        if (path == null && !namedClaude) continue;

                        TargetKind kind;
                        if (path == null)
                            kind = settings.KillDesktopApp ? TargetKind.Desktop : TargetKind.Cli;
                        else if (IsDesktopPath(path))
                            kind = TargetKind.Desktop;
                        else if (IsDesktopBundledCliPath(path))
                            kind = settings.KillDesktopApp ? TargetKind.Desktop : TargetKind.Cli;
                        else if (namedClaude)
                            kind = TargetKind.Cli;
                        else
                            continue;

                        if ((kind == TargetKind.Desktop && settings.KillDesktopApp) ||
                            (kind == TargetKind.Cli && settings.KillCli))
                            list.Add(new TargetProcess(p.Id, p.ProcessName, kind));
                    }
                    catch (InvalidOperationException)
                    {
                        // Exited while we were looking at it.
                    }
                }
            }
        }

        return list;
    }

    public static string? DesktopAppName(string name, string? path)
    {
        // Codex can ship ChatGPT.exe. Check the package before the executable name.
        const StringComparison ci = StringComparison.OrdinalIgnoreCase;
        if (path != null)
        {
            // Match only the Google app installation, not Gemini CLI, Chrome or WebView2 in general.
            if (path.Contains(@"\Google\Gemini\app-", ci) ||
                (name.Equals("Gemini", ci) && path.Contains(@"\Google\Gemini\", ci))) return "Gemini";
            if (path.Contains(@"\Programs\Antigravity IDE\", ci) ||
                path.Contains(@"\Program Files\Antigravity IDE\", ci)) return "Antigravity IDE";
            if (path.Contains(@"\Programs\Antigravity\", ci) ||
                path.Contains(@"\Program Files\Antigravity\", ci))
                return name.Equals("Antigravity IDE", ci) ? "Antigravity IDE" : "Antigravity";
            if (path.Contains(@"\WindowsApps\OpenAI.Codex_", ci) ||
                path.Contains(@"\AppData\Local\OpenAI\Codex\bin\", ci) ||
                path.Contains(@"\Programs\Codex\", ci)) return "Codex";
            if (path.Contains(@"\WindowsApps\OpenAI.ChatGPT-Desktop_", ci) ||
                path.Contains(@"\WindowsApps\OpenAI.ChatGPT_", ci) ||
                path.Contains(@"\Programs\ChatGPT\", ci)) return "ChatGPT";
        }
        if (name.Equals("Antigravity", ci)) return "Antigravity";
        if (name.Equals("Antigravity IDE", ci)) return "Antigravity IDE";
        if (name.Equals("ChatGPT", ci)) return "ChatGPT";
        if (name.Equals("Codex", ci) && (path == null || path.EndsWith(@"\app\codex.exe", ci) || path.EndsWith(@"\Codex\codex.exe", ci)))
            return "Codex";
        return null;
    }

    public static bool IsDesktopPath(string path) =>
        path.Contains(@"\WindowsApps\Claude_", StringComparison.OrdinalIgnoreCase) ||   // Microsoft Store / MSIX
        path.Contains(@"\AnthropicClaude\", StringComparison.OrdinalIgnoreCase) ||      // classic installer
        path.Contains(@"\Programs\Claude\", StringComparison.OrdinalIgnoreCase);

    /// <summary>The Claude Code copy that the desktop app downloads and runs (%AppData%\Claude\claude-code\...,
    /// newer versions %LocalAppData%\Claude-Data\claude_...\claude-code\...).</summary>
    public static bool IsDesktopBundledCliPath(string path) =>
        path.Contains(@"\AppData\Roaming\Claude\", StringComparison.OrdinalIgnoreCase) ||
        path.Contains(@"\AppData\Local\Claude-Data\", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The desktop app's background Windows service (Cowork VM). Only an admin may stop a service,
    /// so when Windows refuses we report it once and retry later instead of every second.
    /// </summary>
    int StopDesktopService()
    {
        if (DateTime.UtcNow < _nextServiceAttempt) return 0;
        try
        {
            using var sc = new ServiceController(DesktopServiceName);
            var status = sc.Status; // throws if the service is not installed
            if (status is ServiceControllerStatus.Stopped or ServiceControllerStatus.StopPending) return 0;
            sc.Stop();
            return 1;
        }
        catch (InvalidOperationException ex) when (ex.InnerException is Win32Exception { NativeErrorCode: 5 })
        {
            _nextServiceAttempt = DateTime.UtcNow.AddMinutes(10);
            try { ServiceStopDenied?.Invoke(DesktopServiceName); }
            catch (Exception cbEx) { CrashLog.Write("ServiceStopDenied handler failed", cbEx); }
        }
        catch (InvalidOperationException)
        {
            // Not installed (older desktop app or no Cowork): check again in a minute.
            _nextServiceAttempt = DateTime.UtcNow.AddMinutes(1);
        }
        catch (Exception ex)
        {
            _nextServiceAttempt = DateTime.UtcNow.AddMinutes(1);
            CrashLog.Write($"Could not stop service {DesktopServiceName}", ex);
        }
        return 0;
    }

    // Match the npm entry point itself, never a mention in a prompt or script argument.
    internal static bool IsCodexLauncher(string cmd) =>
        System.Text.RegularExpressions.Regex.IsMatch(cmd.Replace('\\', '/'),
            """^\s*(?:"[^"]+"|\S+)\s+(?:"[^"]*/@openai/codex/bin/codex\.js"|\S*/@openai/codex/bin/codex\.js)(?:\s|$)""",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    public static bool IsClaudeCliCommandLine(string cmd) =>
        cmd.Contains("@anthropic-ai/claude-code", StringComparison.OrdinalIgnoreCase) ||
        cmd.Contains(@"@anthropic-ai\claude-code", StringComparison.OrdinalIgnoreCase);

    // Windows 10/11 ProcessCommandLineInformation returns a UNICODE_STRING followed by its text.
    internal static string? NodeCommandLine(int pid)
    {
        const int commandLine = 60;
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            int header = 2 * IntPtr.Size;
            NtQueryInformationProcess(handle, commandLine, null, 0, out int size);
            if (size <= header || size > 65536 + header) return null;
            var data = new byte[size];
            if (NtQueryInformationProcess(handle, commandLine, data, size, out _) != 0) return null;
            int length = BitConverter.ToUInt16(data);
            return length <= size - header ? Encoding.Unicode.GetString(data, header, length) : null;
        }
        finally { CloseHandle(handle); }
    }

    internal static string? GetImagePath(int pid)
    {
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            return QueryFullProcessImageName(handle, 0, sb, ref size) ? sb.ToString(0, size) : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    const uint ProcessQueryLimitedInformation = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder exeName, ref int size);

    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
}
