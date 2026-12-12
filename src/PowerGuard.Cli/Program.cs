using System.Diagnostics;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using PowerGuard.Cli;
using PowerGuard.Core.Ipc;

return await PgMain.RunAsync(args);

internal static class PgMain
{
    private const int ExitOk = 0, ExitError = 1, ExitUsage = 2, ExitDenied = 3, ExitUnavailable = 4;

    public static async Task<int> RunAsync(string[] args)
    {
        ParsedCommand cmd;
        try
        {
            cmd = CliParser.Parse(args, Process.GetCurrentProcess().SessionId);
        }
        catch (CliUsageException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return ExitUsage;
        }

        JsonObject? cmdArgs = cmd.Args;
        if (cmd.ConfigFile is not null)
        {
            try
            {
                cmdArgs = new JsonObject { ["config"] = JsonNode.Parse(await File.ReadAllTextAsync(cmd.ConfigFile)) };
            }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Could not read {cmd.ConfigFile}: {ex.Message}");
                return ExitError;
            }
        }

        try
        {
            await using var client = await PowerGuardClient.ConnectAsync(TimeSpan.FromSeconds(3));

            // Client-side gate: refuse to drive the service for anyone but the owner.
            if (cmd.Command != Commands.Ping)
            {
                var status = await client.SendAsync(Commands.Status);
                var me = WindowsIdentity.GetCurrent().User?.Value;
                if (!status.Ok || !string.Equals(status.Result?["ownerSid"]?.GetValue<string>(), me, StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine(RequestDispatcher.NotOwnerMessage);
                    return ExitDenied;
                }
                if (cmd.Command == Commands.Status) return Print(status, cmd);
            }

            var response = await client.SendAsync(cmd.Command, cmdArgs);
            if (!response.Ok && response.Error?.Code == IpcErrorCodes.CredentialRequired)
            {
                // RequireCredentialPrompt is on: the service checks the password itself (LogonUser).
                Console.Error.WriteLine(response.Error.Message);
                var password = ReadMaskedPassword($"Password for {WindowsIdentity.GetCurrent().Name}: ");
                if (password is null) return ExitError;
                var retryArgs = cmdArgs is null ? new JsonObject() : (JsonObject)cmdArgs.DeepClone();
                retryArgs["credential"] = new JsonObject { ["password"] = password };
                response = await client.SendAsync(cmd.Command, retryArgs);
            }
            return await HandleResponseAsync(response, cmd);
        }
        catch (PowerGuardAccessDeniedException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return ExitDenied;
        }
        catch (PowerGuardUnavailableException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return ExitUnavailable;
        }
    }

    private static async Task<int> HandleResponseAsync(IpcResponse response, ParsedCommand cmd)
    {
        if (response.Ok && cmd.OutputPath is not null && response.Result?["contentBase64"] is { } content)
        {
            await File.WriteAllBytesAsync(cmd.OutputPath, Convert.FromBase64String(content.GetValue<string>()));
            Console.WriteLine($"Saved {cmd.OutputPath}");
            return ExitOk;
        }
        return Print(response, cmd);
    }

    /// <summary>Reads a password without echoing it. Returns null if input is redirected or empty.</summary>
    private static string? ReadMaskedPassword(string prompt)
    {
        if (Console.IsInputRedirected) return null;
        Console.Error.Write(prompt);
        var sb = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Escape) { sb.Clear(); break; }
            if (key.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
            if (!char.IsControl(key.KeyChar)) sb.Append(key.KeyChar);
        }
        Console.Error.WriteLine();
        return sb.Length == 0 ? null : sb.ToString();
    }

    private static int Print(IpcResponse response, ParsedCommand cmd)
    {
        if (!response.Ok)
        {
            Console.Error.WriteLine($"{response.Error?.Code}: {response.Error?.Message}");
            foreach (var d in response.Error?.Details ?? new()) Console.Error.WriteLine($"  - {d}");
            return response.Error?.Code switch
            {
                IpcErrorCodes.Unauthorized => ExitDenied,
                IpcErrorCodes.CredentialRequired => ExitDenied,
                IpcErrorCodes.ElevationRequired => ExitDenied,
                _ => ExitError,
            };
        }

        if (cmd.Command == Commands.Status && response.Result is JsonObject s)
        {
            Console.WriteLine($"PowerGuard {s["version"]}");
            Console.WriteLine($"  Owner:          {s["ownerName"] ?? s["ownerSid"]}");
            Console.WriteLine($"  Up for:         {TimeSpan.FromSeconds(s["uptimeSeconds"]?.GetValue<long>() ?? 0):d\\.hh\\:mm\\:ss}");
            Console.WriteLine($"  Paused:         {s["paused"]}");
            Console.WriteLine($"  Pending action: {(s["pendingAction"] is null ? "none" : s["pendingAction"]!.ToJsonString())}");
            return ExitOk;
        }

        if (cmd.Command == Commands.SessionsList && response.Result is JsonArray sessions)
        {
            Console.WriteLine($"{"ID",4}  {"User",-28} {"State",-12} {"Logon (local)",-20} Remote");
            foreach (var x in sessions)
            {
                var user = x?["userName"] is null ? "" : $"{x["domain"]}\\{x["userName"]}";
                var logon = x?["logonTimeUtc"]?.GetValue<DateTimeOffset>().ToLocalTime().ToString("yyyy-MM-dd HH:mm") ?? "";
                Console.WriteLine($"{x?["sessionId"],4}  {user,-28} {x?["state"],-12} {logon,-20} {x?["isRemote"]}");
            }
            return ExitOk;
        }

        if (response.Result?["pendingAction"] is JsonObject p && cmd.Command == Commands.ActionSchedule)
        {
            var at = p["deadlineUtc"]!.GetValue<DateTimeOffset>().ToLocalTime();
            Console.WriteLine($"{p["action"]} scheduled for {at:HH:mm:ss}. Cancel with: pg cancel");
            return ExitOk;
        }

        if (cmd.Command == Commands.LimitsStatus && response.Result is JsonArray limits)
        {
            if (limits.Count == 0) Console.WriteLine("No signed-in sessions.");
            foreach (var l in limits.OfType<JsonObject>())
            {
                var remaining = l["remainingMinutes"] is null ? "no limit" : $"{l["remainingMinutes"]} min left ({l["reason"]})";
                if (l["exempt"]?.GetValue<bool>() == true) remaining = "exempt (owner)";
                if (l["cancelled"]?.GetValue<bool>() == true) remaining = "limit cancelled";
                Console.WriteLine($"  session {l["sessionId"],-4} {l["userName"],-20} used {l["usedMinutes"]} min ({l["basis"]}), {remaining}");
            }
            return ExitOk;
        }

        if (cmd.Command == Commands.ActionExtend && response.Result?["newDeadlineUtc"] is { } deadline)
        {
            Console.WriteLine($"New sign-out time: {deadline.GetValue<DateTimeOffset>().ToLocalTime():HH:mm}");
            return ExitOk;
        }

        if (cmd.Command is Commands.UsageToday or Commands.UsageQuery or Commands.UsageVerify
            && response.Result?["text"] is { } text)
        {
            Console.WriteLine(text.GetValue<string>());
            if (cmd.Command == Commands.UsageVerify && response.Result?["verified"]?.GetValue<bool>() == false) return ExitError;
            return ExitOk;
        }

        if (cmd.Command == Commands.AuditList && response.Result?["entries"] is JsonArray entries)
        {
            if (entries.Count == 0) Console.WriteLine("No audit entries match.");
            foreach (var e in entries.OfType<JsonObject>().Reverse())
            {
                var at = e["timeUtc"]!.GetValue<DateTimeOffset>().ToLocalTime();
                Console.WriteLine($"{at:yyyy-MM-dd HH:mm:ss}  {e["severity"],-7} {e["category"],-22} {e["user"],-24} {e["message"]}");
            }
            return ExitOk;
        }

        if (cmd.Command == Commands.ActionCancel)
        {
            Console.WriteLine($"Cancelled {response.Result?["cancelled"]?["action"]}.");
            return ExitOk;
        }

        if (response.Result is not null)
            Console.WriteLine(response.Result.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        return ExitOk;
    }
}
