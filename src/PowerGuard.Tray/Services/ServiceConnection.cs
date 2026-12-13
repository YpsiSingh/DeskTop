using System.Text.Json.Nodes;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Ipc;

namespace PowerGuard.Tray.Services;

/// <summary>
/// The tray's link to the service: short-lived connections for requests, plus one long-lived
/// events.subscribe connection that reconnects by itself.
/// </summary>
public sealed class ServiceConnection : IDisposable
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(3);
    private readonly CancellationTokenSource _cts = new();

    public event Action<PendingAction?>? PendingChanged;
    public event Action<IpcEvent>? EventReceived;
    public event Action<bool>? ConnectionChanged;

    public PendingAction? Pending { get; private set; }

    public async Task<IpcResponse> SendAsync(string command, JsonObject? args = null)
    {
        await using var client = await PowerGuardClient.ConnectAsync(ConnectTimeout, _cts.Token).ConfigureAwait(false);
        return await client.SendAsync(command, args, _cts.Token).ConfigureAwait(false);
    }

    /// <summary>
    /// Sends and throws <see cref="ServiceCommandException"/> on an error response. When the service asks
    /// for a password (RequireCredentialPrompt), shows the Windows Security prompt once and retries.
    /// </summary>
    public async Task<JsonNode?> CallAsync(string command, JsonObject? args = null)
    {
        var r = await SendAsync(command, args).ConfigureAwait(false);
        if (!r.Ok && r.Error?.Code == IpcErrorCodes.CredentialRequired)
        {
            var message = r.Error.Message;
            var cred = System.Windows.Application.Current.Dispatcher.Invoke(() => CredentialPrompt.Ask(message));
            if (cred is null) throw new ServiceCommandException(new IpcError { Code = IpcErrorCodes.CredentialRequired, Message = "Cancelled." });
            var retry = args is null ? new JsonObject() : (JsonObject)args.DeepClone();
            retry["credential"] = new JsonObject { ["user"] = cred.Value.User, ["password"] = cred.Value.Password };
            r = await SendAsync(command, retry).ConfigureAwait(false);
        }
        if (!r.Ok) throw new ServiceCommandException(r.Error!);
        return r.Result;
    }

    public void StartEvents() => _ = Task.Run(EventLoopAsync);

    private async Task EventLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                // Seed the current state, then follow changes.
                var status = await CallAsync(Commands.Status).ConfigureAwait(false);
                SetPending(IpcJson.FromNode<PendingAction>(status?["pendingAction"]));

                await using var client = await PowerGuardClient.ConnectAsync(ConnectTimeout, _cts.Token).ConfigureAwait(false);
                var stream = await client.SubscribeAsync(_cts.Token).ConfigureAwait(false);
                ConnectionChanged?.Invoke(true);
                while (await IpcFraming.ReadAsync<IpcEvent>(stream, _cts.Token).ConfigureAwait(false) is { } evt)
                {
                    if (evt.Event == EventNames.ActionPending) SetPending(IpcJson.FromNode<PendingAction>(evt.Data));
                    EventReceived?.Invoke(evt);
                }
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                // service restarting, not installed yet, etc.
            }
            ConnectionChanged?.Invoke(false);
            try { await Task.Delay(TimeSpan.FromSeconds(5), _cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }

    private void SetPending(PendingAction? p)
    {
        Pending = p;
        PendingChanged?.Invoke(p);
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
    }
}

public sealed class ServiceCommandException : Exception
{
    public ServiceCommandException(IpcError error)
        : base(error.Details is { Count: > 0 } d ? error.Message + "\n\n• " + string.Join("\n• ", d) : error.Message)
        => Code = error.Code;

    public string Code { get; }
}
