using System.IO.Pipes;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Service.Security;

namespace PowerGuard.Service.Ipc;

/// <summary>
/// Hosts \\.\pipe\PowerGuard. Each instance is created with a DACL for the current owner; when
/// the owner changes, the waiting instance is torn down so the next one carries the new DACL.
/// </summary>
public sealed class PipeServer : BackgroundService
{
    private const int MaxInstances = 16;

    private readonly RequestDispatcher _dispatcher;
    private readonly EventHub _events;
    private readonly ConfigStore _config;
    private readonly ILogger<PipeServer> _log;
    private readonly SemaphoreSlim _slots = new(MaxInstances - 1);
    private CancellationTokenSource _ownerChanged = new();

    public PipeServer(RequestDispatcher dispatcher, EventHub events, ConfigStore config, ILogger<PipeServer> log)
    {
        _dispatcher = dispatcher;
        _events = events;
        _config = config;
        _log = log;
        string lastOwner = config.OwnerSid;
        _config.Changed += cfg =>
        {
            if (string.Equals(cfg.OwnerSid, lastOwner, StringComparison.OrdinalIgnoreCase)) return;
            lastOwner = cfg.OwnerSid;
            Interlocked.Exchange(ref _ownerChanged, new CancellationTokenSource()).Cancel();
        };
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _log.LogInformation("Listening on \\\\.\\pipe\\{Pipe}", IpcConstants.PipeName);
        while (!stoppingToken.IsCancellationRequested)
        {
            await _slots.WaitAsync(stoppingToken).ConfigureAwait(false);
            NamedPipeServerStream? server = null;
            try
            {
                server = NamedPipeServerStreamAcl.Create(
                    IpcConstants.PipeName,
                    PipeDirection.InOut,
                    MaxInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.WriteThrough,
                    inBufferSize: 0,
                    outBufferSize: 0,
                    PipeSecurityFactory.Create(_config.OwnerSid));

                using var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, Volatile.Read(ref _ownerChanged).Token);
                await server.WaitForConnectionAsync(wait.Token).ConfigureAwait(false);

                var connected = server;
                server = null;
                _ = Task.Run(() => ServeAsync(connected, stoppingToken), CancellationToken.None);
            }
            catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
            {
                _log.LogInformation("Owner changed; recreating pipe with new security descriptor.");
                _slots.Release();
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Pipe accept failed");
                _slots.Release();
                await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken).ConfigureAwait(false);
            }
            finally
            {
                server?.Dispose();
            }
        }
    }

    /// <summary>After events.subscribe the connection only carries server-to-client events.</summary>
    private async Task StreamEventsAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        using var sub = _events.Subscribe();
        // Detect the client closing: a subscriber never sends again, so a completed read means EOF.
        var closed = pipe.ReadAsync(new byte[1], stoppingToken).AsTask();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        _ = closed.ContinueWith(_ => cts.Cancel(), TaskScheduler.Default);
        try
        {
            await foreach (var evt in sub.Reader.ReadAllAsync(cts.Token).ConfigureAwait(false))
                await IpcFraming.WriteAsync(pipe, evt, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        try
        {
            await using (pipe)
            {
                var caller = WindowsClientIdentityResolver.Resolve(pipe);
                while (pipe.IsConnected && !stoppingToken.IsCancellationRequested)
                {
                    IpcRequest? request;
                    using (var idle = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
                    {
                        idle.CancelAfter(IpcConstants.IdleConnectionTimeout);
                        try
                        {
                            request = await IpcFraming.ReadAsync<IpcRequest>(pipe, idle.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
                        {
                            return; // idle or slow client
                        }
                    }
                    if (request is null) return; // client closed

                    var response = await _dispatcher.DispatchAsync(caller, request, stoppingToken).ConfigureAwait(false);
                    await IpcFraming.WriteAsync(pipe, response, stoppingToken).ConfigureAwait(false);

                    if (response.Ok && request.Command == Commands.EventsSubscribe)
                    {
                        await StreamEventsAsync(pipe, stoppingToken).ConfigureAwait(false);
                        return;
                    }
                }
            }
        }
        catch (IpcProtocolException ex)
        {
            _log.LogWarning("Dropped pipe client: {Reason}", ex.Message);
        }
        catch (IOException)
        {
            // client went away
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Unexpected error serving pipe client");
        }
        finally
        {
            _slots.Release();
        }
    }
}
