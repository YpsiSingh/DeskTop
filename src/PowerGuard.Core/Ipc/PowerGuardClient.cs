using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json.Nodes;

namespace PowerGuard.Core.Ipc;

/// <summary>Client side of the PowerGuard pipe, shared by the CLI and the tray app.</summary>
public sealed class PowerGuardClient : IAsyncDisposable
{
    private readonly Stream _stream;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private PowerGuardClient(Stream stream) => _stream = stream;

    /// <summary>Wraps an already-connected stream (used by tests).</summary>
    public static PowerGuardClient FromStream(Stream stream) => new(stream);

    /// <summary>
    /// Connects to \\.\pipe\PowerGuard. Throws <see cref="PowerGuardAccessDeniedException"/> when the
    /// pipe DACL rejects the current user and <see cref="PowerGuardUnavailableException"/> when the
    /// service isn't running.
    /// </summary>
    public static async Task<PowerGuardClient> ConnectAsync(TimeSpan timeout, CancellationToken ct = default)
    {
        // Identification is enough for the service to read our token; it can't act as us.
        var pipe = new NamedPipeClientStream(".", IpcConstants.PipeName, PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync((int)timeout.TotalMilliseconds, ct).ConfigureAwait(false);
            return new PowerGuardClient(pipe);
        }
        catch (UnauthorizedAccessException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw new PowerGuardAccessDeniedException();
        }
        catch (TimeoutException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw new PowerGuardUnavailableException();
        }
    }

    public async Task<IpcResponse> SendAsync(string command, JsonObject? args = null, CancellationToken ct = default)
    {
        var request = new IpcRequest { Command = command, Args = args };
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await IpcFraming.WriteAsync(_stream, request, ct).ConfigureAwait(false);
            var response = await IpcFraming.ReadAsync<IpcResponse>(_stream, ct).ConfigureAwait(false)
                           ?? throw new IpcProtocolException("The service closed the connection.");
            if (response.Id != request.Id)
                throw new IpcProtocolException("Response id does not match the request.");
            return response;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Sends events.subscribe and returns the stream to read <see cref="IpcEvent"/> frames from.
    /// The connection carries only events afterwards.
    /// </summary>
    public async Task<Stream> SubscribeAsync(CancellationToken ct = default)
    {
        var r = await SendAsync(Commands.EventsSubscribe, null, ct).ConfigureAwait(false);
        if (!r.Ok) throw new IpcProtocolException(r.Error?.Message ?? "Subscription refused.");
        return _stream;
    }

    public async ValueTask DisposeAsync()
    {
        await _stream.DisposeAsync().ConfigureAwait(false);
        _gate.Dispose();
    }
}

public sealed class PowerGuardAccessDeniedException : Exception
{
    public PowerGuardAccessDeniedException() : base(RequestDispatcher.NotOwnerMessage) { }
}

public sealed class PowerGuardUnavailableException : Exception
{
    public PowerGuardUnavailableException() : base("The PowerGuard service is not running.") { }
}
