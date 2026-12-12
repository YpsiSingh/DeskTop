using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text.Json.Nodes;
using Moq;
using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Ipc.Handlers;
using PowerGuard.Core.Models;
using PowerGuard.Core.Security;

namespace PowerGuard.Tests;

public class IpcFramingTests
{
    [Fact]
    public async Task Round_trips_requests()
    {
        var ms = new MemoryStream();
        var req = new IpcRequest { Command = Commands.Status, Args = new JsonObject { ["x"] = 1 } };
        await IpcFraming.WriteAsync(ms, req, default);
        ms.Position = 0;
        var back = await IpcFraming.ReadAsync<IpcRequest>(ms, default);
        Assert.Equal(req.Id, back!.Id);
        Assert.Equal(Commands.Status, back.Command);
        Assert.Equal(1, back.Args!["x"]!.GetValue<int>());
    }

    [Fact]
    public async Task Clean_eof_returns_null() =>
        Assert.Null(await IpcFraming.ReadAsync<IpcRequest>(new MemoryStream(), default));

    [Theory]
    [InlineData(0u)]
    [InlineData(IpcConstants.MaxFrameBytes + 1u)]
    public async Task Rejects_bad_lengths(uint length)
    {
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(header, length);
        await Assert.ThrowsAsync<IpcProtocolException>(() => IpcFraming.ReadAsync<IpcRequest>(new MemoryStream(header), default));
    }

    [Fact]
    public async Task Rejects_truncated_frame_and_bad_json()
    {
        var truncated = new byte[] { 10, 0, 0, 0, (byte)'{' };
        await Assert.ThrowsAsync<IpcProtocolException>(() => IpcFraming.ReadAsync<IpcRequest>(new MemoryStream(truncated), default));

        var junk = new byte[] { 3, 0, 0, 0, (byte)'x', (byte)'y', (byte)'z' };
        await Assert.ThrowsAsync<IpcProtocolException>(() => IpcFraming.ReadAsync<IpcRequest>(new MemoryStream(junk), default));
    }
}

public class RequestDispatcherTests
{
    private readonly InMemoryAuditLog _audit = new();
    private readonly FakeClock _clock = new();
    private string? _owner = Ids.Owner;

    private RequestDispatcher Create(params IRequestHandler[] extra)
    {
        var store = new ConfigStore(Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json"),
            Mock.Of<IFileAclManager>(), new PowerGuardConfig { OwnerSid = Ids.Owner });
        var accounts = new Mock<IAccountResolver>();
        var handlers = new List<IRequestHandler>
        {
            new PingHandler(_clock),
            new StatusHandler(store, accounts.Object, _clock),
            new OwnerSetHandler(store, accounts.Object, _audit, _clock),
        };
        handlers.AddRange(extra);
        return new RequestDispatcher(handlers, () => _owner, _audit, _clock);
    }

    private static IpcRequest Req(string command) => new() { Command = command };

    [Fact]
    public async Task Owner_is_allowed()
    {
        var r = await Create().DispatchAsync(Ids.Caller(Ids.Owner), Req(Commands.Status), default);
        Assert.True(r.Ok);
        Assert.Equal(Ids.Owner, r.Result!["ownerSid"]!.GetValue<string>());
        Assert.Empty(_audit.Recent());
    }

    [Fact]
    public async Task Non_owner_is_rejected_and_audited()
    {
        var r = await Create().DispatchAsync(Ids.Caller(Ids.OtherUser, pid: 777), Req(Commands.Status), default);
        Assert.False(r.Ok);
        Assert.Equal(IpcErrorCodes.Unauthorized, r.Error!.Code);
        Assert.Equal("PowerGuard is managed by another user.", r.Error.Message);

        var entry = Assert.Single(_audit.Recent());
        Assert.Equal("AccessDenied", entry.Category);
        Assert.Equal(AuditSeverity.Warning, entry.Severity);
        Assert.Equal(Ids.OtherUser, entry.CallerSid);
        Assert.Equal(777, entry.CallerProcessId);
        Assert.Equal(Commands.Status, entry.Command);
    }

    [Fact]
    public async Task Mismatched_thread_and_process_tokens_are_rejected()
    {
        // e.g. a non-owner process that somehow got an owner impersonation token, or vice versa
        var spoof = new ClientIdentity(Ids.Owner, Ids.OtherUser, 1, true, "PC\\x");
        var r = await Create().DispatchAsync(spoof, Req(Commands.Status), default);
        Assert.Equal(IpcErrorCodes.Unauthorized, r.Error!.Code);
        Assert.Single(_audit.Recent());
    }

    [Fact]
    public async Task Missing_impersonation_token_is_rejected()
    {
        var anon = new ClientIdentity(null, Ids.Owner, 1, false, null);
        var r = await Create().DispatchAsync(anon, Req(Commands.Status), default);
        Assert.Equal(IpcErrorCodes.Unauthorized, r.Error!.Code);
    }

    [Fact]
    public async Task System_is_allowed()
    {
        var r = await Create().DispatchAsync(Ids.Caller(WellKnownSids.LocalSystem), Req(Commands.Status), default);
        Assert.True(r.Ok);
    }

    [Fact]
    public async Task Ping_is_anonymous_but_reveals_nothing_about_owner()
    {
        var r = await Create().DispatchAsync(Ids.Caller(Ids.OtherUser), Req(Commands.Ping), default);
        Assert.True(r.Ok);
        Assert.Null(r.Result!["ownerSid"]);
    }

    [Fact]
    public async Task Without_owner_only_system_and_ping_work()
    {
        _owner = null;
        var d = Create();
        Assert.Equal(IpcErrorCodes.Unauthorized,
            (await d.DispatchAsync(Ids.Caller(Ids.Owner), Req(Commands.Status), default)).Error!.Code);
        Assert.True((await d.DispatchAsync(Ids.Caller(WellKnownSids.LocalSystem), Req(Commands.Status), default)).Ok);
    }

    [Fact]
    public async Task Owner_set_requires_elevation()
    {
        var req = new IpcRequest { Command = Commands.OwnerSet, Args = new JsonObject { ["account"] = "PC\\bob" } };
        var r = await Create().DispatchAsync(Ids.Caller(Ids.Owner, elevated: false), req, default);
        Assert.Equal(IpcErrorCodes.ElevationRequired, r.Error!.Code);
        Assert.Equal("AccessDenied", Assert.Single(_audit.Recent()).Category);
    }

    [Fact]
    public async Task Unknown_command_and_bad_version()
    {
        var d = Create();
        Assert.Equal(IpcErrorCodes.UnknownCommand,
            (await d.DispatchAsync(Ids.Caller(Ids.Owner), Req("nope"), default)).Error!.Code);
        Assert.Equal(IpcErrorCodes.UnsupportedVersion,
            (await d.DispatchAsync(Ids.Caller(Ids.Owner), new IpcRequest { Version = 2, Command = Commands.Status }, default)).Error!.Code);
        Assert.Equal(IpcErrorCodes.BadRequest,
            (await d.DispatchAsync(Ids.Caller(Ids.Owner), new IpcRequest(), default)).Error!.Code);
    }

    [Fact]
    public async Task Handler_crash_returns_generic_error_and_is_audited()
    {
        var boom = new Mock<IRequestHandler>();
        boom.SetupGet(h => h.Command).Returns("boom");
        boom.Setup(h => h.HandleAsync(It.IsAny<RequestContext>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("secret internals"));
        var r = await Create(boom.Object).DispatchAsync(Ids.Caller(Ids.Owner), Req("boom"), default);
        Assert.Equal(IpcErrorCodes.Internal, r.Error!.Code);
        Assert.DoesNotContain("secret", r.Error.Message);
        Assert.Equal(AuditSeverity.Error, Assert.Single(_audit.Recent()).Severity);
    }
}

public class ConfigAndOwnerHandlerTests
{
    private readonly InMemoryAuditLog _audit = new();
    private readonly FakeClock _clock = new();
    private readonly ConfigStore _store = new(Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json"),
        Mock.Of<IFileAclManager>(), new PowerGuardConfig { OwnerSid = Ids.Owner });

    private static RequestContext Ctx(string command, JsonObject args, bool elevated = false) =>
        new(Ids.Caller(Ids.Owner, elevated), new IpcRequest { Command = command, Args = args });

    [Fact]
    public async Task Config_set_applies_valid_config_and_audits()
    {
        var cfg = _store.Snapshot();
        cfg.DefaultSessionLimitMinutes = 120;
        var args = new JsonObject { ["config"] = JsonNode.Parse(ConfigSerializer.Serialize(cfg)) };
        await new ConfigSetHandler(_store, _audit, _clock).HandleAsync(Ctx(Commands.ConfigSet, args), default);
        Assert.Equal(120, _store.Snapshot().DefaultSessionLimitMinutes);
        Assert.Equal("ConfigChanged", Assert.Single(_audit.Recent()).Category);
    }

    [Fact]
    public async Task Config_set_returns_all_validation_errors()
    {
        var args = new JsonObject { ["config"] = new JsonObject { ["schemaVersion"] = 1, ["gracePeriodSeconds"] = -1, ["defaultSessionLimitMinutes"] = 0 } };
        var ex = await Assert.ThrowsAsync<IpcCommandException>(() =>
            new ConfigSetHandler(_store, _audit, _clock).HandleAsync(Ctx(Commands.ConfigSet, args), default));
        Assert.Equal(IpcErrorCodes.ValidationFailed, ex.Code);
        Assert.Equal(2, ex.Details!.Count);
    }

    [Fact]
    public async Task Config_set_cannot_change_owner()
    {
        var cfg = _store.Snapshot();
        cfg.OwnerSid = Ids.OtherUser;
        var args = new JsonObject { ["config"] = JsonNode.Parse(ConfigSerializer.Serialize(cfg)) };
        var ex = await Assert.ThrowsAsync<IpcCommandException>(() =>
            new ConfigSetHandler(_store, _audit, _clock).HandleAsync(Ctx(Commands.ConfigSet, args), default));
        Assert.Contains("set-owner", ex.Message);
        Assert.Equal(Ids.Owner, _store.OwnerSid);
    }

    [Fact]
    public async Task Owner_set_transfers_ownership_and_audits()
    {
        var accounts = new Mock<IAccountResolver>();
        string sid = Ids.OtherUser, name = "PC\\bob";
        accounts.Setup(a => a.TryResolveUser("PC\\bob", out sid, out name)).Returns(true);

        var result = await new OwnerSetHandler(_store, accounts.Object, _audit, _clock)
            .HandleAsync(Ctx(Commands.OwnerSet, new JsonObject { ["account"] = "PC\\bob" }, elevated: true), default);

        Assert.Equal(Ids.OtherUser, result!["ownerSid"]!.GetValue<string>());
        Assert.Equal(Ids.OtherUser, _store.OwnerSid);
        Assert.Equal("OwnerChanged", Assert.Single(_audit.Recent()).Category);
    }

    [Fact]
    public async Task Owner_set_rejects_unknown_accounts()
    {
        var ex = await Assert.ThrowsAsync<IpcCommandException>(() =>
            new OwnerSetHandler(_store, Mock.Of<IAccountResolver>(), _audit, _clock)
                .HandleAsync(Ctx(Commands.OwnerSet, new JsonObject { ["account"] = "nobody" }, true), default));
        Assert.Equal(IpcErrorCodes.NotFound, ex.Code);
        Assert.Equal(Ids.Owner, _store.OwnerSid);
    }
}

public class ClientServerTests
{
    [Fact]
    public async Task Client_round_trips_over_a_duplex_stream()
    {
        // In-process "pipe": two anonymous pipes give a duplex byte channel on every OS.
        using var toServer = new AnonymousPipeServerStream(PipeDirection.Out);
        using var serverIn = new AnonymousPipeClientStream(PipeDirection.In, toServer.ClientSafePipeHandle);
        using var toClient = new AnonymousPipeServerStream(PipeDirection.Out);
        using var clientIn = new AnonymousPipeClientStream(PipeDirection.In, toClient.ClientSafePipeHandle);

        var clock = new FakeClock();
        var dispatcher = new RequestDispatcher(new[] { new PingHandler(clock) }, () => Ids.Owner, new InMemoryAuditLog(), clock);

        var server = Task.Run(async () =>
        {
            var req = await IpcFraming.ReadAsync<IpcRequest>(serverIn, default);
            var resp = await dispatcher.DispatchAsync(Ids.Caller(Ids.Owner), req, default);
            await IpcFraming.WriteAsync(toClient, resp, default);
        });

        await using var client = PowerGuardClient.FromStream(new DuplexStream(clientIn, toServer));
        var r = await client.SendAsync(Commands.Ping);
        await server;
        Assert.True(r.Ok);
        Assert.Equal(clock.UtcNow, r.Result!["serverTimeUtc"]!.GetValue<DateTimeOffset>());
    }

    private sealed class DuplexStream(Stream read, Stream write) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => write.Flush();
        public override int Read(byte[] buffer, int offset, int count) => read.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => read.ReadAsync(buffer, ct);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => write.WriteAsync(buffer, ct);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => write.Write(buffer, offset, count);
    }
}
