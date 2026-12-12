using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Security;

/// <summary>Keeps the last N audit entries in memory and forwards each to an optional sink.</summary>
public sealed class InMemoryAuditLog : IAuditLog
{
    private readonly int _capacity;
    private readonly Action<AuditEntry>? _sink;
    private readonly LinkedList<AuditEntry> _entries = new();
    private readonly object _gate = new();

    public InMemoryAuditLog(int capacity = 500, Action<AuditEntry>? sink = null)
    {
        _capacity = capacity;
        _sink = sink;
    }

    public void Write(AuditEntry entry)
    {
        lock (_gate)
        {
            _entries.AddLast(entry);
            while (_entries.Count > _capacity) _entries.RemoveFirst();
        }
        _sink?.Invoke(entry);
    }

    public IReadOnlyList<AuditEntry> Recent(int max = 500)
    {
        lock (_gate) return _entries.Reverse().Take(max).ToList();
    }
}
