using PowerGuard.Core.Abstractions;
using PowerGuard.Core.Actions;
using PowerGuard.Core.Config;
using PowerGuard.Core.Models;

namespace PowerGuard.Core.Limits;

/// <summary>
/// Hands scheduled actions to the <see cref="ActionCoordinator"/> early enough for the normal
/// T-10/T-5/T-1 warnings, once per occurrence.
/// </summary>
public sealed class ScheduleRunner
{
    private readonly ActionCoordinator _actions;
    private readonly IAuditLog _audit;
    private readonly IClock _clock;
    private readonly Func<PowerGuardConfig> _config;
    private readonly TimeZoneInfo _tz;
    private readonly HashSet<string> _queued = new();
    private readonly Triggers.PauseState? _pause;

    public ScheduleRunner(ActionCoordinator actions, IAuditLog audit, IClock clock, Func<PowerGuardConfig> config, TimeZoneInfo? tz = null,
        Triggers.PauseState? pause = null)
    {
        _pause = pause;
        _actions = actions;
        _audit = audit;
        _clock = clock;
        _config = config;
        _tz = tz ?? TimeZoneInfo.Local;
    }

    public async Task TickAsync(CancellationToken ct = default)
    {
        if (_pause?.IsPaused == true) return;
        var cfg = _config();
        var now = _clock.UtcNow;
        var lead = TimeSpan.FromMinutes((cfg.WarningMinutes.Count > 0 ? cfg.WarningMinutes.Max() : 0) + 1);

        foreach (var s in cfg.Schedules.Where(s => s.Enabled))
        {
            // Look back a little so an occurrence that is due right now isn't skipped.
            var next = ScheduleCalculator.Next(s, now - TimeSpan.FromMinutes(1), _tz);
            if (next is not { } at || at - now > lead) continue;

            var key = $"{s.Id}@{at:O}";
            if (!_queued.Add(key)) continue;

            var delay = at > now ? at - now : TimeSpan.Zero;
            try
            {
                await _actions.ScheduleAsync(new ActionRequest(s.Action, delay, cfg.ForceMode, Target(s), $"Schedule {s.Id}", null), ct)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is ActionConflictException or ActionTargetException)
            {
                _audit.Write(new AuditEntry(now, "ScheduleSkipped",
                    $"Schedule {s.Id} ({s.Action} at {s.Time}) skipped: {ex.Message}", AuditSeverity.Warning));
            }
        }

        // Forget occurrences more than a day old.
        _queued.RemoveWhere(k => DateTimeOffset.TryParse(k[(k.IndexOf('@') + 1)..], out var t) && t < now - TimeSpan.FromDays(1));
    }

    private static ActionTarget? Target(ScheduleConfig s)
    {
        if (s.Action == PowerAction.LogoffAll || string.Equals(s.Target, "all", StringComparison.OrdinalIgnoreCase))
            return new ActionTarget(All: true);
        if (string.IsNullOrWhiteSpace(s.Target)) return null;
        return ConfigValidator.IsValidSid(s.Target) ? new ActionTarget(UserSid: s.Target) : new ActionTarget(UserName: s.Target);
    }
}
