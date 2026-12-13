using System.Collections.ObjectModel;
using System.IO;
using System.Text.Json.Nodes;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Usage;
using PowerGuard.Tray.Services;

namespace PowerGuard.Tray.ViewModels;

/// <summary>Usage tab: filters, summary cards, timeline, calendar heatmap, top apps and CSV/PDF export.</summary>
public sealed partial class UsageViewModel : ObservableObject
{
    private readonly ServiceConnection _service;

    public UsageViewModel(ServiceConnection service)
    {
        _service = service;
        var today = DateTime.Today;
        _fromDate = today.AddDays(-13);
        _toDate = today;
    }

    public ObservableCollection<string> Users { get; } = new() { AllUsers };
    public const string AllUsers = "All users";

    [ObservableProperty] private DateTime _fromDate;
    [ObservableProperty] private DateTime _toDate;
    [ObservableProperty] private string _selectedUser = AllUsers;
    [ObservableProperty] private bool _activeOnly;
    [ObservableProperty] private double _zoom = 1.0;
    [ObservableProperty] private IReadOnlyList<TimelineLane> _lanes = Array.Empty<TimelineLane>();
    [ObservableProperty] private IReadOnlyList<HeatmapCell> _heatmap = Array.Empty<HeatmapCell>();
    [ObservableProperty] private string _today = "–";
    [ObservableProperty] private string _week = "–";
    [ObservableProperty] private string _month = "–";
    [ObservableProperty] private string _averageSession = "–";
    [ObservableProperty] private string _longestSession = "–";
    [ObservableProperty] private string _basisText = "Logged-in time";
    [ObservableProperty] private string _statusText = "";
    [ObservableProperty] private bool _isBusy;

    private string? UserArg => SelectedUser == AllUsers || string.IsNullOrWhiteSpace(SelectedUser) ? null : SelectedUser;

    [RelayCommand]
    public async Task RefreshAsync()
    {
        var from = DateOnly.FromDateTime(FromDate);
        var to = DateOnly.FromDateTime(ToDate);
        if (to < from)
        {
            StatusText = "The end date is before the start date.";
            return;
        }
        IsBusy = true;
        try
        {
            var today = DateOnly.FromDateTime(DateTime.Today);
            var (qFrom, qTo) = UsageDashboard.QueryRange(from, to, today);
            var args = new JsonObject
            {
                ["fromDate"] = qFrom.ToString("yyyy-MM-dd"),
                ["toDate"] = qTo.ToString("yyyy-MM-dd"),
                ["activeOnly"] = ActiveOnly,
                ["includeSessions"] = true,
            };
            if (UserArg is { } user) args["user"] = user;
            var r = await _service.CallAsync(Commands.UsageQuery, args);
            var days = IpcJson.FromNode<List<UserDaySummary>>(r?["days"]) ?? new();
            var sessions = IpcJson.FromNode<List<UsageSession>>(r?["sessions"]) ?? new();

            var cards = UsageDashboard.Cards(days, sessions, from, to, today, ActiveOnly);
            Today = UsageQueryService.Hm(cards.TodayMinutes);
            Week = UsageQueryService.Hm(cards.WeekMinutes);
            Month = UsageQueryService.Hm(cards.MonthMinutes);
            AverageSession = cards.SessionCount == 0 ? "–" : UsageQueryService.Hm(cards.AverageSessionMinutes);
            LongestSession = cards.SessionCount == 0 ? "–" : UsageQueryService.Hm(cards.LongestSessionMinutes);
            BasisText = ActiveOnly ? "Active time (excludes idle and locked)" : "Logged-in time";
            Lanes = UsageDashboard.Lanes(sessions, from, to, TimeZoneInfo.Local);
            Heatmap = UsageDashboard.Heatmap(days, from, to, ActiveOnly);

            foreach (var name in days.Select(d => d.UserName).OfType<string>().Distinct().Order())
                if (!Users.Contains(name)) Users.Add(name);
            StatusText = days.Any(d => d.HasEstimatedEnd)
                ? "Some sessions end at an estimated time (power loss or crash); these are marked in exports."
                : $"{cards.SessionCount} session(s) from {from:d} to {to:d}.";
        }
        catch (Exception ex)
        {
            StatusText = ex is ServiceCommandException { Code: IpcErrorCodes.UnknownCommand }
                ? "Usage logging is not available from this service version."
                : ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private void ThisWeek() => SetRange(UsageDashboard.WeekStart(DateOnly.FromDateTime(DateTime.Today)));

    [RelayCommand]
    private void ThisMonth() => SetRange(UsageDashboard.MonthStart(DateOnly.FromDateTime(DateTime.Today)));

    [RelayCommand]
    private void Last90Days() => SetRange(DateOnly.FromDateTime(DateTime.Today).AddDays(-89));

    private void SetRange(DateOnly from)
    {
        FromDate = from.ToDateTime(TimeOnly.MinValue);
        ToDate = DateTime.Today;
        _ = RefreshAsync();
    }

    [RelayCommand]
    private Task ExportCsvAsync() => ExportAsync("csv", "CSV file (*.csv)|*.csv");

    [RelayCommand]
    private Task ExportPdfAsync() => ExportAsync("pdf", "PDF file (*.pdf)|*.pdf");

    private async Task ExportAsync(string format, string filter)
    {
        var from = DateOnly.FromDateTime(FromDate);
        var to = DateOnly.FromDateTime(ToDate);
        var dialog = new SaveFileDialog
        {
            Filter = filter,
            FileName = $"powerguard-usage-{from:yyyyMMdd}-{to:yyyyMMdd}.{format}",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        };
        if (dialog.ShowDialog() != true) return;
        IsBusy = true;
        try
        {
            var args = new JsonObject
            {
                ["format"] = format,
                ["fromDate"] = from.ToString("yyyy-MM-dd"),
                ["toDate"] = to.ToString("yyyy-MM-dd"),
                ["activeOnly"] = ActiveOnly,
            };
            if (UserArg is { } user) args["user"] = user;
            var r = await _service.CallAsync(Commands.UsageExport, args);
            // The file is written by the tray, with the owner's own rights.
            await File.WriteAllBytesAsync(dialog.FileName, Convert.FromBase64String(r!["contentBase64"]!.GetValue<string>()));
            StatusText = $"Saved {dialog.FileName}";
        }
        catch (Exception ex)
        {
            StatusText = ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }
}
