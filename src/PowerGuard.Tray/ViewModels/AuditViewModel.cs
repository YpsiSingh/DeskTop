using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Text.Json.Nodes;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using PowerGuard.Core.Ipc;
using PowerGuard.Core.Usage;
using PowerGuard.Tray.Services;

namespace PowerGuard.Tray.ViewModels;

public sealed record AuditRow(DateTime Time, string Severity, string Category, string User, string Message, string? Command);

/// <summary>Audit Log tab: last 500 events with filters, CSV export and hash-chain status.</summary>
public sealed partial class AuditViewModel : ObservableObject
{
    private readonly ServiceConnection _service;
    private List<AuditRow> _all = new();

    public AuditViewModel(ServiceConnection service) => _service = service;

    public ObservableCollection<AuditRow> Entries { get; } = new();
    public ObservableCollection<string> Categories { get; } = new() { AnyCategory };
    public IReadOnlyList<string> Severities { get; } = new[] { "Any", "Warning", "Error" };
    public const string AnyCategory = "Any category";

    [ObservableProperty] private string _selectedCategory = AnyCategory;
    [ObservableProperty] private string _selectedSeverity = "Any";
    [ObservableProperty] private string _searchText = "";
    [ObservableProperty] private string _integrityText = "Not checked yet.";
    [ObservableProperty] private bool? _integrityOk;
    [ObservableProperty] private string _statusText = "";
    [ObservableProperty] private bool _isBusy;

    partial void OnSelectedCategoryChanged(string value) => ApplyFilter();
    partial void OnSelectedSeverityChanged(string value) => ApplyFilter();
    partial void OnSearchTextChanged(string value) => ApplyFilter();

    [RelayCommand]
    public async Task RefreshAsync()
    {
        IsBusy = true;
        try
        {
            var r = await _service.CallAsync(Commands.AuditList, new JsonObject { ["max"] = 500 });
            _all = (r?["entries"] as JsonArray ?? new JsonArray()).OfType<JsonObject>().Select(e => new AuditRow(
                e["timeUtc"]!.GetValue<DateTimeOffset>().LocalDateTime,
                e["severity"]?.GetValue<string>() ?? "Info",
                e["category"]?.GetValue<string>() ?? "",
                e["user"]?.GetValue<string>() ?? "",
                e["message"]?.GetValue<string>() ?? "",
                e["command"]?.GetValue<string>())).ToList();
            foreach (var c in _all.Select(a => a.Category).Distinct().Order())
                if (!Categories.Contains(c)) Categories.Add(c);
            ApplyFilter();
            StatusText = $"{_all.Count} event(s) loaded from {r?["source"]}.";
            await VerifyAsync();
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

    [RelayCommand]
    public async Task VerifyAsync()
    {
        try
        {
            var v = await _service.CallAsync(Commands.UsageVerify);
            IntegrityOk = v?["verified"]?.GetValue<bool>();
            IntegrityText = v?["text"]?.GetValue<string>() ?? "";
        }
        catch (Exception ex)
        {
            IntegrityOk = null;
            IntegrityText = ex.Message;
        }
    }

    private void ApplyFilter()
    {
        Entries.Clear();
        foreach (var e in _all.Where(e =>
                     (SelectedCategory == AnyCategory || e.Category == SelectedCategory) &&
                     (SelectedSeverity == "Any" || SelectedSeverity == "Warning" && e.Severity is "Warning" or "Error" || e.Severity == SelectedSeverity) &&
                     (string.IsNullOrWhiteSpace(SearchText) || e.Message.Contains(SearchText, StringComparison.OrdinalIgnoreCase)
                      || e.User.Contains(SearchText, StringComparison.OrdinalIgnoreCase))))
            Entries.Add(e);
    }

    [RelayCommand]
    private async Task ExportCsvAsync()
    {
        var dialog = new SaveFileDialog
        {
            Filter = "CSV file (*.csv)|*.csv",
            FileName = $"powerguard-audit-{DateTime.Now:yyyyMMdd-HHmm}.csv",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        };
        if (dialog.ShowDialog() != true) return;
        var sb = new StringBuilder("Time,Severity,Category,User,Command,Message\r\n");
        foreach (var e in Entries)
            sb.Append(string.Join(',', UsageReconstructor.Csv(e.Time.ToString("yyyy-MM-dd HH:mm:ss")), UsageReconstructor.Csv(e.Severity),
                UsageReconstructor.Csv(e.Category), UsageReconstructor.Csv(e.User), UsageReconstructor.Csv(e.Command),
                UsageReconstructor.Csv(e.Message))).Append("\r\n");
        await File.WriteAllTextAsync(dialog.FileName, sb.ToString(), new UTF8Encoding(true));
        StatusText = $"Saved {dialog.FileName}";
    }
}
