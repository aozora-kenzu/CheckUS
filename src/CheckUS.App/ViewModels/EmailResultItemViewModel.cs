using Avalonia.Media;
using CheckUS.Core.Models;
using CommunityToolkit.Mvvm.ComponentModel;

namespace CheckUS.App.ViewModels;

/// <summary>
/// Wrapper reaktif untuk satu baris hasil validasi email pada tabel utama dan panel Inspector.
/// </summary>
public sealed partial class EmailResultItemViewModel : ObservableObject
{
    public EmailValidationResult Model { get; }

    [ObservableProperty] private string _email;
    [ObservableProperty] private string _domain;
    [ObservableProperty] private ValidationStatus _status;
    [ObservableProperty] private string _statusText;
    [ObservableProperty] private string _reason;
    [ObservableProperty] private int _score;
    [ObservableProperty] private string _mxHost;
    [ObservableProperty] private string _smtpCodeText;
    [ObservableProperty] private string _proxyUsed;
    [ObservableProperty] private IBrush _routeBrush;
    [ObservableProperty] private string _durationText;
    [ObservableProperty] private string _typoSuggestion;
    [ObservableProperty] private bool _hasTypoSuggestion;
    [ObservableProperty] private bool _usedStartTls;
    [ObservableProperty] private string _startTlsText;
    [ObservableProperty] private IBrush _startTlsBrush;
    [ObservableProperty] private bool _isDisposable;
    [ObservableProperty] private bool _isRoleBased;
    [ObservableProperty] private string _catchAllText;
    [ObservableProperty] private string _mxRecordsSummary;
    [ObservableProperty] private string _smtpBanner;
    [ObservableProperty] private string _smtpResponse;
    [ObservableProperty] private string _transcriptText;
    [ObservableProperty] private IBrush _statusForeground;
    [ObservableProperty] private IBrush _statusBackground;
    [ObservableProperty] private IBrush _statusBorder;
    [ObservableProperty] private string _statusIcon;

    private static readonly SolidColorBrush GreenFg = new(Color.Parse("#3fb950"));
    private static readonly SolidColorBrush GreenBg = new(Color.Parse("#243fb950"));
    private static readonly SolidColorBrush GreenBd = new(Color.Parse("#663fb950"));

    private static readonly SolidColorBrush RedFg = new(Color.Parse("#f85149"));
    private static readonly SolidColorBrush RedBg = new(Color.Parse("#24f85149"));
    private static readonly SolidColorBrush RedBd = new(Color.Parse("#66f85149"));

    private static readonly SolidColorBrush YellowFg = new(Color.Parse("#e3b341"));
    private static readonly SolidColorBrush YellowBg = new(Color.Parse("#26e3b341"));
    private static readonly SolidColorBrush YellowBd = new(Color.Parse("#66e3b341"));

    private static readonly SolidColorBrush OrangeFg = new(Color.Parse("#d29922"));
    private static readonly SolidColorBrush OrangeBg = new(Color.Parse("#26d29922"));
    private static readonly SolidColorBrush OrangeBd = new(Color.Parse("#66d29922"));

    private static readonly SolidColorBrush PurpleFg = new(Color.Parse("#bc8cff"));
    private static readonly SolidColorBrush PurpleBg = new(Color.Parse("#24bc8cff"));
    private static readonly SolidColorBrush PurpleBd = new(Color.Parse("#66bc8cff"));

    private static readonly SolidColorBrush BlueFg = new(Color.Parse("#58a6ff"));
    private static readonly SolidColorBrush BlueBg = new(Color.Parse("#2458a6ff"));
    private static readonly SolidColorBrush BlueBd = new(Color.Parse("#6658a6ff"));

    private static readonly SolidColorBrush MutedFg = new(Color.Parse("#8b949e"));
    private static readonly SolidColorBrush MutedBg = new(Color.Parse("#1f242c"));
    private static readonly SolidColorBrush MutedBd = new(Color.Parse("#484f58"));

    public EmailResultItemViewModel(EmailValidationResult model)
    {
        Model = model;
        _email = string.IsNullOrWhiteSpace(model.Email) ? model.OriginalInput : model.Email;
        _domain = model.Domain;
        _status = model.Status;
        _statusText = model.StatusBadgeText;
        _reason = model.Reason;
        _score = model.ConfidenceScore;
        _mxHost = string.IsNullOrWhiteSpace(model.MxHost) ? "-" : model.MxHost;
        _smtpCodeText = model.SmtpStatusCode?.ToString() ?? "-";
        _proxyUsed = string.IsNullOrWhiteSpace(model.ProxyUsed) ? "Direct" : model.ProxyUsed;
        _routeBrush = ResolveRouteBrush(_proxyUsed);
        _durationText = model.DurationMs > 0 ? $"{model.DurationMs} ms" : "-";
        _typoSuggestion = model.TypoSuggestion ?? string.Empty;
        _hasTypoSuggestion = !string.IsNullOrWhiteSpace(model.TypoSuggestion);
        _usedStartTls = model.UsedStartTls;
        _startTlsText = model.UsedStartTls ? "Yes (TLS)" : "No";
        _startTlsBrush = model.UsedStartTls ? GreenFg : MutedFg;
        _isDisposable = model.IsDisposable;
        _isRoleBased = model.IsRoleBased;
        _catchAllText = FormatCatchAll(model.IsCatchAll);
        _mxRecordsSummary = model.MxRecords.Count > 0 ? string.Join("\n", model.MxRecords) : "No MX records";
        _smtpBanner = string.IsNullOrWhiteSpace(model.SmtpBanner) ? "-" : model.SmtpBanner;
        _smtpResponse = string.IsNullOrWhiteSpace(model.SmtpResponse) ? "-" : model.SmtpResponse;
        _transcriptText = model.Transcript.Count > 0 ? string.Join("\n", model.Transcript) : "Waiting for validation...";
        (_statusForeground, _statusBackground, _statusBorder, _statusIcon) = ResolveVisual(model.Status);
    }

    public void RefreshFromModel()
    {
        Email = string.IsNullOrWhiteSpace(Model.Email) ? Model.OriginalInput : Model.Email;
        Domain = string.IsNullOrWhiteSpace(Model.Domain) ? "-" : Model.Domain;
        Status = Model.Status;
        StatusText = Model.StatusBadgeText;
        Reason = Model.Reason;
        Score = Model.ConfidenceScore;
        MxHost = string.IsNullOrWhiteSpace(Model.MxHost) ? "-" : Model.MxHost;
        SmtpCodeText = Model.SmtpStatusCode?.ToString() ?? "-";
        ProxyUsed = string.IsNullOrWhiteSpace(Model.ProxyUsed) ? "Direct" : Model.ProxyUsed;
        RouteBrush = ResolveRouteBrush(ProxyUsed);
        DurationText = Model.DurationMs > 0 ? $"{Model.DurationMs} ms" : "-";
        TypoSuggestion = Model.TypoSuggestion ?? string.Empty;
        HasTypoSuggestion = !string.IsNullOrWhiteSpace(Model.TypoSuggestion);
        UsedStartTls = Model.UsedStartTls;
        StartTlsText = Model.UsedStartTls ? "Yes (TLS)" : "No";
        StartTlsBrush = Model.UsedStartTls ? GreenFg : MutedFg;
        IsDisposable = Model.IsDisposable;
        IsRoleBased = Model.IsRoleBased;
        CatchAllText = FormatCatchAll(Model.IsCatchAll);
        MxRecordsSummary = Model.MxRecords.Count > 0
            ? string.Join("\n", Model.MxRecords) + (Model.UsedFallbackARecord ? "\n(A/AAAA fallback)" : string.Empty)
            : "No MX records";
        SmtpBanner = string.IsNullOrWhiteSpace(Model.SmtpBanner) ? "-" : Model.SmtpBanner;
        SmtpResponse = string.IsNullOrWhiteSpace(Model.SmtpResponse) ? "-" : Model.SmtpResponse;
        TranscriptText = Model.Transcript.Count > 0
            ? string.Join("\n", Model.Transcript)
            : "No SMTP transcript recorded.";

        var (fg, bg, bd, icon) = ResolveVisual(Model.Status);
        StatusForeground = fg;
        StatusBackground = bg;
        StatusBorder = bd;
        StatusIcon = icon;
    }

    private static string FormatCatchAll(bool? isCatchAll) => isCatchAll switch
    {
        true => "Yes (Accept-All)",
        false => "No",
        null => "Not checked"
    };

    private static IBrush ResolveRouteBrush(string? proxyUsed)
        => string.IsNullOrWhiteSpace(proxyUsed) || proxyUsed.Equals("Direct", StringComparison.OrdinalIgnoreCase)
            ? MutedFg
            : PurpleFg;

    private static (IBrush Fg, IBrush Bg, IBrush Bd, string Icon) ResolveVisual(ValidationStatus status) => status switch
    {
        ValidationStatus.Valid => (GreenFg, GreenBg, GreenBd, "checkmark-circle-02"),
        ValidationStatus.Invalid => (RedFg, RedBg, RedBd, "cancel-circle"),
        ValidationStatus.CatchAll => (YellowFg, YellowBg, YellowBd, "alert-02"),
        ValidationStatus.Disposable => (OrangeFg, OrangeBg, OrangeBd, "delete-02"),
        ValidationStatus.RoleBased => (PurpleFg, PurpleBg, PurpleBd, "shield-01"),
        ValidationStatus.Risky => (OrangeFg, OrangeBg, OrangeBd, "alert-02"),
        ValidationStatus.Greylisted => (BlueFg, BlueBg, BlueBd, "clock-01"),
        ValidationStatus.Timeout => (MutedFg, MutedBg, MutedBd, "clock-01"),
        ValidationStatus.Running => (BlueFg, BlueBg, BlueBd, "refresh"),
        ValidationStatus.Error => (RedFg, RedBg, RedBd, "alert-02"),
        ValidationStatus.Unknown => (BlueFg, BlueBg, BlueBd, "help-circle"),
        ValidationStatus.Unchecked => (MutedFg, MutedBg, MutedBd, "clock-01"),
        _ => (MutedFg, MutedBg, MutedBd, "clock-01")
    };
}
