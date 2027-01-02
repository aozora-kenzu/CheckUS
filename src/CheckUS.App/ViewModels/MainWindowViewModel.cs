using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using Avalonia.Media;
using Avalonia.Threading;
using CheckUS.Core.Models;
using CheckUS.Core.Services.ImportExport;
using CheckUS.Core.Services.Logging;
using CheckUS.Core.Services.Network;
using CheckUS.Core.Services.Security;
using CheckUS.Core.Services.Storage;
using CheckUS.Core.Services.Update;
using CheckUS.Core.Services.Validation;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CheckUS.App.ViewModels;

public enum NavSection
{
    Validator,
    ProxyNetwork,
    History,
    Logs,
    Settings
}

public sealed class LogRowViewModel
{
    public LogEntry Entry { get; }
    public string TimeText => Entry.TimeText;
    public string LevelTag => Entry.LevelTag;
    public string Source => Entry.Source;
    public string Message => Entry.Message;
    public IBrush LevelBrush { get; }

    public LogRowViewModel(LogEntry entry)
    {
        Entry = entry;
        LevelBrush = entry.Level switch
        {
            LogLevel.Ok => new SolidColorBrush(Color.Parse("#3fb950")),
            LogLevel.Warn => new SolidColorBrush(Color.Parse("#e3b341")),
            LogLevel.Error => new SolidColorBrush(Color.Parse("#f85149")),
            LogLevel.Smtp => new SolidColorBrush(Color.Parse("#58a6ff")),
            LogLevel.Proxy => new SolidColorBrush(Color.Parse("#bc8cff")),
            _ => new SolidColorBrush(Color.Parse("#8b949e"))
        };
    }
}

/// <summary>
/// ViewModel utama aplikasi CheckUS yang mengelola workspace Zed/GitHub Dark,
/// engine validasi bulk SMTP Port 25 + SOCKS5, riwayat sesi, log, pengaturan, dan self-updater.
/// </summary>
public sealed partial class MainWindowViewModel : ObservableObject, IDisposable
{
    private readonly PortableStorageService _storage;
    private readonly ActivityLogService _logger;
    private readonly DpapiSecretProtector _protector;
    private readonly DnsMxResolver _dnsResolver;
    private readonly SmtpProbeClient _smtpClient;
    private readonly BulkValidationEngine _engine;
    private readonly GitHubUpdateService _updater;
    private readonly Action _requestShutdownForRestart;

    private readonly List<EmailResultItemViewModel> _allResults = [];
    private readonly HashSet<EmailResultItemViewModel> _filteredSet = [];
    private readonly List<LogRowViewModel> _allLogs = [];
    private CancellationTokenSource? _validationCts;
    private Task? _activeValidationTask;
    private int _validationRunId;
    private DateTimeOffset? _lastUpdateCheckUtc;
    private bool _isLoadingSettings;
    private Func<Task>? _pendingConfirmAsyncAction;

    private static readonly HashSet<string> TrackedSettingsProperties = new(StringComparer.Ordinal)
    {
        nameof(SelectedDepthIndex),
        nameof(MaxConcurrency),
        nameof(PerDomainConcurrency),
        nameof(PerDomainDelayMs),
        nameof(CustomDnsServers),
        nameof(DnsTimeoutSeconds),
        nameof(FallbackToARecord),
        nameof(MxCacheTtlMinutes),
        nameof(SmtpPort),
        nameof(SmtpTimeoutSeconds),
        nameof(HeloDomain),
        nameof(MailFromAddress),
        nameof(UseStartTls),
        nameof(AllowInvalidTlsCertificate),
        nameof(EnableCatchAllDetection),
        nameof(RetryGreylisted),
        nameof(GreylistRetryDelayMs),
        nameof(AutoDeduplicate),
        nameof(FlagDisposableDomains),
        nameof(FlagRoleBasedAddresses),
        nameof(SkipSmtpForDisposable),
        nameof(CustomDisposableDomains),
        nameof(WhitelistedDomains),
        nameof(SelectedProxyModeIndex),
        nameof(Socks5Host),
        nameof(Socks5Port),
        nameof(Socks5Username),
        nameof(Socks5Password),
        nameof(Socks5ResolveHostnameRemotely),
        nameof(Socks5TimeoutSeconds),
        nameof(Socks5FallbackToDirectOnError),
        nameof(Socks5ProxyPoolText)
    };

    // --- Metadata & Identitas ---
    public string AppVersion { get; }
    public string AppVersionBadge => $"v{AppVersion}";
    public string AppFolderPath => _storage.Paths.AppDirectory;
    public string DataFolderPath => _storage.Paths.DataDirectory;

    // --- Navigasi & Layout ---
    [ObservableProperty] private NavSection _activeSection = NavSection.Validator;
    [ObservableProperty] private bool _isSidebarOpen = true;
    [ObservableProperty] private bool _isInspectorOpen = true;
    [ObservableProperty] private bool _isLogsDrawerOpen = false;
    [ObservableProperty] private double _logsDrawerHeight = 210;
    [ObservableProperty] private double _inspectorWidth = 330;
    [ObservableProperty] private bool _isInputPanelExpanded = true;
    [ObservableProperty] private bool _hasUnsavedSettings;

    public bool IsValidatorSection => ActiveSection == NavSection.Validator;
    public bool IsProxySection => ActiveSection == NavSection.ProxyNetwork;
    public bool IsHistorySection => ActiveSection == NavSection.History;
    public bool IsLogsSection => ActiveSection == NavSection.Logs;
    public bool IsSettingsSection => ActiveSection == NavSection.Settings;
    public string ToggleInputLabel => IsInputPanelExpanded ? "Hide Input" : "Show Input";
    public string PasswordRevealIcon => RevealSocks5Password ? "view-off" : "eye";

    // --- Animasi (ForceSmoothAnimations & ReducedMotion mutually exclusive) ---
    [ObservableProperty] private bool _forceSmoothAnimations = true;
    [ObservableProperty] private bool _reducedMotion = false;
    public event Action<bool>? SmoothAnimationsChanged;

    // --- Bulk Input & Filter ---
    [ObservableProperty] private string _bulkInputText = string.Empty;
    [ObservableProperty] private string _inputSummaryText = "0 addresses ready";
    [ObservableProperty] private string _searchQuery = string.Empty;
    [ObservableProperty] private string _activeStatusFilter = "All";

    public ObservableCollection<EmailResultItemViewModel> FilteredResults { get; } = [];
    [ObservableProperty] private EmailResultItemViewModel? _selectedResult;
    public bool HasSelectedResult => SelectedResult is not null;
    public bool HasResults => _allResults.Count > 0;
    public bool HasFilteredResults => FilteredResults.Count > 0;
    public string ResultsEmptyTitle => _allResults.Count == 0
        ? "No validation results yet"
        : "No matching email rows";
    public string ResultsEmptyHint => _allResults.Count == 0
        ? "Paste email addresses above, import a file, or click Sample to begin."
        : "Try clearing the search box or switching the active status filter.";

    public bool IsFilterAll => ActiveStatusFilter == "All";
    public bool IsFilterValid => ActiveStatusFilter == "Valid";
    public bool IsFilterInvalid => ActiveStatusFilter == "Invalid";
    public bool IsFilterCatchAll => ActiveStatusFilter == "CatchAll";
    public bool IsFilterDisposable => ActiveStatusFilter == "Disposable";
    public bool IsFilterRole => ActiveStatusFilter == "Role";
    public bool IsFilterRisky => ActiveStatusFilter == "Risky";
    public bool IsFilterUnknown => ActiveStatusFilter == "Unknown";
    public bool IsFilterUncheck => ActiveStatusFilter == "Uncheck";

    public string ResultsSummaryText => _allResults.Count == 0
        ? "0 rows"
        : FilteredResults.Count == _allResults.Count
            ? $"Showing {_allResults.Count} row(s)"
            : $"Showing {FilteredResults.Count} / {_allResults.Count} row(s)";

    // --- Live Run State & KPI Stats ---
    [ObservableProperty] private bool _isRunning;
    [ObservableProperty] private bool _isPaused;
    [ObservableProperty] private int _totalCount;
    [ObservableProperty] private int _processedCount;
    [ObservableProperty] private int _validCount;
    [ObservableProperty] private int _invalidCount;
    [ObservableProperty] private int _catchAllCount;
    [ObservableProperty] private int _disposableCount;
    [ObservableProperty] private int _roleBasedCount;
    [ObservableProperty] private int _riskyCount;
    [ObservableProperty] private int _unknownCount;
    [ObservableProperty] private int _uncheckedCount;
    [ObservableProperty] private int _riskyOtherCount;
    [ObservableProperty] private double _progressPercent;
    [ObservableProperty] private string _speedText = "0.0 /s";
    [ObservableProperty] private string _runStatusText = "Ready (Zero-Send SMTP Port 25)";

    public bool CanStart => !IsRunning;
    public string PauseResumeLabel => IsPaused ? "Resume" : "Pause";
    public string PauseResumeIcon => IsPaused ? "play" : "pause";

    // --- Pengaturan Engine & SMTP ---
    [ObservableProperty] private int _selectedDepthIndex = 2; // 0=Syntax, 1=Syntax+MX, 2=FullSMTP
    [ObservableProperty] private int _maxConcurrency = 8;
    [ObservableProperty] private int _perDomainConcurrency = 2;
    [ObservableProperty] private int _perDomainDelayMs = 350;
    [ObservableProperty] private string _customDnsServers = "1.1.1.1, 8.8.8.8";
    [ObservableProperty] private int _dnsTimeoutSeconds = 6;
    [ObservableProperty] private bool _fallbackToARecord = true;
    [ObservableProperty] private int _mxCacheTtlMinutes = 120;
    [ObservableProperty] private int _smtpPort = 25;
    [ObservableProperty] private int _smtpTimeoutSeconds = 12;
    [ObservableProperty] private string _heloDomain = "mail.checkus.local";
    [ObservableProperty] private string _mailFromAddress = "verify@checkus.local";
    [ObservableProperty] private bool _useStartTls = true;
    [ObservableProperty] private bool _allowInvalidTlsCertificate = true;
    [ObservableProperty] private bool _enableCatchAllDetection = true;
    [ObservableProperty] private bool _retryGreylisted = true;
    [ObservableProperty] private int _greylistRetryDelayMs = 1500;
    [ObservableProperty] private bool _autoDeduplicate = true;
    [ObservableProperty] private bool _flagDisposableDomains = true;
    [ObservableProperty] private bool _flagRoleBasedAddresses = true;
    [ObservableProperty] private bool _skipSmtpForDisposable = true;
    [ObservableProperty] private string _customDisposableDomains = string.Empty;
    [ObservableProperty] private string _whitelistedDomains = string.Empty;
    [ObservableProperty] private bool _autoCheckUpdates = true;

    // --- SOCKS5 Proxy & Network Diagnostics ---
    [ObservableProperty] private int _selectedProxyModeIndex = 0; // 0=Disabled, 1=Single, 2=RotatePool
    [ObservableProperty] private string _socks5Host = string.Empty;
    [ObservableProperty] private int _socks5Port = 1080;
    [ObservableProperty] private string _socks5Username = string.Empty;
    [ObservableProperty] private string _socks5Password = string.Empty;
    [ObservableProperty] private bool _revealSocks5Password = false;
    [ObservableProperty] private bool _socks5ResolveHostnameRemotely = true;
    [ObservableProperty] private int _socks5TimeoutSeconds = 12;
    [ObservableProperty] private bool _socks5FallbackToDirectOnError = false;
    [ObservableProperty] private string _socks5ProxyPoolText = string.Empty;
    [ObservableProperty] private string _diagnosticTargetHost = "gmail-smtp-in.l.google.com";
    [ObservableProperty] private int _diagnosticTargetPort = 25;
    [ObservableProperty] private bool _isTestingNetwork;
    [ObservableProperty] private string _networkDiagnosticSummary = "Run a Direct Port 25 or SOCKS5 tunnel test to verify outbound SMTP reachability.";
    [ObservableProperty] private IBrush _networkDiagnosticBrush = new SolidColorBrush(Color.Parse("#8b949e"));

    public bool IsSingleProxyMode => SelectedProxyModeIndex == 1;
    public bool IsPoolProxyMode => SelectedProxyModeIndex == 2;
    public string ActiveRouteBadgeText => SelectedProxyModeIndex switch
    {
        1 => string.IsNullOrWhiteSpace(Socks5Host) ? "SOCKS5 (Unset)" : $"SOCKS5 {Socks5Host}:{Socks5Port}",
        2 => $"SOCKS5 Pool ({CountPoolProxies()})",
        _ => $"Direct SMTP :{SmtpPort}"
    };
    public IBrush ActiveRouteBadgeBrush => SelectedProxyModeIndex == 0
        ? new SolidColorBrush(Color.Parse("#58a6ff"))
        : new SolidColorBrush(Color.Parse("#bc8cff"));

    public string ActiveDepthBadgeText => SelectedDepthIndex switch
    {
        0 => "Syntax Only",
        1 => "Syntax + MX",
        _ => $"SMTP :{SmtpPort} (Zero-Send)"
    };

    // --- History Sessions ---
    public ObservableCollection<ValidationSessionRecord> SavedSessions { get; } = [];
    public bool HasSavedSessions => SavedSessions.Count > 0;

    // --- Live Logs ---
    public ObservableCollection<LogRowViewModel> FilteredLogs { get; } = [];
    [ObservableProperty] private string _logSearchQuery = string.Empty;
    [ObservableProperty] private string _logLevelFilter = "ALL";
    public int MxCacheCount => _dnsResolver.ExportCache().Count;
    public bool HasFilteredLogs => FilteredLogs.Count > 0;

    public bool IsLogFilterAll => LogLevelFilter == "ALL";
    public bool IsLogFilterSmtp => LogLevelFilter == "SMTP";
    public bool IsLogFilterProxy => LogLevelFilter == "PROXY";
    public bool IsLogFilterOk => LogLevelFilter == "OK";
    public bool IsLogFilterWarn => LogLevelFilter == "WARN";
    public bool IsLogFilterError => LogLevelFilter == "ERROR";

    // --- Custom Modals & Toasts (Zero OS MessageBox) ---
    public ObservableCollection<ToastItemViewModel> Toasts { get; } = [];

    [ObservableProperty] private bool _isConfirmModalOpen;
    [ObservableProperty] private string _confirmTitle = string.Empty;
    [ObservableProperty] private string _confirmMessage = string.Empty;
    [ObservableProperty] private string _confirmButtonText = "Confirm";

    [ObservableProperty] private bool _isAboutModalOpen;
    [ObservableProperty] private bool _isCheckingUpdate;
    [ObservableProperty] private bool _isDownloadingUpdate;
    [ObservableProperty] private double _updateDownloadProgress;
    [ObservableProperty] private bool _hasAvailableUpdate;
    [ObservableProperty] private string _updateStatusText = "Not checked yet.";
    [ObservableProperty] private UpdateCheckResult? _latestUpdateResult;

    public MainWindowViewModel(
        PortableStorageService storage,
        ActivityLogService logger,
        DpapiSecretProtector protector,
        DnsMxResolver dnsResolver,
        SmtpProbeClient smtpClient,
        BulkValidationEngine engine,
        GitHubUpdateService updater,
        string appVersion,
        Action requestShutdownForRestart)
    {
        _storage = storage;
        _logger = logger;
        _protector = protector;
        _dnsResolver = dnsResolver;
        _smtpClient = smtpClient;
        _engine = engine;
        _updater = updater;
        AppVersion = appVersion;
        _requestShutdownForRestart = requestShutdownForRestart;

        LoadSettingsIntoViewModel(_storage.LoadSettings());
        RefreshSavedSessions();

        _logger.EntryAdded += OnLogEntryAdded;
        _logger.Info("App", $"CheckUS v{AppVersion} initialized in portable mode ({AppFolderPath}).");

        if (AutoCheckUpdates)
        {
            _ = CheckForUpdatesSilentlyAsync();
        }
    }

    partial void OnActiveSectionChanged(NavSection value)
    {
        OnPropertyChanged(nameof(IsValidatorSection));
        OnPropertyChanged(nameof(IsProxySection));
        OnPropertyChanged(nameof(IsHistorySection));
        OnPropertyChanged(nameof(IsLogsSection));
        OnPropertyChanged(nameof(IsSettingsSection));
    }

    partial void OnSelectedResultChanged(EmailResultItemViewModel? value)
    {
        OnPropertyChanged(nameof(HasSelectedResult));
    }

    partial void OnIsInputPanelExpandedChanged(bool value)
    {
        OnPropertyChanged(nameof(ToggleInputLabel));
    }

    partial void OnRevealSocks5PasswordChanged(bool value)
    {
        OnPropertyChanged(nameof(PasswordRevealIcon));
    }

    partial void OnIsRunningChanged(bool value)
    {
        OnPropertyChanged(nameof(CanStart));
    }

    partial void OnIsPausedChanged(bool value)
    {
        OnPropertyChanged(nameof(PauseResumeLabel));
        OnPropertyChanged(nameof(PauseResumeIcon));
    }

    protected override void OnPropertyChanged(PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (!_isLoadingSettings && e.PropertyName is not null && TrackedSettingsProperties.Contains(e.PropertyName))
        {
            HasUnsavedSettings = true;
        }
    }

    partial void OnBulkInputTextChanged(string value) => RefreshInputSummary();

    partial void OnAutoDeduplicateChanged(bool value) => RefreshInputSummary();

    private void RefreshInputSummary()
    {
        var (emails, dupes) = EmailSyntaxValidator.ParseBulkInput(BulkInputText, AutoDeduplicate);
        InputSummaryText = dupes > 0
            ? $"{emails.Count} unique ready ({dupes} dupes skipped)"
            : $"{emails.Count} addresses ready";
    }

    partial void OnSearchQueryChanged(string value) => ApplyResultFilter();

    partial void OnActiveStatusFilterChanged(string value)
    {
        OnPropertyChanged(nameof(IsFilterAll));
        OnPropertyChanged(nameof(IsFilterValid));
        OnPropertyChanged(nameof(IsFilterInvalid));
        OnPropertyChanged(nameof(IsFilterCatchAll));
        OnPropertyChanged(nameof(IsFilterDisposable));
        OnPropertyChanged(nameof(IsFilterRole));
        OnPropertyChanged(nameof(IsFilterRisky));
        OnPropertyChanged(nameof(IsFilterUnknown));
        OnPropertyChanged(nameof(IsFilterUncheck));
        ApplyResultFilter();
    }

    partial void OnLogSearchQueryChanged(string value) => ApplyLogFilter();

    partial void OnLogLevelFilterChanged(string value)
    {
        OnPropertyChanged(nameof(IsLogFilterAll));
        OnPropertyChanged(nameof(IsLogFilterSmtp));
        OnPropertyChanged(nameof(IsLogFilterProxy));
        OnPropertyChanged(nameof(IsLogFilterOk));
        OnPropertyChanged(nameof(IsLogFilterWarn));
        OnPropertyChanged(nameof(IsLogFilterError));
        ApplyLogFilter();
    }

    partial void OnSelectedProxyModeIndexChanged(int value)
    {
        OnPropertyChanged(nameof(IsSingleProxyMode));
        OnPropertyChanged(nameof(IsPoolProxyMode));
        OnPropertyChanged(nameof(ActiveRouteBadgeText));
        OnPropertyChanged(nameof(ActiveRouteBadgeBrush));
    }

    partial void OnSelectedDepthIndexChanged(int value)
    {
        OnPropertyChanged(nameof(ActiveDepthBadgeText));
    }

    partial void OnSmtpPortChanged(int value)
    {
        OnPropertyChanged(nameof(ActiveRouteBadgeText));
        OnPropertyChanged(nameof(ActiveDepthBadgeText));
    }

    partial void OnSocks5HostChanged(string value) => OnPropertyChanged(nameof(ActiveRouteBadgeText));
    partial void OnSocks5PortChanged(int value) => OnPropertyChanged(nameof(ActiveRouteBadgeText));
    partial void OnSocks5ProxyPoolTextChanged(string value) => OnPropertyChanged(nameof(ActiveRouteBadgeText));

    partial void OnForceSmoothAnimationsChanged(bool value)
    {
        if (value && ReducedMotion)
        {
            ReducedMotion = false;
        }
        SmoothAnimationsChanged?.Invoke(value && !ReducedMotion);
        PersistSettingsQuietly();
    }

    partial void OnReducedMotionChanged(bool value)
    {
        if (value && ForceSmoothAnimations)
        {
            ForceSmoothAnimations = false;
        }
        SmoothAnimationsChanged?.Invoke(ForceSmoothAnimations && !value);
        PersistSettingsQuietly();
    }

    partial void OnAutoCheckUpdatesChanged(bool value)
    {
        PersistSettingsQuietly();
    }

    private void LoadSettingsIntoViewModel(AppSettings s)
    {
        _isLoadingSettings = true;
        try
        {
            SelectedDepthIndex = s.ValidationDepth switch
            {
                ValidationDepth.SyntaxOnly => 0,
                ValidationDepth.SyntaxAndMx => 1,
                _ => 2
            };
            MaxConcurrency = s.MaxConcurrency;
            PerDomainConcurrency = s.PerDomainConcurrency;
            PerDomainDelayMs = s.PerDomainDelayMs;
            CustomDnsServers = s.CustomDnsServers;
            DnsTimeoutSeconds = s.DnsTimeoutSeconds;
            FallbackToARecord = s.FallbackToARecord;
            MxCacheTtlMinutes = s.MxCacheTtlMinutes;
            SmtpPort = s.SmtpPort;
            SmtpTimeoutSeconds = s.SmtpTimeoutSeconds;
            HeloDomain = s.HeloDomain;
            MailFromAddress = s.MailFromAddress;
            UseStartTls = s.UseStartTls;
            AllowInvalidTlsCertificate = s.AllowInvalidTlsCertificate;
            EnableCatchAllDetection = s.EnableCatchAllDetection;
            RetryGreylisted = s.RetryGreylisted;
            GreylistRetryDelayMs = s.GreylistRetryDelayMs;
            AutoDeduplicate = s.AutoDeduplicate;
            FlagDisposableDomains = s.FlagDisposableDomains;
            FlagRoleBasedAddresses = s.FlagRoleBasedAddresses;
            SkipSmtpForDisposable = s.SkipSmtpForDisposable;
            CustomDisposableDomains = s.CustomDisposableDomains;
            WhitelistedDomains = s.WhitelistedDomains;

            SelectedProxyModeIndex = s.ProxyMode switch
            {
                Socks5ProxyMode.SingleProxy => 1,
                Socks5ProxyMode.RotatePool => 2,
                _ => 0
            };
            Socks5Host = s.Socks5Host;
            Socks5Port = s.Socks5Port;
            Socks5Username = s.Socks5Username;
            Socks5Password = _protector.Unprotect(s.Socks5PasswordEncrypted);
            Socks5ResolveHostnameRemotely = s.Socks5ResolveHostnameRemotely;
            Socks5TimeoutSeconds = s.Socks5TimeoutSeconds;
            Socks5FallbackToDirectOnError = s.Socks5FallbackToDirectOnError;
            Socks5ProxyPoolText = _protector.Unprotect(s.Socks5ProxyPoolEncrypted);

            RegisterConfiguredProxySecrets();

            ForceSmoothAnimations = s.ForceSmoothAnimations;
            ReducedMotion = !s.ForceSmoothAnimations && s.ReducedMotion;
            AutoCheckUpdates = s.AutoCheckUpdates;
            _lastUpdateCheckUtc = s.LastUpdateCheckUtc;
            HasUnsavedSettings = false;
        }
        finally
        {
            _isLoadingSettings = false;
        }
    }

    private void RegisterConfiguredProxySecrets()
    {
        _logger.ClearRegisteredSecrets();
        _logger.RegisterSecret(Socks5Password);

        if (string.IsNullOrWhiteSpace(Socks5ProxyPoolText))
        {
            return;
        }

        foreach (var line in Socks5ProxyPoolText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                continue;
            }

            if (Socks5ProxyEndpoint.TryParse(trimmed, Socks5ResolveHostnameRemotely, out var ep, out _) && ep is not null)
            {
                _logger.RegisterSecret(ep.Password);
            }
        }
    }

    public AppSettings BuildSettingsSnapshot()
    {
        var depth = SelectedDepthIndex switch
        {
            0 => ValidationDepth.SyntaxOnly,
            1 => ValidationDepth.SyntaxAndMx,
            _ => ValidationDepth.FullSmtp
        };

        var proxyMode = SelectedProxyModeIndex switch
        {
            1 => Socks5ProxyMode.SingleProxy,
            2 => Socks5ProxyMode.RotatePool,
            _ => Socks5ProxyMode.Disabled
        };

        RegisterConfiguredProxySecrets();

        return new AppSettings
        {
            ValidationDepth = depth,
            MaxConcurrency = Math.Clamp(MaxConcurrency, 1, 64),
            PerDomainConcurrency = Math.Clamp(PerDomainConcurrency, 1, 16),
            PerDomainDelayMs = Math.Clamp(PerDomainDelayMs, 0, 10000),
            CustomDnsServers = CustomDnsServers.Trim(),
            DnsTimeoutSeconds = Math.Clamp(DnsTimeoutSeconds, 2, 30),
            FallbackToARecord = FallbackToARecord,
            MxCacheTtlMinutes = Math.Clamp(MxCacheTtlMinutes, 5, 1440),
            SmtpPort = Math.Clamp(SmtpPort, 1, 65535),
            SmtpTimeoutSeconds = Math.Clamp(SmtpTimeoutSeconds, 3, 60),
            HeloDomain = string.IsNullOrWhiteSpace(HeloDomain) ? "mail.checkus.local" : HeloDomain.Trim(),
            MailFromAddress = string.IsNullOrWhiteSpace(MailFromAddress) ? "verify@checkus.local" : MailFromAddress.Trim(),
            UseStartTls = UseStartTls,
            AllowInvalidTlsCertificate = AllowInvalidTlsCertificate,
            EnableCatchAllDetection = EnableCatchAllDetection,
            RetryGreylisted = RetryGreylisted,
            GreylistRetryDelayMs = Math.Clamp(GreylistRetryDelayMs, 300, 15000),
            AutoDeduplicate = AutoDeduplicate,
            FlagDisposableDomains = FlagDisposableDomains,
            FlagRoleBasedAddresses = FlagRoleBasedAddresses,
            SkipSmtpForDisposable = SkipSmtpForDisposable,
            CustomDisposableDomains = CustomDisposableDomains.Trim(),
            WhitelistedDomains = WhitelistedDomains.Trim(),

            ProxyMode = proxyMode,
            Socks5Host = Socks5Host.Trim(),
            Socks5Port = Math.Clamp(Socks5Port, 1, 65535),
            Socks5Username = Socks5Username.Trim(),
            Socks5PasswordEncrypted = _protector.Protect(Socks5Password),
            Socks5ResolveHostnameRemotely = Socks5ResolveHostnameRemotely,
            Socks5TimeoutSeconds = Math.Clamp(Socks5TimeoutSeconds, 3, 60),
            Socks5FallbackToDirectOnError = Socks5FallbackToDirectOnError,
            Socks5ProxyPoolEncrypted = _protector.Protect(Socks5ProxyPoolText),

            ForceSmoothAnimations = ForceSmoothAnimations,
            ReducedMotion = ReducedMotion,
            AutoCheckUpdates = AutoCheckUpdates,
            LastUpdateCheckUtc = _lastUpdateCheckUtc
        };
    }

    private void PersistSettingsQuietly()
    {
        if (_isLoadingSettings)
        {
            return;
        }

        try
        {
            _storage.SaveSettings(BuildSettingsSnapshot());
            HasUnsavedSettings = false;
        }
        catch
        {
            // Abaikan error persistensi ringan saat startup
        }
    }

    // ==================== COMMANDS: NAVIGASI & LAYOUT ====================
    [RelayCommand]
    private void Navigate(string sectionName)
    {
        if (Enum.TryParse<NavSection>(sectionName, out var sec))
        {
            ActiveSection = sec;
            if (sec == NavSection.History)
            {
                RefreshSavedSessions();
            }
            else if (sec == NavSection.Settings)
            {
                OnPropertyChanged(nameof(MxCacheCount));
            }
        }
    }

    [RelayCommand] private void ToggleSidebar() => IsSidebarOpen = !IsSidebarOpen;
    [RelayCommand] private void ToggleInspector() => IsInspectorOpen = !IsInspectorOpen;
    [RelayCommand] private void ToggleLogsDrawer() => IsLogsDrawerOpen = !IsLogsDrawerOpen;
    [RelayCommand] private void ToggleInputPanel() => IsInputPanelExpanded = !IsInputPanelExpanded;
    [RelayCommand] private void ToggleRevealPassword() => RevealSocks5Password = !RevealSocks5Password;

    [RelayCommand]
    private void SetStatusFilter(string filter) => ActiveStatusFilter = filter;

    [RelayCommand]
    private void SetLogLevelFilter(string level) => LogLevelFilter = level;

    // ==================== COMMANDS: BULK VALIDATION ====================
    [RelayCommand]
    private void LoadSampleEmails()
    {
        if (IsRunning)
        {
            ShowToast("Validation active", "Stop the active validation run before replacing the bulk input.", ToastKind.Warning);
            return;
        }

        BulkInputText = string.Join(Environment.NewLine, new[]
        {
            "postmaster@gmail.com",
            "info@cloudflare.com",
            "hello@github.com",
            "temp.user@mailinator.com",
            "user@gmial.com",
            "invalid-email-no-at",
            "nobody@nonexistent-domain-checkus-test.invalid"
        });
        ShowToast("Sample loaded", "Loaded 7 sample email addresses covering valid, role, disposable, typo, and invalid cases.", ToastKind.Info);
    }

    [RelayCommand]
    private async Task StartValidationAsync()
    {
        if (IsRunning)
        {
            return;
        }

        var (emails, duplicates) = EmailSyntaxValidator.ParseBulkInput(BulkInputText, AutoDeduplicate);
        if (emails.Count == 0)
        {
            ShowToast("Empty email list", "Paste or import at least one email address before starting.", ToastKind.Warning);
            return;
        }

        var settings = BuildSettingsSnapshot();
        _storage.SaveSettings(settings);
        HasUnsavedSettings = false;

        _allResults.Clear();
        FilteredResults.Clear();
        _filteredSet.Clear();

        var models = new List<EmailValidationResult>(emails.Count);
        var map = new Dictionary<string, EmailResultItemViewModel>(emails.Count);

        foreach (var raw in emails)
        {
            var model = new EmailValidationResult
            {
                OriginalInput = raw,
                Email = raw,
                Status = ValidationStatus.Pending,
                Reason = "Queued"
            };
            models.Add(model);
            var vm = new EmailResultItemViewModel(model);
            _allResults.Add(vm);
            map[model.Id] = vm;
        }

        SelectedResult = _allResults.FirstOrDefault();
        ApplyResultFilter();

        TotalCount = models.Count;
        ProcessedCount = 0;
        ValidCount = 0;
        InvalidCount = 0;
        CatchAllCount = 0;
        DisposableCount = 0;
        RoleBasedCount = 0;
        RiskyCount = 0;
        UnknownCount = 0;
        UncheckedCount = 0;
        RiskyOtherCount = 0;
        ProgressPercent = 0;
        SpeedText = "0.0 /s";
        IsPaused = false;
        IsRunning = true;
        RunStatusText = $"Running {ActiveDepthBadgeText} ({ActiveRouteBadgeText})...";

        if (duplicates > 0)
        {
            _logger.Info("Input", $"Removed {duplicates} duplicate email(s) prior to validation.");
        }

        var runId = Interlocked.Increment(ref _validationRunId);
        _validationCts?.Dispose();
        _validationCts = new CancellationTokenSource();
        var ct = _validationCts.Token;

        var runTask = ExecuteBulkRunInternalAsync(runId, models, map, settings, ct);
        _activeValidationTask = runTask;
        await runTask;
    }

    private async Task ExecuteBulkRunInternalAsync(
        int runId,
        List<EmailValidationResult> models,
        Dictionary<string, EmailResultItemViewModel> map,
        AppSettings settings,
        CancellationToken ct)
    {
        try
        {
            await _engine.RunBulkAsync(
                models,
                settings,
                onItemUpdated: updated =>
                {
                    Dispatcher.UIThread.Post(() =>
                    {
                        if (runId != Volatile.Read(ref _validationRunId) || ct.IsCancellationRequested)
                        {
                            return;
                        }

                        if (map.TryGetValue(updated.Id, out var rowVm))
                        {
                            rowVm.RefreshFromModel();
                            SyncSingleRowWithFilter(rowVm);
                        }
                    }, DispatcherPriority.Background);
                },
                onStatsUpdated: stats =>
                {
                    Dispatcher.UIThread.Post(() =>
                    {
                        if (runId != Volatile.Read(ref _validationRunId) || ct.IsCancellationRequested)
                        {
                            return;
                        }

                        TotalCount = stats.Total;
                        ProcessedCount = stats.Processed;
                        ValidCount = stats.Valid;
                        InvalidCount = stats.Invalid;
                        CatchAllCount = stats.CatchAll;
                        DisposableCount = stats.Disposable;
                        RoleBasedCount = stats.RoleBased;
                        RiskyCount = stats.Risky;
                        UnknownCount = stats.Unknown;
                        UncheckedCount = stats.Unchecked;
                        RiskyOtherCount = stats.RiskyOrUnknown;
                        ProgressPercent = stats.ProgressPercent;
                        SpeedText = $"{stats.EmailsPerSecond:0.0} /s";
                    }, DispatcherPriority.Background);
                },
                ct: ct);

            if (runId != Volatile.Read(ref _validationRunId))
            {
                return;
            }

            ApplyStatsFromModels(models);
            RunStatusText = $"Completed {ProcessedCount}/{TotalCount} — Valid: {ValidCount}, Invalid: {InvalidCount}, Unknown: {UnknownCount}, Uncheck: {UncheckedCount}";
            SaveCurrentSession(models, settings);
            _storage.SaveMxCache(_dnsResolver.ExportCache());
            OnPropertyChanged(nameof(MxCacheCount));
            ShowToast("Validation completed", $"Checked {TotalCount} email(s): {ValidCount} valid, {InvalidCount} invalid, {UnknownCount} unknown, {UncheckedCount} uncheck.", ToastKind.Success);
        }
        catch (OperationCanceledException)
        {
            if (runId != Volatile.Read(ref _validationRunId))
            {
                return;
            }

            foreach (var rowVm in _allResults)
            {
                rowVm.RefreshFromModel();
            }
            ApplyStatsFromModels(models);

            RunStatusText = $"Stopped at {ProcessedCount}/{TotalCount} — Valid: {ValidCount}, Unknown: {UnknownCount}, Uncheck: {UncheckedCount}";
            ShowToast("Validation stopped", $"Processed {ProcessedCount}/{TotalCount}. {UncheckedCount} email(s) moved to Uncheck.", ToastKind.Warning);
        }
        catch (Exception ex)
        {
            if (runId != Volatile.Read(ref _validationRunId))
            {
                return;
            }

            RunStatusText = "Validation failed";
            _logger.Error("Engine", $"Unexpected bulk validation error: {ex.Message}");
            ShowToast("Validation error", ex.Message, ToastKind.Error);
        }
        finally
        {
            if (runId == Volatile.Read(ref _validationRunId))
            {
                IsRunning = false;
                IsPaused = false;
                ApplyResultFilter();
            }
        }
    }

    private void ApplyStatsFromModels(IReadOnlyCollection<EmailValidationResult> models)
    {
        TotalCount = models.Count;
        ValidCount = models.Count(m => m.Status == ValidationStatus.Valid);
        InvalidCount = models.Count(m => m.Status == ValidationStatus.Invalid);
        CatchAllCount = models.Count(m => m.Status == ValidationStatus.CatchAll);
        DisposableCount = models.Count(m => m.Status == ValidationStatus.Disposable);
        RoleBasedCount = models.Count(m => m.Status == ValidationStatus.RoleBased);
        RiskyCount = models.Count(m => m.Status == ValidationStatus.Risky);
        UnknownCount = models.Count(m => ValidationStatusClassifier.IsUnknown(m.Status));
        UncheckedCount = models.Count(m => ValidationStatusClassifier.IsUnchecked(m.Status));
        RiskyOtherCount = RiskyCount + UnknownCount;
        ProcessedCount = models.Count - UncheckedCount;
    }

    private async Task StopAndAbandonActiveRunAsync()
    {
        Interlocked.Increment(ref _validationRunId);
        if (_validationCts is not null)
        {
            _engine.Resume();
            try { _validationCts.Cancel(); } catch { }
        }

        if (_activeValidationTask is not null)
        {
            try
            {
                await _activeValidationTask;
            }
            catch
            {
                // Abaikan pengecualian pembatalan task lama
            }
        }

        IsRunning = false;
        IsPaused = false;
    }

    [RelayCommand]
    private void TogglePauseResume()
    {
        if (!IsRunning)
        {
            return;
        }

        if (IsPaused)
        {
            _engine.Resume();
            IsPaused = false;
            RunStatusText = $"Running {ActiveDepthBadgeText} ({ActiveRouteBadgeText})...";
        }
        else
        {
            _engine.Pause();
            IsPaused = true;
            RunStatusText = "Paused — click Resume to continue";
        }
    }

    [RelayCommand]
    private void StopValidation()
    {
        if (!IsRunning)
        {
            return;
        }

        _engine.Resume();
        _validationCts?.Cancel();
    }

    [RelayCommand]
    private void RequestClearResults()
    {
        if (_allResults.Count == 0 && string.IsNullOrWhiteSpace(BulkInputText) && !IsRunning)
        {
            return;
        }

        OpenConfirmModal(
            "Clear Validation Workspace?",
            "This will stop any active validation run and clear the current bulk input and all displayed validation results. Saved sessions in History remain intact.",
            "Clear All",
            async () =>
            {
                await StopAndAbandonActiveRunAsync();

                BulkInputText = string.Empty;
                _allResults.Clear();
                FilteredResults.Clear();
                _filteredSet.Clear();
                SelectedResult = null;
                NotifyResultsStateChanged();
                TotalCount = 0;
                ProcessedCount = 0;
                ValidCount = 0;
                InvalidCount = 0;
                CatchAllCount = 0;
                DisposableCount = 0;
                RoleBasedCount = 0;
                RiskyCount = 0;
                UnknownCount = 0;
                UncheckedCount = 0;
                RiskyOtherCount = 0;
                ProgressPercent = 0;
                SpeedText = "0.0 /s";
                RunStatusText = "Workspace cleared";
                ShowToast("Workspace cleared", "Bulk input and result rows have been cleared.", ToastKind.Info);
            });
    }

    // ==================== COMMANDS: IMPORT & EXPORT ====================
    public async Task ImportFileAsync(string filePath)
    {
        if (IsRunning)
        {
            ShowToast("Validation active", "Stop the active validation run before importing a new file.", ToastKind.Warning);
            return;
        }

        try
        {
            var (emails, dupes) = await ImportExportService.ImportFromFileAsync(filePath, AutoDeduplicate);
            if (emails.Count == 0)
            {
                ShowToast("No emails found", $"No email addresses were extracted from {Path.GetFileName(filePath)}.", ToastKind.Warning);
                return;
            }

            BulkInputText = string.Join(Environment.NewLine, emails);
            _logger.Ok("Import", $"Imported {emails.Count} email(s) from {Path.GetFileName(filePath)} ({dupes} duplicate(s) removed).");
            ShowToast("File imported", $"Loaded {emails.Count} email(s) from {Path.GetFileName(filePath)}.", ToastKind.Success);
        }
        catch (Exception ex)
        {
            _logger.Error("Import", $"Failed to import {filePath}: {ex.Message}");
            ShowToast("Import failed", ex.Message, ToastKind.Error);
        }
    }

    public async Task ExportResultsAsync(string format, string scope)
    {
        var items = scope switch
        {
            "valid" => _allResults.Where(x => x.Status == ValidationStatus.Valid).Select(x => x.Model).ToList(),
            "invalid" => _allResults.Where(x => x.Status == ValidationStatus.Invalid).Select(x => x.Model).ToList(),
            "catchall" => _allResults.Where(x => x.Status == ValidationStatus.CatchAll).Select(x => x.Model).ToList(),
            "risky" => _allResults.Where(x => x.Status == ValidationStatus.Risky).Select(x => x.Model).ToList(),
            "unknown" => _allResults.Where(x => ValidationStatusClassifier.IsUnknown(x.Status)).Select(x => x.Model).ToList(),
            "uncheck" => _allResults.Where(x => ValidationStatusClassifier.IsUnchecked(x.Status)).Select(x => x.Model).ToList(),
            "filtered" => FilteredResults.Select(x => x.Model).ToList(),
            _ => _allResults.Select(x => x.Model).ToList()
        };

        if (items.Count == 0)
        {
            ShowToast("Nothing to export", $"There are no '{scope}' rows to export.", ToastKind.Warning);
            return;
        }

        try
        {
            _storage.Paths.EnsureDirectories();
            var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            var ext = format.ToLowerInvariant();
            var fileName = $"checkus-{scope}-{stamp}.{ext}";
            var outPath = Path.Combine(_storage.Paths.ExportsDirectory, fileName);

            switch (ext)
            {
                case "txt":
                    await ImportExportService.ExportTxtAsync(outPath, items);
                    break;
                case "json":
                    await ImportExportService.ExportJsonAsync(outPath, items);
                    break;
                default:
                    await ImportExportService.ExportCsvAsync(outPath, items);
                    break;
            }

            _logger.Ok("Export", $"Exported {items.Count} row(s) [{scope}] to {outPath}");
            ShowToast("Export saved", $"Saved {items.Count} email(s) to data/exports/{fileName}", ToastKind.Success);
        }
        catch (Exception ex)
        {
            _logger.Error("Export", $"Export failed: {ex.Message}");
            ShowToast("Export failed", ex.Message, ToastKind.Error);
        }
    }

    [RelayCommand] private Task ExportValidTxtAsync() => ExportResultsAsync("txt", "valid");
    [RelayCommand] private Task ExportInvalidTxtAsync() => ExportResultsAsync("txt", "invalid");
    [RelayCommand] private Task ExportCatchAllTxtAsync() => ExportResultsAsync("txt", "catchall");
    [RelayCommand] private Task ExportRiskyTxtAsync() => ExportResultsAsync("txt", "risky");
    [RelayCommand] private Task ExportUnknownTxtAsync() => ExportResultsAsync("txt", "unknown");
    [RelayCommand] private Task ExportUncheckTxtAsync() => ExportResultsAsync("txt", "uncheck");
    [RelayCommand] private Task ExportFilteredTxtAsync() => ExportResultsAsync("txt", "filtered");
    [RelayCommand] private Task ExportFilteredCsvAsync() => ExportResultsAsync("csv", "filtered");
    [RelayCommand] private Task ExportUnknownCsvAsync() => ExportResultsAsync("csv", "unknown");
    [RelayCommand] private Task ExportUncheckCsvAsync() => ExportResultsAsync("csv", "uncheck");
    [RelayCommand] private Task ExportAllCsvAsync() => ExportResultsAsync("csv", "all");
    [RelayCommand] private Task ExportAllJsonAsync() => ExportResultsAsync("json", "all");

    [RelayCommand]
    private async Task ExportSplitTxtAsync()
    {
        if (_allResults.Count == 0)
        {
            ShowToast("Nothing to export", "There are no validation rows to export.", ToastKind.Warning);
            return;
        }

        try
        {
            _storage.Paths.EnsureDirectories();
            var folderName = $"split-{DateTime.Now:yyyyMMdd-HHmmss}";
            var outDir = Path.Combine(_storage.Paths.ExportsDirectory, folderName);
            var summary = await ImportExportService.ExportSplitByStatusTxtAsync(
                outDir,
                _allResults.Select(x => x.Model));

            if (summary.Count == 0)
            {
                ShowToast("Nothing to export", "No categorized results found to write.", ToastKind.Warning);
                return;
            }

            var detail = string.Join(", ", summary.Select(kv => $"{kv.Key} ({kv.Value})"));
            _logger.Ok("Export", $"Exported split TXT outputs to {outDir}: {detail}");
            ShowToast("Split TXT exported", $"Saved {summary.Count} file(s) to data/exports/{folderName}/", ToastKind.Success);
        }
        catch (Exception ex)
        {
            _logger.Error("Export", $"Split export failed: {ex.Message}");
            ShowToast("Export failed", ex.Message, ToastKind.Error);
        }
    }

    // ==================== COMMANDS: SOCKS5 PROXY & PORT 25 DIAGNOSTICS ====================
    [RelayCommand]
    private void SaveSettings()
    {
        try
        {
            var settings = BuildSettingsSnapshot();
            _storage.SaveSettings(settings);
            HasUnsavedSettings = false;
            _logger.Ok("Settings", "Portable settings saved (SOCKS5 credentials encrypted with DPAPI).");
            ShowToast("Settings saved", "Configuration persisted to data/settings.json.", ToastKind.Success);
        }
        catch (Exception ex)
        {
            _logger.Error("Settings", $"Failed to save settings: {ex.Message}");
            ShowToast("Save failed", ex.Message, ToastKind.Error);
        }
    }

    [RelayCommand]
    private async Task TestDirectPort25Async()
    {
        if (IsTestingNetwork)
        {
            return;
        }

        IsTestingNetwork = true;
        NetworkDiagnosticSummary = $"Testing direct TCP Port {DiagnosticTargetPort} to {DiagnosticTargetHost}...";
        NetworkDiagnosticBrush = new SolidColorBrush(Color.Parse("#58a6ff"));

        try
        {
            var res = await _smtpClient.TestPort25ConnectivityAsync(
                DiagnosticTargetHost.Trim(),
                Math.Clamp(DiagnosticTargetPort, 1, 65535),
                socks5Proxy: null,
                timeout: TimeSpan.FromSeconds(Math.Clamp(SmtpTimeoutSeconds, 4, 25)),
                CancellationToken.None);

            NetworkDiagnosticSummary = res.Reachable
                ? $"{res.Message}\nBanner: {res.Banner}"
                : res.Message;
            NetworkDiagnosticBrush = new SolidColorBrush(Color.Parse(res.Reachable ? "#3fb950" : "#f85149"));

            if (res.Reachable)
            {
                _logger.Ok("Port25", $"{res.Message} | Banner: {res.Banner}");
                ShowToast("Port 25 Open", res.Message, ToastKind.Success);
            }
            else
            {
                _logger.Warn("Port25", res.Message);
                ShowToast("Port 25 Blocked / Unreachable", "Direct Port 25 failed. Configure a SOCKS5 proxy to tunnel SMTP checks.", ToastKind.Warning);
            }
        }
        finally
        {
            IsTestingNetwork = false;
        }
    }

    [RelayCommand]
    private async Task TestSocks5ProxyAsync()
    {
        if (IsTestingNetwork)
        {
            return;
        }

        var settings = BuildSettingsSnapshot();
        if (settings.ProxyMode == Socks5ProxyMode.Disabled)
        {
            ShowToast("SOCKS5 Disabled", "Select 'Single SOCKS5 Proxy' or 'Rotate SOCKS5 Pool' first.", ToastKind.Warning);
            return;
        }

        var proxies = _engine.ResolveConfiguredProxies(settings);
        if (proxies.Count == 0)
        {
            ShowToast("No SOCKS5 Proxy Configured", "Enter a valid SOCKS5 host and port (or pool entries) before testing.", ToastKind.Warning);
            return;
        }

        var targetProxy = proxies[0];
        IsTestingNetwork = true;
        NetworkDiagnosticSummary = $"Testing SOCKS5 tunnel {targetProxy.ToSafeDisplayString()} -> {DiagnosticTargetHost}:{DiagnosticTargetPort}...";
        NetworkDiagnosticBrush = new SolidColorBrush(Color.Parse("#bc8cff"));

        try
        {
            var res = await Socks5TcpConnector.TestProxyPort25Async(
                targetProxy,
                DiagnosticTargetHost.Trim(),
                Math.Clamp(DiagnosticTargetPort, 1, 65535),
                TimeSpan.FromSeconds(Math.Clamp(Socks5TimeoutSeconds, 4, 30)),
                CancellationToken.None);

            NetworkDiagnosticSummary = res.Success
                ? $"{res.Message}\nBanner: {res.SmtpBanner}"
                : $"{res.ProxyDisplay} failed: {res.Message}";
            NetworkDiagnosticBrush = new SolidColorBrush(Color.Parse(res.Success ? "#3fb950" : "#f85149"));

            if (res.Success)
            {
                _logger.Proxy("SOCKS5", $"{res.Message} | Banner: {res.SmtpBanner}");
                ShowToast("SOCKS5 Port 25 OK", res.Message, ToastKind.Success);
            }
            else
            {
                _logger.Error("SOCKS5", $"{res.ProxyDisplay}: {res.Message}");
                ShowToast("SOCKS5 Test Failed", res.Message, ToastKind.Error);
            }
        }
        finally
        {
            IsTestingNetwork = false;
        }
    }

    // ==================== COMMANDS: HISTORY & CACHE ====================
    [RelayCommand]
    private void RefreshSavedSessions()
    {
        SavedSessions.Clear();
        foreach (var rec in _storage.LoadRecentSessions())
        {
            SavedSessions.Add(rec);
        }
        OnPropertyChanged(nameof(HasSavedSessions));
    }

    [RelayCommand]
    private void LoadSession(ValidationSessionRecord? session)
    {
        if (session is null)
        {
            return;
        }

        if (IsRunning)
        {
            OpenConfirmModal(
                "Stop Active Run & Load Session?",
                $"Validation is currently running. Stop the active run and load saved session '{session.Name}' ({session.TotalCount} emails)?",
                "Stop & Load",
                async () =>
                {
                    await StopAndAbandonActiveRunAsync();
                    ApplyLoadedSession(session);
                });
            return;
        }

        ApplyLoadedSession(session);
    }

    private void ApplyLoadedSession(ValidationSessionRecord session)
    {
        _allResults.Clear();
        foreach (var item in session.Results)
        {
            _allResults.Add(new EmailResultItemViewModel(item));
        }

        TotalCount = session.TotalCount;
        ValidCount = session.ValidCount;
        InvalidCount = session.InvalidCount;
        CatchAllCount = session.CatchAllCount;
        DisposableCount = session.Results.Count(r => r.Status == ValidationStatus.Disposable);
        RoleBasedCount = session.Results.Count(r => r.Status == ValidationStatus.RoleBased);
        RiskyCount = session.Results.Count(r => r.Status == ValidationStatus.Risky);
        UnknownCount = session.Results.Count(r => ValidationStatusClassifier.IsUnknown(r.Status));
        UncheckedCount = session.Results.Count(r => ValidationStatusClassifier.IsUnchecked(r.Status));
        ProcessedCount = Math.Max(0, session.Results.Count - UncheckedCount);
        RiskyOtherCount = RiskyCount + UnknownCount;
        ProgressPercent = session.TotalCount == 0 ? 0 : Math.Round((double)ProcessedCount / session.TotalCount * 100.0, 1);
        SpeedText = "0.0 /s";
        SelectedResult = _allResults.FirstOrDefault();
        ApplyResultFilter();
        ActiveSection = NavSection.Validator;
        RunStatusText = $"Loaded session '{session.Name}' ({session.TotalCount} emails)";
        ShowToast("Session loaded", $"Loaded {session.TotalCount} validation record(s).", ToastKind.Info);
    }

    [RelayCommand]
    private void RequestDeleteSession(ValidationSessionRecord? session)
    {
        if (session is null)
        {
            return;
        }

        OpenConfirmModal(
            "Delete Saved Session?",
            $"Permanently delete session '{session.Name}' ({session.TotalCount} emails) from data/sessions/?",
            "Delete Session",
            () =>
            {
                _storage.DeleteSession(session.SessionId);
                RefreshSavedSessions();
                ShowToast("Session deleted", $"Deleted '{session.Name}'.", ToastKind.Info);
            });
    }

    [RelayCommand]
    private void RequestClearMxCache()
    {
        OpenConfirmModal(
            "Clear DNS MX & Catch-All Cache?",
            "Clears all cached domain MX records and catch-all flags in memory and data/mx-cache.json.",
            "Clear Cache",
            () =>
            {
                _dnsResolver.ClearCache();
                _storage.SaveMxCache([]);
                OnPropertyChanged(nameof(MxCacheCount));
                _logger.Info("Cache", "Cleared DNS MX and Catch-All cache.");
                ShowToast("Cache cleared", "DNS MX and Catch-All domain cache has been reset.", ToastKind.Info);
            });
    }

    // ==================== COMMANDS: LOGS ====================
    [RelayCommand]
    private void ClearLogs()
    {
        _logger.ClearMemory();
        _allLogs.Clear();
        FilteredLogs.Clear();
        OnPropertyChanged(nameof(HasFilteredLogs));
    }

    [RelayCommand]
    private void OpenExportsFolder() => OpenShellPath(_storage.Paths.ExportsDirectory);

    [RelayCommand]
    private void OpenLogsFolder() => OpenShellPath(_storage.Paths.LogsDirectory);

    [RelayCommand]
    private void OpenDataFolder() => OpenShellPath(_storage.Paths.DataDirectory);

    [RelayCommand]
    private void OpenUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return;
        }
        OpenShellPath(url);
    }

    // ==================== COMMANDS: ABOUT & UPDATER ====================
    [RelayCommand]
    private void OpenAboutModal()
    {
        IsAboutModalOpen = true;
    }

    [RelayCommand]
    private void CloseAboutModal()
    {
        IsAboutModalOpen = false;
    }

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (IsCheckingUpdate)
        {
            return;
        }

        IsCheckingUpdate = true;
        UpdateStatusText = "Checking GitHub Releases (aozora-kenzu/CheckUS)...";

        try
        {
            var res = await _updater.CheckForUpdatesAsync(AppVersion);
            _lastUpdateCheckUtc = DateTimeOffset.UtcNow;
            PersistSettingsQuietly();
            LatestUpdateResult = res;
            HasAvailableUpdate = res.Success && res.UpdateAvailable;

            if (!res.Success)
            {
                UpdateStatusText = res.ErrorMessage ?? "Update check failed.";
                ShowToast("Update check", UpdateStatusText, ToastKind.Warning);
            }
            else if (res.UpdateAvailable)
            {
                UpdateStatusText = $"New release available: v{res.LatestVersion} (current v{AppVersion})";
                ShowToast("Update available", $"CheckUS v{res.LatestVersion} is ready to download.", ToastKind.Success);
            }
            else
            {
                UpdateStatusText = $"You are running the latest version (v{AppVersion}).";
                ShowToast("Up to date", $"CheckUS v{AppVersion} is the latest release.", ToastKind.Info);
            }
        }
        finally
        {
            IsCheckingUpdate = false;
        }
    }

    private async Task CheckForUpdatesSilentlyAsync()
    {
        await Task.Delay(2500);
        var res = await _updater.CheckForUpdatesAsync(AppVersion);
        Dispatcher.UIThread.Post(() =>
        {
            _lastUpdateCheckUtc = DateTimeOffset.UtcNow;
            PersistSettingsQuietly();
            LatestUpdateResult = res;
            HasAvailableUpdate = res.Success && res.UpdateAvailable;
            if (res.Success && res.UpdateAvailable)
            {
                UpdateStatusText = $"New release available: v{res.LatestVersion} (current v{AppVersion})";
                ShowToast("Update available", $"CheckUS v{res.LatestVersion} is available. Open About to update & restart.", ToastKind.Info);
            }
            else if (res.Success)
            {
                UpdateStatusText = $"You are running the latest version (v{AppVersion}).";
            }
        });
    }

    [RelayCommand]
    private async Task DownloadAndRestartUpdateAsync()
    {
        if (IsDownloadingUpdate || LatestUpdateResult is null || !LatestUpdateResult.UpdateAvailable)
        {
            return;
        }

        IsDownloadingUpdate = true;
        UpdateDownloadProgress = 0;
        UpdateStatusText = $"Downloading v{LatestUpdateResult.LatestVersion} and verifying SHA-256...";

        try
        {
            var progress = new Progress<double>(pct =>
            {
                Dispatcher.UIThread.Post(() => UpdateDownloadProgress = pct);
            });

            var (ok, stagedPath, msg) = await _updater.DownloadAndVerifyUpdateAsync(LatestUpdateResult, progress);
            if (!ok || string.IsNullOrWhiteSpace(stagedPath))
            {
                UpdateStatusText = msg;
                ShowToast("Update failed", msg, ToastKind.Error);
                return;
            }

            if (!_updater.LaunchPortableReplaceAndRestart(stagedPath, out var restartMsg))
            {
                UpdateStatusText = restartMsg;
                ShowToast("Manual restart required", restartMsg, ToastKind.Warning);
                return;
            }

            UpdateStatusText = restartMsg;
            _storage.SaveSettings(BuildSettingsSnapshot());
            _storage.SaveMxCache(_dnsResolver.ExportCache());
            _requestShutdownForRestart();
        }
        finally
        {
            IsDownloadingUpdate = false;
        }
    }

    // ==================== CONFIRM MODAL & TOASTS ====================
    private void OpenConfirmModal(string title, string message, string confirmButtonText, Action onConfirmed)
    {
        OpenConfirmModal(title, message, confirmButtonText, () =>
        {
            onConfirmed();
            return Task.CompletedTask;
        });
    }

    private void OpenConfirmModal(string title, string message, string confirmButtonText, Func<Task> onConfirmedAsync)
    {
        ConfirmTitle = title;
        ConfirmMessage = message;
        ConfirmButtonText = confirmButtonText;
        _pendingConfirmAsyncAction = onConfirmedAsync;
        IsConfirmModalOpen = true;
    }

    [RelayCommand]
    private async Task ConfirmModalProceedAsync()
    {
        var act = _pendingConfirmAsyncAction;
        _pendingConfirmAsyncAction = null;
        IsConfirmModalOpen = false;
        if (act is not null)
        {
            await act();
        }
    }

    [RelayCommand]
    private void ConfirmModalCancel()
    {
        _pendingConfirmAsyncAction = null;
        IsConfirmModalOpen = false;
    }

    [RelayCommand]
    private void DismissToast(ToastItemViewModel? toast)
    {
        if (toast is not null)
        {
            Toasts.Remove(toast);
        }
    }

    public void ShowToast(string title, string message, ToastKind kind)
    {
        Dispatcher.UIThread.Post(() =>
        {
            var toast = new ToastItemViewModel(title, message, kind);
            Toasts.Insert(0, toast);
            while (Toasts.Count > 4)
            {
                Toasts.RemoveAt(Toasts.Count - 1);
            }

            _ = Task.Run(async () =>
            {
                await Task.Delay(4500);
                Dispatcher.UIThread.Post(() => Toasts.Remove(toast));
            });
        });
    }

    // ==================== HELPERS ====================
    private bool MatchesResultFilter(EmailResultItemViewModel row, string trimmedQuery)
    {
        var matchesStatus = ActiveStatusFilter switch
        {
            "Valid" => row.Status == ValidationStatus.Valid,
            "Invalid" => row.Status == ValidationStatus.Invalid,
            "CatchAll" => row.Status == ValidationStatus.CatchAll,
            "Disposable" => row.Status == ValidationStatus.Disposable,
            "Role" => row.Status == ValidationStatus.RoleBased,
            "Risky" => row.Status == ValidationStatus.Risky,
            "Unknown" => ValidationStatusClassifier.IsUnknown(row.Status),
            "Uncheck" => ValidationStatusClassifier.IsUnchecked(row.Status),
            _ => true
        };

        if (!matchesStatus)
        {
            return false;
        }

        if (trimmedQuery.Length > 0)
        {
            return row.Email.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase)
                   || row.Domain.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase)
                   || row.MxHost.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase)
                   || row.Reason.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase)
                   || row.SmtpCodeText.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private void SyncSingleRowWithFilter(EmailResultItemViewModel row)
    {
        var q = SearchQuery.Trim();
        if (ActiveStatusFilter == "All" && q.Length == 0)
        {
            return;
        }

        var shouldInclude = MatchesResultFilter(row, q);
        if (shouldInclude)
        {
            if (_filteredSet.Add(row))
            {
                FilteredResults.Add(row);
                SelectedResult ??= row;
                NotifyResultsStateChanged();
            }
        }
        else if (_filteredSet.Remove(row))
        {
            FilteredResults.Remove(row);
            if (ReferenceEquals(SelectedResult, row))
            {
                SelectedResult = FilteredResults.FirstOrDefault();
            }
            NotifyResultsStateChanged();
        }
    }

    private void ApplyResultFilter()
    {
        var q = SearchQuery.Trim();
        var prevSelected = SelectedResult;

        FilteredResults.Clear();
        _filteredSet.Clear();

        foreach (var row in _allResults)
        {
            if (!MatchesResultFilter(row, q))
            {
                continue;
            }

            _filteredSet.Add(row);
            FilteredResults.Add(row);
        }

        if (prevSelected is not null && _filteredSet.Contains(prevSelected))
        {
            SelectedResult = prevSelected;
        }
        else
        {
            SelectedResult = FilteredResults.FirstOrDefault();
        }

        NotifyResultsStateChanged();
    }

    private void NotifyResultsStateChanged()
    {
        OnPropertyChanged(nameof(HasResults));
        OnPropertyChanged(nameof(HasFilteredResults));
        OnPropertyChanged(nameof(ResultsEmptyTitle));
        OnPropertyChanged(nameof(ResultsEmptyHint));
        OnPropertyChanged(nameof(ResultsSummaryText));
    }

    private void OnLogEntryAdded(LogEntry entry)
    {
        Dispatcher.UIThread.Post(() =>
        {
            var row = new LogRowViewModel(entry);
            _allLogs.Add(row);
            if (_allLogs.Count > 1500)
            {
                _allLogs.RemoveAt(0);
            }

            if (MatchesLogFilter(row))
            {
                FilteredLogs.Add(row);
                if (FilteredLogs.Count > 1500)
                {
                    FilteredLogs.RemoveAt(0);
                }
                OnPropertyChanged(nameof(HasFilteredLogs));
            }
        }, DispatcherPriority.Background);
    }

    private void ApplyLogFilter()
    {
        FilteredLogs.Clear();
        foreach (var row in _allLogs)
        {
            if (MatchesLogFilter(row))
            {
                FilteredLogs.Add(row);
            }
        }
        OnPropertyChanged(nameof(HasFilteredLogs));
    }

    private bool MatchesLogFilter(LogRowViewModel row)
    {
        if (LogLevelFilter != "ALL" && !row.LevelTag.Equals(LogLevelFilter, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var q = LogSearchQuery.Trim();
        if (q.Length > 0)
        {
            return row.Message.Contains(q, StringComparison.OrdinalIgnoreCase)
                   || row.Source.Contains(q, StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private void SaveCurrentSession(List<EmailValidationResult> models, AppSettings settings)
    {
        var rec = new ValidationSessionRecord
        {
            Name = $"Bulk {DateTime.Now:yyyy-MM-dd HH:mm}",
            CreatedAtUtc = DateTimeOffset.UtcNow,
            TotalCount = models.Count,
            ValidCount = models.Count(m => m.Status == ValidationStatus.Valid),
            InvalidCount = models.Count(m => m.Status == ValidationStatus.Invalid),
            CatchAllCount = models.Count(m => m.Status == ValidationStatus.CatchAll),
            DisposableCount = models.Count(m => m.Status == ValidationStatus.Disposable),
            RoleBasedCount = models.Count(m => m.Status == ValidationStatus.RoleBased),
            RiskyCount = models.Count(m => m.Status == ValidationStatus.Risky),
            UnknownCount = models.Count(m => ValidationStatusClassifier.IsUnknown(m.Status)),
            UncheckedCount = models.Count(m => ValidationStatusClassifier.IsUnchecked(m.Status)),
            ModeSummary = $"{settings.ValidationDepth} | {settings.ProxyMode}",
            Results = models
        };

        _storage.SaveSession(rec);
        RefreshSavedSessions();
    }

    private int CountPoolProxies()
    {
        if (string.IsNullOrWhiteSpace(Socks5ProxyPoolText))
        {
            return 0;
        }

        return Socks5ProxyPoolText
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Count(l => !string.IsNullOrWhiteSpace(l) && !l.TrimStart().StartsWith('#'));
    }

    private static void OpenShellPath(string target)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = target,
                UseShellExecute = true
            });
        }
        catch
        {
            // Abaikan bila OS tidak bisa membuka target
        }
    }

    public void Dispose()
    {
        _logger.EntryAdded -= OnLogEntryAdded;
        _validationCts?.Cancel();
        _validationCts?.Dispose();
    }
}
