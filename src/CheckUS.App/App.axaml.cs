using System.Net;
using System.Reflection;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using CheckUS.App.ViewModels;
using CheckUS.App.Views;
using CheckUS.Core.Services.Logging;
using CheckUS.Core.Services.Network;
using CheckUS.Core.Services.Security;
using CheckUS.Core.Services.Storage;
using CheckUS.Core.Services.Update;
using CheckUS.Core.Services.Validation;

namespace CheckUS.App;

public sealed class App : Application
{
    private HttpClient? _updaterHttpClient;
    private MainWindowViewModel? _mainViewModel;

    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var paths = new PortablePaths();
            paths.EnsureDirectories();

            var storage = new PortableStorageService(paths);
            var logger = new ActivityLogService(paths);
            var protector = new DpapiSecretProtector();
            var dnsResolver = new DnsMxResolver();
            dnsResolver.LoadCache(storage.LoadMxCache());

            var smtpClient = new SmtpProbeClient();
            var bulkEngine = new BulkValidationEngine(dnsResolver, smtpClient, protector, logger);

            var ver = Assembly.GetExecutingAssembly().GetName().Version;
            var appVer = ver is not null ? $"{ver.Major}.{ver.Minor}.{ver.Build}" : "1.0.0";
            var userAgent = $"CheckUS/{appVer} (+https://github.com/aozora-kenzu/CheckUS)";

            var updaterHandler = new SocketsHttpHandler
            {
                AutomaticDecompression = DecompressionMethods.All,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                ConnectTimeout = TimeSpan.FromSeconds(20)
            };
            _updaterHttpClient = new HttpClient(updaterHandler)
            {
                Timeout = TimeSpan.FromMinutes(10)
            };
            _updaterHttpClient.DefaultRequestHeaders.UserAgent.ParseAdd(userAgent);

            var updater = new GitHubUpdateService(_updaterHttpClient, paths, logger);

            _mainViewModel = new MainWindowViewModel(
                storage,
                logger,
                protector,
                dnsResolver,
                smtpClient,
                bulkEngine,
                updater,
                appVer,
                requestShutdownForRestart: () =>
                {
                    Program.SingleInstance?.ReleaseForRestart();
                    Dispatcher.UIThread.Post(() => desktop.Shutdown());
                });

            var window = new MainWindow(_mainViewModel, storage);
            desktop.MainWindow = window;

            // Dengarkan sinyal instance kedua agar jendela utama fokus ke depan + muncul toast in-app
            if (Program.SingleInstance is not null)
            {
                Program.SingleInstance.SecondInstanceActivated += () =>
                {
                    Dispatcher.UIThread.Post(() =>
                    {
                        window.BringToFrontFromSecondInstance();
                        _mainViewModel?.ShowToast(
                            "CheckUS is already running",
                            "Focused existing portable instance to protect your data/ folder.",
                            ToastKind.Info);
                    });
                };
                Program.SingleInstance.StartActivationListener();
            }

            desktop.ShutdownRequested += (_, _) =>
            {
                try
                {
                    storage.SaveMxCache(dnsResolver.ExportCache());
                }
                catch { }

                _mainViewModel?.Dispose();
                _updaterHttpClient?.Dispose();
            };
        }

        base.OnFrameworkInitializationCompleted();
    }
}
