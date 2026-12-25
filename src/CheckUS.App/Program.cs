using Avalonia;
using CheckUS.Core.Services.Runtime;
using CheckUS.Core.Services.Storage;

namespace CheckUS.App;

internal static class Program
{
    internal static SingleInstanceService? SingleInstance { get; private set; }

    [STAThread]
    public static void Main(string[] args)
    {
        var paths = new PortablePaths();
        SingleInstance = new SingleInstanceService(paths.AppDirectory);

        if (!SingleInstance.IsPrimaryInstance)
        {
            // Aktifkan jendela instance utama (dan tampilkan toast in-app) lalu keluar dengan bersih
            SingleInstance.SignalPrimaryInstance();
            SingleInstance.Dispose();
            return;
        }

        try
        {
            BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        finally
        {
            SingleInstance?.Dispose();
        }
    }

    public static AppBuilder BuildAvaloniaApp()
        => AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .LogToTrace();
}
