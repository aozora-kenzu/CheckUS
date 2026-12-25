using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;

namespace CheckUS.Core.Services.Runtime;

/// <summary>
/// Pengaman Single-Instance berbasis Named Mutex per lokasi folder portabel
/// + Named Pipe agar instance kedua mengaktifkan jendela instance utama (dan memunculkan in-app toast)
/// lalu keluar dengan bersih. Juga mendukung pelepasan mutex sebelum proses update &amp; restart.
/// </summary>
public sealed class SingleInstanceService : IDisposable
{
    private readonly string _pipeName;
    private Mutex? _mutex;
    private bool _ownsMutex;
    private CancellationTokenSource? _listenerCts;

    public bool IsPrimaryInstance => _ownsMutex;

    public event Action? SecondInstanceActivated;

    public SingleInstanceService(string appDirectory)
    {
        var normalized = Path.GetFullPath(appDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).ToLowerInvariant();
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))[..16];
        var mutexName = $"Local\\CheckUS_Portable_Mutex_{hash}";
        _pipeName = $"CheckUS_Portable_Activate_{hash}";

        _mutex = new Mutex(initiallyOwned: true, name: mutexName, createdNew: out var createdNew);
        _ownsMutex = createdNew;

        if (!createdNew)
        {
            // Tutup handle segera agar tidak menahan lifetime kernel mutex saat instance utama restart
            _mutex.Dispose();
            _mutex = null;
        }
    }

    public void StartActivationListener()
    {
        if (!_ownsMutex || _listenerCts is not null)
        {
            return;
        }

        _listenerCts = new CancellationTokenSource();
        var ct = _listenerCts.Token;

        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await using var server = new NamedPipeServerStream(
                        _pipeName,
                        PipeDirection.In,
                        maxNumberOfServerInstances: 1,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous);

                    await server.WaitForConnectionAsync(ct);
                    using var reader = new StreamReader(server, Encoding.UTF8);
                    var msg = await reader.ReadLineAsync(ct);
                    if (string.Equals(msg, "ACTIVATE", StringComparison.Ordinal))
                    {
                        SecondInstanceActivated?.Invoke();
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                    // Jeda singkat agar tidak loop ketat bila pipe sementara sibuk
                    try { await Task.Delay(250, ct); } catch { break; }
                }
            }
        }, ct);
    }

    /// <summary>
    /// Memberi sinyal ke instance utama yang sudah berjalan agar fokus ke depan dan menampilkan toast.
    /// </summary>
    public void SignalPrimaryInstance()
    {
        try
        {
            using var client = new NamedPipeClientStream(".", _pipeName, PipeDirection.Out);
            client.Connect(timeout: 1200);
            using var writer = new StreamWriter(client, Encoding.UTF8) { AutoFlush = true };
            writer.WriteLine("ACTIVATE");
        }
        catch
        {
            // Instance utama mungkin baru saja ditutup; keluar dengan bersih
        }
    }

    /// <summary>
    /// Melepaskan Mutex dan listener segera sebelum aplikasi ditutup untuk proses Update &amp; Restart.
    /// </summary>
    public void ReleaseForRestart()
    {
        Dispose();
    }

    public void Dispose()
    {
        try
        {
            _listenerCts?.Cancel();
            _listenerCts?.Dispose();
            _listenerCts = null;
        }
        catch { }

        if (_mutex is not null)
        {
            if (_ownsMutex)
            {
                try { _mutex.ReleaseMutex(); } catch { }
                _ownsMutex = false;
            }
            try { _mutex.Dispose(); } catch { }
            _mutex = null;
        }
    }
}
