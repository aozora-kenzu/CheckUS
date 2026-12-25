using System.Globalization;

namespace CheckUS.Core.Models;

/// <summary>
/// Representasi satu endpoint SOCKS5 proxy beserta kredensial opsionalnya.
/// </summary>
public sealed class Socks5ProxyEndpoint
{
    public string Host { get; init; } = string.Empty;
    public int Port { get; init; } = 1080;
    public string? Username { get; init; }
    public string? Password { get; init; }
    public bool ResolveHostnameRemotely { get; init; } = true;

    public bool HasCredentials => !string.IsNullOrEmpty(Username) || !string.IsNullOrEmpty(Password);

    /// <summary>
    /// Menampilkan endpoint secara aman untuk UI dan log tanpa pernah membuka password.
    /// </summary>
    public string ToSafeDisplayString()
    {
        if (string.IsNullOrWhiteSpace(Host))
        {
            return "none";
        }

        var displayHost = Host.Contains(':', StringComparison.Ordinal) && !Host.StartsWith('[')
            ? $"[{Host}]"
            : Host;

        return HasCredentials
            ? $"socks5://{Username}:\u2022\u2022\u2022\u2022@{displayHost}:{Port}"
            : $"socks5://{displayHost}:{Port}";
    }

    /// <summary>
    /// Mem-parsing string proxy dalam format:
    /// - host:port
    /// - host:port:user:pass
    /// - user:pass@host:port
    /// - socks5://[user:pass@]host:port
    /// - socks5h://[user:pass@]host:port
    /// </summary>
    public static bool TryParse(string? raw, bool defaultResolveRemote, out Socks5ProxyEndpoint? endpoint, out string? error)
    {
        endpoint = null;
        error = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            error = "Proxy string is empty.";
            return false;
        }

        var text = raw.Trim();
        var resolveRemote = defaultResolveRemote;

        if (text.StartsWith("socks5h://", StringComparison.OrdinalIgnoreCase))
        {
            resolveRemote = true;
            text = text["socks5h://".Length..];
        }
        else if (text.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase))
        {
            text = text["socks5://".Length..];
        }
        else if (text.Contains("://", StringComparison.Ordinal))
        {
            error = "Only socks5:// or socks5h:// schemes are supported.";
            return false;
        }

        // Hapus trailing slash jika ada
        text = text.TrimEnd('/');

        string? user = null;
        string? pass = null;
        string hostPortPart = text;

        var atIdx = text.LastIndexOf('@');
        if (atIdx >= 0)
        {
            var creds = text[..atIdx];
            hostPortPart = text[(atIdx + 1)..];
            var colonIdx = creds.IndexOf(':');
            if (colonIdx >= 0)
            {
                user = Uri.UnescapeDataString(creds[..colonIdx]);
                pass = Uri.UnescapeDataString(creds[(colonIdx + 1)..]);
            }
            else
            {
                user = Uri.UnescapeDataString(creds);
                pass = string.Empty;
            }
        }

        // Cek format IPv6 bracket [::1]:1080
        string host;
        int port;

        if (hostPortPart.StartsWith('['))
        {
            var closeBracket = hostPortPart.IndexOf(']');
            if (closeBracket < 0)
            {
                error = "Invalid IPv6 host bracket syntax.";
                return false;
            }

            host = hostPortPart[1..closeBracket];
            var rest = hostPortPart[(closeBracket + 1)..];
            if (!rest.StartsWith(':'))
            {
                error = "Missing or invalid port after IPv6 address.";
                return false;
            }

            var restParts = rest[1..].Split(':', 3);
            if (!int.TryParse(restParts[0].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out port))
            {
                error = "Missing or invalid port after IPv6 address.";
                return false;
            }

            if (restParts.Length == 3 && user is null)
            {
                user = restParts[1];
                pass = restParts[2];
            }
            else if (restParts.Length != 1)
            {
                error = "Expected format [ipv6]:port, [ipv6]:port:user:pass, or socks5://user:pass@[ipv6]:port.";
                return false;
            }
        }
        else
        {
            var parts = hostPortPart.Split(':', 4);
            if (parts.Length == 2)
            {
                host = parts[0].Trim();
                if (!int.TryParse(parts[1].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out port))
                {
                    error = $"Invalid proxy port: '{parts[1]}'.";
                    return false;
                }
            }
            else if (parts.Length == 4 && user is null)
            {
                // Format populer: host:port:username:password (mendukung ':' di dalam password)
                host = parts[0].Trim();
                if (!int.TryParse(parts[1].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out port))
                {
                    error = $"Invalid proxy port: '{parts[1]}'.";
                    return false;
                }
                user = parts[2];
                pass = parts[3];
            }
            else
            {
                error = "Expected format host:port, host:port:user:pass, or socks5://user:pass@host:port.";
                return false;
            }
        }

        if (string.IsNullOrWhiteSpace(host))
        {
            error = "Proxy host cannot be empty.";
            return false;
        }

        if (port is < 1 or > 65535)
        {
            error = $"Proxy port {port} is out of valid range (1-65535).";
            return false;
        }

        endpoint = new Socks5ProxyEndpoint
        {
            Host = host,
            Port = port,
            Username = user,
            Password = pass,
            ResolveHostnameRemotely = resolveRemote
        };
        return true;
    }
}
