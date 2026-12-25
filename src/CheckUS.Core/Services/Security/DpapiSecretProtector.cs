using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace CheckUS.Core.Services.Security;

/// <summary>
/// Enkripsi lokal berbasis Windows DPAPI (CurrentUser) untuk menyimpan kredensial
/// SOCKS5 proxy di data/settings.json tanpa pernah menulis plaintext ke disk.
/// </summary>
public sealed class DpapiSecretProtector
{
    private const string Prefix = "dpapi:";
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("CheckUS.Portable.DPAPI.v1");

    public string Protect(string? plainText)
    {
        if (string.IsNullOrEmpty(plainText))
        {
            return string.Empty;
        }

        var plainBytes = Encoding.UTF8.GetBytes(plainText);
        var protectedBytes = ProtectedData.Protect(plainBytes, Entropy, DataProtectionScope.CurrentUser);
        return Prefix + Convert.ToBase64String(protectedBytes);
    }

    public string Unprotect(string? cipherText)
    {
        if (string.IsNullOrWhiteSpace(cipherText))
        {
            return string.Empty;
        }

        if (!cipherText.StartsWith(Prefix, StringComparison.Ordinal))
        {
            // Kompatibilitas aman bila input tidak berawalan dpapi:
            return string.Empty;
        }

        try
        {
            var raw = Convert.FromBase64String(cipherText[Prefix.Length..]);
            var plainBytes = ProtectedData.Unprotect(raw, Entropy, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(plainBytes);
        }
        catch
        {
            return string.Empty;
        }
    }
}

/// <summary>
/// Penyamaran otomatis kredensial proxy dan password sebelum ditulis ke UI Live Logs atau file log.
/// </summary>
public static partial class SecretRedactor
{
    public const string Mask = "\u2022\u2022\u2022\u2022";

    [GeneratedRegex(@"(socks5h?://[^:\s/@]+:)([^@\s/]+)(@)", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex Socks5UrlCredsRegex();

    [GeneratedRegex(@"(password\s*[=:]\s*)([^\s,;]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex KeyValuePasswordRegex();

    [GeneratedRegex(@"((?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+):\d{1,5}:[^:\s/]+:)([^\s,;""']+)", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex FourSegmentProxyCredsRegex();

    public static string Redact(string? input, IEnumerable<string>? knownSecrets = null)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var output = Socks5UrlCredsRegex().Replace(input, $"$1{Mask}$3");
        output = KeyValuePasswordRegex().Replace(output, $"$1{Mask}");
        output = FourSegmentProxyCredsRegex().Replace(output, $"$1{Mask}");

        if (knownSecrets is not null)
        {
            foreach (var secret in knownSecrets
                         .Where(s => !string.IsNullOrEmpty(s))
                         .OrderByDescending(s => s.Length))
            {
                if (secret.Length >= 3)
                {
                    output = output.Replace(secret, Mask, StringComparison.Ordinal);
                }
                else
                {
                    var pattern = $@"(?<=[:=@\s""']){Regex.Escape(secret)}(?=$|[\s""',;@\r\n])";
                    output = Regex.Replace(output, pattern, Mask, RegexOptions.CultureInvariant);
                }
            }
        }

        return output;
    }
}
