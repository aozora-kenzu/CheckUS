using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using CheckUS.Core.Models;
using CheckUS.Core.Services.Validation;

namespace CheckUS.Core.Services.ImportExport;

/// <summary>
/// Layanan impor daftar email (TXT/CSV/JSON) dan ekspor hasil validasi (TXT/CSV/JSON).
/// </summary>
public static class ImportExportService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static async Task<(List<string> Emails, int DuplicatesRemoved)> ImportFromFileAsync(
        string filePath,
        bool deduplicate,
        CancellationToken ct = default)
    {
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        var content = await File.ReadAllTextAsync(filePath, Encoding.UTF8, ct);

        if (ext == ".json")
        {
            try
            {
                using var doc = JsonDocument.Parse(content);
                var extracted = new List<string>();
                ExtractEmailsFromJson(doc.RootElement, extracted, isRootOrEmailArray: doc.RootElement.ValueKind == JsonValueKind.Array);
                if (extracted.Count == 0)
                {
                    return ([], 0);
                }

                return EmailSyntaxValidator.ParseBulkInput(string.Join(Environment.NewLine, extracted), deduplicate);
            }
            catch (JsonException)
            {
                // Fallback ke parser teks umum hanya bila isi file bukan dokumen JSON tunggal yang valid (mis. NDJSON / daftar teks biasa)
            }
        }

        return EmailSyntaxValidator.ParseBulkInput(content, deduplicate);
    }

    public static async Task ExportTxtAsync(
        string filePath,
        IEnumerable<EmailValidationResult> items,
        CancellationToken ct = default)
    {
        var lines = items.Select(x => string.IsNullOrWhiteSpace(x.Email) ? x.OriginalInput : x.Email);
        await File.WriteAllLinesAsync(filePath, lines, new UTF8Encoding(false), ct);
    }

    public static async Task ExportCsvAsync(
        string filePath,
        IEnumerable<EmailValidationResult> items,
        CancellationToken ct = default)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Email,Status,Score,Reason,SyntaxValid,MxFound,MxHost,SmtpCode,SmtpResponse,CatchAll,Disposable,RoleBased,TypoSuggestion,StartTls,ProxyUsed,DurationMs,CheckedAtUtc");

        foreach (var r in items)
        {
            sb.Append(CsvEscape(string.IsNullOrWhiteSpace(r.Email) ? r.OriginalInput : r.Email)).Append(',');
            sb.Append(CsvEscape(r.Status.ToString())).Append(',');
            sb.Append(r.ConfidenceScore).Append(',');
            sb.Append(CsvEscape(r.Reason)).Append(',');
            sb.Append(r.SyntaxValid).Append(',');
            sb.Append(r.MxFound).Append(',');
            sb.Append(CsvEscape(r.MxHost)).Append(',');
            sb.Append(r.SmtpStatusCode?.ToString() ?? string.Empty).Append(',');
            sb.Append(CsvEscape(r.SmtpResponse)).Append(',');
            sb.Append(r.IsCatchAll?.ToString() ?? string.Empty).Append(',');
            sb.Append(r.IsDisposable).Append(',');
            sb.Append(r.IsRoleBased).Append(',');
            sb.Append(CsvEscape(r.TypoSuggestion ?? string.Empty)).Append(',');
            sb.Append(r.UsedStartTls).Append(',');
            sb.Append(CsvEscape(r.ProxyUsed)).Append(',');
            sb.Append(r.DurationMs).Append(',');
            sb.Append(CsvEscape(r.CheckedAtUtc?.ToString("O") ?? string.Empty));
            sb.AppendLine();
        }

        await File.WriteAllTextAsync(filePath, sb.ToString(), new UTF8Encoding(false), ct);
    }

    public static async Task ExportJsonAsync(
        string filePath,
        IEnumerable<EmailValidationResult> items,
        CancellationToken ct = default)
    {
        var json = JsonSerializer.Serialize(items.ToList(), JsonOptions);
        await File.WriteAllTextAsync(filePath, json, new UTF8Encoding(false), ct);
    }

    /// <summary>
    /// Mengekspor hasil validasi ke file TXT terpisah per kategori output
    /// (valid.txt, invalid.txt, catchall.txt, disposable.txt, role.txt, risky.txt, unknown.txt, uncheck.txt).
    /// Hanya membuat file untuk kategori yang memiliki minimal 1 alamat email.
    /// </summary>
    public static async Task<Dictionary<string, int>> ExportSplitByStatusTxtAsync(
        string directoryPath,
        IEnumerable<EmailValidationResult> items,
        CancellationToken ct = default)
    {
        Directory.CreateDirectory(directoryPath);
        var list = items.ToList();

        var buckets = new (string FileName, Func<EmailValidationResult, bool> Predicate)[]
        {
            ("valid.txt", r => r.Status == ValidationStatus.Valid),
            ("invalid.txt", r => r.Status == ValidationStatus.Invalid),
            ("catchall.txt", r => r.Status == ValidationStatus.CatchAll),
            ("disposable.txt", r => r.Status == ValidationStatus.Disposable),
            ("role.txt", r => r.Status == ValidationStatus.RoleBased),
            ("risky.txt", r => r.Status == ValidationStatus.Risky),
            ("unknown.txt", r => ValidationStatusClassifier.IsUnknown(r.Status)),
            ("uncheck.txt", r => ValidationStatusClassifier.IsUnchecked(r.Status))
        };

        var summary = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var (fileName, predicate) in buckets)
        {
            var matched = list.Where(predicate).ToList();
            if (matched.Count == 0)
            {
                continue;
            }

            var outPath = Path.Combine(directoryPath, fileName);
            await ExportTxtAsync(outPath, matched, ct);
            summary[fileName] = matched.Count;
        }

        return summary;
    }

    private static void ExtractEmailsFromJson(JsonElement element, List<string> target, bool isRootOrEmailArray = false)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        if (isRootOrEmailArray)
                        {
                            var str = item.GetString();
                            if (!string.IsNullOrWhiteSpace(str))
                            {
                                target.Add(str);
                            }
                        }
                    }
                    else
                    {
                        ExtractEmailsFromJson(item, target, isRootOrEmailArray: false);
                    }
                }
                break;
            case JsonValueKind.String:
                if (isRootOrEmailArray)
                {
                    var s = element.GetString();
                    if (!string.IsNullOrWhiteSpace(s))
                    {
                        target.Add(s);
                    }
                }
                break;
            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    if (IsEmailPropertyName(prop.Name))
                    {
                        if (prop.Value.ValueKind == JsonValueKind.String)
                        {
                            var val = prop.Value.GetString();
                            if (!string.IsNullOrWhiteSpace(val))
                            {
                                target.Add(val);
                            }
                        }
                        else if (prop.Value.ValueKind is JsonValueKind.Array or JsonValueKind.Object)
                        {
                            ExtractEmailsFromJson(prop.Value, target, isRootOrEmailArray: true);
                        }
                    }
                    else if (prop.Value.ValueKind == JsonValueKind.Object)
                    {
                        ExtractEmailsFromJson(prop.Value, target, isRootOrEmailArray: false);
                    }
                    else if (prop.Value.ValueKind == JsonValueKind.Array && !IsExcludedMetadataArrayName(prop.Name))
                    {
                        // Dukung array objek bersarang (mis. "users": [...], "data": [...]) maupun array string email (mis. "recipients": ["a@b.com"])
                        var treatStringsAsEmails = IsEmailListPropertyName(prop.Name);
                        ExtractEmailsFromJson(prop.Value, target, isRootOrEmailArray: treatStringsAsEmails);
                    }
                }
                break;
        }
    }

    private static bool IsEmailPropertyName(string name)
        => name.Equals("email", StringComparison.OrdinalIgnoreCase)
           || name.Equals("emails", StringComparison.OrdinalIgnoreCase)
           || name.Equals("address", StringComparison.OrdinalIgnoreCase)
           || name.Equals("mail", StringComparison.OrdinalIgnoreCase)
           || name.Equals("e-mail", StringComparison.OrdinalIgnoreCase)
           || name.Equals("emailAddress", StringComparison.OrdinalIgnoreCase)
           || name.Equals("email_address", StringComparison.OrdinalIgnoreCase)
           || name.Equals("user_email", StringComparison.OrdinalIgnoreCase);

    private static bool IsEmailListPropertyName(string name)
        => IsEmailPropertyName(name)
           || name.Equals("addresses", StringComparison.OrdinalIgnoreCase)
           || name.Equals("recipients", StringComparison.OrdinalIgnoreCase)
           || name.Equals("contacts", StringComparison.OrdinalIgnoreCase)
           || name.Equals("list", StringComparison.OrdinalIgnoreCase)
           || name.Equals("items", StringComparison.OrdinalIgnoreCase);

    private static bool IsExcludedMetadataArrayName(string name)
        => name.Equals("transcript", StringComparison.OrdinalIgnoreCase)
           || name.Equals("mxRecords", StringComparison.OrdinalIgnoreCase)
           || name.Equals("logs", StringComparison.OrdinalIgnoreCase);

    private static string CsvEscape(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        if (value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r'))
        {
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }

        return value;
    }
}
