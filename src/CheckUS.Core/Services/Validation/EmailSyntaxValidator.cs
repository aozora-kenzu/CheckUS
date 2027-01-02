using System.Globalization;
using System.Text.RegularExpressions;

namespace CheckUS.Core.Services.Validation;

/// <summary>
/// Hasil analisis Layer 1 (sintaks RFC, normalisasi IDN/Punycode, disposable, role-based, dan typo).
/// </summary>
public sealed class SyntaxAnalysisResult
{
    public bool IsValid { get; init; }
    public string NormalizedEmail { get; init; } = string.Empty;
    public string LocalPart { get; init; } = string.Empty;
    public string Domain { get; init; } = string.Empty;
    public string AsciiDomain { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public bool IsDisposable { get; init; }
    public bool IsRoleBased { get; init; }
    public string? TypoSuggestion { get; init; }
}

/// <summary>
/// Validator sintaks email RFC 5321/5322 praktis dengan dukungan IDN/Punycode,
/// deteksi domain sekali pakai (disposable), alamat berbasis peran (role-based), dan koreksi typo umum.
/// </summary>
public static partial class EmailSyntaxValidator
{
    private static readonly IdnMapping Idn = new();

    private static readonly HashSet<string> BuiltInDisposableDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "10minutemail.com", "10minutemail.net", "10minmail.com", "20minutemail.com",
        "33mail.com", "anonbox.net", "binkmail.com", "bobmail.info", "burnermail.io",
        "byom.de", "cock.li", "cuvox.de", "dayrep.com", "discard.email", "discardmail.com",
        "disposableemailaddresses.com", "dispostable.com", "dodgeit.com", "dodgit.com",
        "drdrb.net", "dropmail.me", "duck.com", "dumpmail.de", "e4ward.com", "einrot.com",
        "emailondeck.com", "emkei.cz", "fakeinbox.com", "fakemail.net", "fakemailgenerator.com",
        "fleckens.hu", "getairmail.com", "getnada.com", "getonemail.com", "gishpuppy.com",
        "grr.la", "guerrillamail.biz", "guerrillamail.com", "guerrillamail.de", "guerrillamail.info",
        "guerrillamail.net", "guerrillamail.org", "guerrillamailblock.com", "gustr.com",
        "harakirimail.com", "hatespam.org", "hidemail.de", "incognitomail.org", "inboxalias.com",
        "inboxkitten.com", "jetable.org", "jourrapide.com", "kasmail.com", "koszmail.pl",
        "kurzepost.de", "lhsdv.com", "mail-temporaire.fr", "mail.tm", "mail.gw", "mailcatch.com",
        "maildrop.cc", "mailexpire.com", "mailforspam.com", "mailinator.com", "mailinator.net",
        "mailinator2.com", "mailnesia.com", "mailnull.com", "mailsac.com", "mailtemp.info",
        "mailtothis.com", "mintemail.com", "moakt.com", "moakt.ws", "mohmal.com", "mt2015.com",
        "my10minutemail.com", "mytrashmail.com", "nada.email", "nada.ltd", "neomailbox.com",
        "no-spam.ws", "nomail.xl.cx", "nospam.ze.tc", "nowmymail.com", "objectmail.com",
        "obobbo.com", "oneoffemail.com", "pookmail.com", "proxymail.eu", "putthisinyourspamdatabase.com",
        "quickinbox.com", "rcpt.at", "rhyta.com", "rmqkr.net", "safe-mail.net", "sharklasers.com",
        "shieldedmail.com", "shitmail.me", "sinnlos-mail.de", "slopsbox.com", "smellfear.com",
        "snakemail.com", "sneakemail.com", "sofort-mail.de", "spam4.me", "spamavert.com",
        "spambog.com", "spambog.de", "spambog.ru", "spambox.us", "spamcero.com", "spamcorptastic.com",
        "spamday.com", "spamex.com", "spamfree24.org", "spamgourmet.com", "spamherelots.com",
        "spamhereplease.com", "spamhole.com", "spaml.com", "spammotel.com", "spamobox.com",
        "spamslicer.com", "spamspot.com", "spamthis.co.uk", "superrito.com", "teleworm.us",
        "temp-mail.io", "temp-mail.org", "temp-mail.ru", "tempail.com", "tempalias.com",
        "tempe-mail.com", "tempemail.co.za", "tempemail.com", "tempemail.net", "tempinbox.co.uk",
        "tempinbox.com", "tempmail.de", "tempmail.eu", "tempmail.it", "tempmail.net", "tempmail.plus",
        "tempmailaddress.com", "tempmailo.com", "tempomail.fr", "temporaryemail.net",
        "temporaryforwarding.com", "temporaryinbox.com", "thankyou2010.com", "thisisnotmyrealemail.com",
        "throwawayemailaddress.com", "throwawaymail.com", "tmail.ws", "tmpmail.net", "tmpmail.org",
        "trash-mail.at", "trash-mail.com", "trash-mail.de", "trash2009.com", "trashdevil.com",
        "trashemail.de", "trashmail.at", "trashmail.com", "trashmail.de", "trashmail.me",
        "trashmail.net", "trashmail.org", "trashmailer.com", "trashymail.com", "trbvm.com",
        "wegwerfemail.de", "wegwerfmail.de", "wegwerfmail.net", "wegwerfmail.org",
        "wh4f.org", "yopmail.com", "yopmail.fr", "yopmail.net", "cool.fr.nf", "jetable.fr.nf",
        "moncourrier.fr.nf", "monemail.fr.nf", "monmail.fr.nf", "zoemail.org", "0-mail.com",
        "0815.ru", "0clickemail.com", "1pad.de", "2prong.com"
    };

    private static readonly HashSet<string> RoleBasedLocalParts = new(StringComparer.OrdinalIgnoreCase)
    {
        "abuse", "account", "accounts", "accounting", "admin", "administrator", "all",
        "billing", "careers", "ceo", "cfo", "cio", "cto", "compliance", "contact", "contactus",
        "customer", "customercare", "customerservice", "dev", "devops", "dns", "do-not-reply",
        "donotreply", "editor", "enquiry", "enquiries", "everyone", "feedback", "finance",
        "ftp", "hello", "help", "helpdesk", "hostmaster", "hr", "humanresources", "info",
        "information", "inquiries", "inquiry", "investor", "investors", "it", "jobs", "legal",
        "list", "listserv", "mail", "mailer-daemon", "marketing", "media", "news", "newsletter",
        "no-reply", "noc", "noreply", "office", "ops", "operations", "order", "orders",
        "partners", "payments", "payroll", "postmaster", "pr", "press", "privacy", "procurement",
        "purchasing", "reception", "recruit", "recruiting", "recruitment", "registrar", "remove",
        "reply", "root", "sales", "security", "service", "services", "shipping", "social",
        "spam", "staff", "subscribe", "support", "sysadmin", "system", "team", "tech",
        "technical", "test", "unsubscribe", "usenet", "uucp", "webmaster", "welcome", "www"
    };

    private static readonly Dictionary<string, string> CommonDomainTypos = new(StringComparer.OrdinalIgnoreCase)
    {
        ["gmial.com"] = "gmail.com",
        ["gamil.com"] = "gmail.com",
        ["gmal.com"] = "gmail.com",
        ["gnail.com"] = "gmail.com",
        ["gmaill.com"] = "gmail.com",
        ["gmail.co"] = "gmail.com",
        ["gmail.con"] = "gmail.com",
        ["gmail.cm"] = "gmail.com",
        ["gmail.om"] = "gmail.com",
        ["gmai.com"] = "gmail.com",
        ["hotmial.com"] = "hotmail.com",
        ["hotmal.com"] = "hotmail.com",
        ["hotamil.com"] = "hotmail.com",
        ["hotmail.con"] = "hotmail.com",
        ["hotmail.co"] = "hotmail.com",
        ["outlok.com"] = "outlook.com",
        ["outllok.com"] = "outlook.com",
        ["outlook.con"] = "outlook.com",
        ["outlook.co"] = "outlook.com",
        ["yaho.com"] = "yahoo.com",
        ["yahooo.com"] = "yahoo.com",
        ["yhoo.com"] = "yahoo.com",
        ["yahoo.con"] = "yahoo.com",
        ["yahoo.co"] = "yahoo.com",
        ["icloud.co"] = "icloud.com",
        ["icloud.con"] = "icloud.com",
        ["iclud.com"] = "icloud.com",
        ["protonmial.com"] = "protonmail.com",
        ["protonmal.com"] = "protonmail.com",
        ["live.con"] = "live.com"
    };

    [GeneratedRegex(@"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$", RegexOptions.Compiled)]
    private static partial Regex LocalPartRegex();

    [GeneratedRegex(@"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9](?:[A-Za-z0-9-]{0,57}[A-Za-z0-9]))$", RegexOptions.Compiled)]
    private static partial Regex DomainAsciiRegex();

    public static SyntaxAnalysisResult Analyze(
        string? rawInput,
        ISet<string>? customDisposableDomains = null,
        ISet<string>? whitelistedDomains = null)
    {
        if (string.IsNullOrWhiteSpace(rawInput))
        {
            return new SyntaxAnalysisResult
            {
                IsValid = false,
                Reason = "Empty email address"
            };
        }

        var cleaned = rawInput.Trim();

        // Ekstrak email dari format "Display Name <user@domain.com>" jika ada
        var lt = cleaned.IndexOf('<');
        var gt = cleaned.IndexOf('>');
        if (lt >= 0 && gt > lt)
        {
            cleaned = cleaned[(lt + 1)..gt].Trim();
        }

        cleaned = cleaned.Trim('"', '\'', ',', ';', ' ');

        if (cleaned.Length > 254)
        {
            return new SyntaxAnalysisResult
            {
                IsValid = false,
                NormalizedEmail = cleaned,
                Reason = "Exceeds RFC 5321 maximum length (254 chars)"
            };
        }

        if (cleaned.Any(char.IsWhiteSpace) || cleaned.Any(char.IsControl))
        {
            return new SyntaxAnalysisResult
            {
                IsValid = false,
                NormalizedEmail = cleaned,
                Reason = "Contains whitespace or control characters"
            };
        }

        var atIndex = cleaned.IndexOf('@');
        if (atIndex <= 0 || atIndex != cleaned.LastIndexOf('@') || atIndex == cleaned.Length - 1)
        {
            return new SyntaxAnalysisResult
            {
                IsValid = false,
                NormalizedEmail = cleaned,
                Reason = "Must contain exactly one '@' separating local-part and domain"
            };
        }

        var localPart = cleaned[..atIndex];
        var rawDomain = cleaned[(atIndex + 1)..].ToLowerInvariant();

        if (localPart.Length > 64)
        {
            return new SyntaxAnalysisResult
            {
                IsValid = false,
                NormalizedEmail = cleaned,
                LocalPart = localPart,
                Domain = rawDomain,
                Reason = "Local-part exceeds 64 characters"
            };
        }

        if (localPart.StartsWith('.') || localPart.EndsWith('.') || localPart.Contains("..", StringComparison.Ordinal))
        {
            return new SyntaxAnalysisResult
            {
                IsValid = false,
                NormalizedEmail = cleaned,
                LocalPart = localPart,
                Domain = rawDomain,
                Reason = "Invalid dot placement in local-part"
            };
        }

        if (!LocalPartRegex().IsMatch(localPart))
        {
            return new SyntaxAnalysisResult
            {
                IsValid = false,
                NormalizedEmail = cleaned,
                LocalPart = localPart,
                Domain = rawDomain,
                Reason = "Invalid characters in local-part"
            };
        }

        string asciiDomain;
        try
        {
            asciiDomain = Idn.GetAscii(rawDomain).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return new SyntaxAnalysisResult
            {
                IsValid = false,
                NormalizedEmail = cleaned,
                LocalPart = localPart,
                Domain = rawDomain,
                Reason = "Invalid internationalized domain (IDN/Punycode)"
            };
        }

        if (asciiDomain.Length > 253 || !DomainAsciiRegex().IsMatch(asciiDomain))
        {
            return new SyntaxAnalysisResult
            {
                IsValid = false,
                NormalizedEmail = $"{localPart}@{rawDomain}",
                LocalPart = localPart,
                Domain = rawDomain,
                AsciiDomain = asciiDomain,
                Reason = "Invalid domain syntax or TLD"
            };
        }

        var normalized = $"{localPart}@{asciiDomain}";
        var isWhitelisted = whitelistedDomains is not null && whitelistedDomains.Contains(asciiDomain);
        var isDisposable = !isWhitelisted && (IsDomainInSet(asciiDomain, BuiltInDisposableDomains) ||
                                              (customDisposableDomains is not null && IsDomainInSet(asciiDomain, customDisposableDomains)));

        var baseLocal = localPart.Contains('+') ? localPart[..localPart.IndexOf('+')] : localPart;
        var isRole = RoleBasedLocalParts.Contains(baseLocal);

        string? typoSuggestion = null;
        if (CommonDomainTypos.TryGetValue(asciiDomain, out var suggestedDomain))
        {
            typoSuggestion = $"{localPart}@{suggestedDomain}";
        }

        return new SyntaxAnalysisResult
        {
            IsValid = true,
            NormalizedEmail = normalized,
            LocalPart = localPart,
            Domain = rawDomain,
            AsciiDomain = asciiDomain,
            Reason = "Valid RFC syntax",
            IsDisposable = isDisposable,
            IsRoleBased = isRole,
            TypoSuggestion = typoSuggestion
        };
    }

    /// <summary>
    /// Memecah teks bulk (multiline, CSV, semicolon, tab) menjadi daftar email bersih dengan opsi deduplikasi.
    /// </summary>
    public static (List<string> Emails, int DuplicatesRemoved) ParseBulkInput(string? rawText, bool deduplicate)
    {
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var duplicates = 0;

        if (string.IsNullOrWhiteSpace(rawText))
        {
            return (list, 0);
        }

        var lines = rawText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var line in lines)
        {
            var trimmedLine = line.Trim();
            if (string.IsNullOrEmpty(trimmedLine) || trimmedLine.StartsWith('#'))
            {
                continue;
            }

            // Dukung baris CSV / semicolon / tab — ambil token yang mengandung '@' atau token tunggal
            var tokens = trimmedLine.Split([',', ';', '\t'], StringSplitOptions.RemoveEmptyEntries);
            var matchedAtInLine = false;

            foreach (var rawToken in tokens)
            {
                var token = rawToken.Trim().Trim('"', '\'');
                if (token.Contains('@'))
                {
                    matchedAtInLine = true;
                    AddCandidate(token, list, seen, deduplicate, ref duplicates);
                }
            }

            // Jika baris tidak punya '@', tetap masukkan sebagai input invalid agar terlihat di hasil audit
            // kecuali baris header CSV umum seperti "email" / "email_address"
            if (!matchedAtInLine)
            {
                var first = tokens.Length > 0 ? tokens[0].Trim().Trim('"', '\'') : trimmedLine;
                if (IsLikelyCsvHeader(first))
                {
                    continue;
                }

                AddCandidate(first, list, seen, deduplicate, ref duplicates);
            }
        }

        return (list, duplicates);
    }

    public static HashSet<string> ParseDomainList(string? raw)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return set;
        }

        foreach (var token in raw.Split([',', ';', '\r', '\n', ' '], StringSplitOptions.RemoveEmptyEntries))
        {
            var d = token.Trim().TrimStart('@').ToLowerInvariant();
            if (d.Length > 0)
            {
                set.Add(d);
            }
        }

        return set;
    }

    private static void AddCandidate(
        string candidate,
        List<string> list,
        HashSet<string> seen,
        bool deduplicate,
        ref int duplicates)
    {
        var clean = candidate.Trim();
        if (clean.Length == 0)
        {
            return;
        }

        // Ekstrak dalam angle bracket bila ada untuk konsistensi deduplikasi
        var lt = clean.IndexOf('<');
        var gt = clean.IndexOf('>');
        if (lt >= 0 && gt > lt)
        {
            clean = clean[(lt + 1)..gt].Trim();
        }

        if (deduplicate)
        {
            if (!seen.Add(clean))
            {
                duplicates++;
                return;
            }
        }

        list.Add(clean);
    }

    private static bool IsLikelyCsvHeader(string token)
    {
        var lower = token.Trim().ToLowerInvariant();
        return lower is "email" or "emails" or "email_address" or "email address" or "mail" or "address" or "recipient";
    }

    private static bool IsDomainInSet(string domain, ISet<string> set)
    {
        if (set.Contains(domain))
        {
            return true;
        }

        // Cocokkan juga parent domain (mis. sub.mailinator.com)
        var dotIdx = domain.IndexOf('.');
        while (dotIdx > 0 && dotIdx < domain.Length - 1)
        {
            var parent = domain[(dotIdx + 1)..];
            if (set.Contains(parent))
            {
                return true;
            }
            dotIdx = domain.IndexOf('.', dotIdx + 1);
        }

        return false;
    }
}
