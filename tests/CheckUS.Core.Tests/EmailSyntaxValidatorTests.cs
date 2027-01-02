using CheckUS.Core.Services.Validation;
using Xunit;

namespace CheckUS.Core.Tests;

public sealed class EmailSyntaxValidatorTests
{
    [Theory]
    [InlineData("alice@example.com", "alice@example.com")]
    [InlineData("  Bob.Smith+tag@Example.ORG  ", "Bob.Smith+tag@example.org")]
    [InlineData("Display Name <dev@botsec.dev>", "dev@botsec.dev")]
    public void Analyze_ValidAddresses_ReturnsValidAndNormalized(string input, string expectedNormalized)
    {
        var result = EmailSyntaxValidator.Analyze(input);

        Assert.True(result.IsValid);
        Assert.Equal(expectedNormalized, result.NormalizedEmail);
        Assert.False(result.IsDisposable);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("missing-at-sign.com")]
    [InlineData("two@@example.com")]
    [InlineData(".leadingdot@example.com")]
    [InlineData("trailingdot.@example.com")]
    [InlineData("double..dot@example.com")]
    [InlineData("user@invalid_domain")]
    [InlineData("user@domain.c")]
    [InlineData("user@example.xn--")]
    [InlineData("user@example.xn--a-")]
    [InlineData("user@example.xn---a")]
    public void Analyze_InvalidAddresses_ReturnsInvalid(string input)
    {
        var result = EmailSyntaxValidator.Analyze(input);
        Assert.False(result.IsValid);
    }

    [Fact]
    public void Analyze_IdnDomain_ConvertsToPunycode()
    {
        var result = EmailSyntaxValidator.Analyze("user@bücher.de");

        Assert.True(result.IsValid);
        Assert.Equal("xn--bcher-kva.de", result.AsciiDomain);
        Assert.Equal("user@xn--bcher-kva.de", result.NormalizedEmail);
    }

    [Theory]
    [InlineData("user@почта.рф", "xn--80a1acny.xn--p1ai")]
    [InlineData("user@测试.中国", "xn--0zwm56d.xn--fiqs8s")]
    [InlineData("user@example.xn--p1ai", "example.xn--p1ai")]
    public void Analyze_IdnWithPunycodeTld_ReturnsValid(string input, string expectedAsciiDomain)
    {
        var result = EmailSyntaxValidator.Analyze(input);

        Assert.True(result.IsValid, result.Reason);
        Assert.Equal(expectedAsciiDomain, result.AsciiDomain);
        Assert.Equal($"user@{expectedAsciiDomain}", result.NormalizedEmail);
    }

    [Fact]
    public void Analyze_DisposableAndWhitelist_RespectsOverride()
    {
        var disposable = EmailSyntaxValidator.Analyze("temp@mailinator.com");
        Assert.True(disposable.IsValid);
        Assert.True(disposable.IsDisposable);

        var whitelist = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "mailinator.com" };
        var overridden = EmailSyntaxValidator.Analyze("temp@mailinator.com", whitelistedDomains: whitelist);
        Assert.True(overridden.IsValid);
        Assert.False(overridden.IsDisposable);

        var custom = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "throwaway.local" };
        var customRes = EmailSyntaxValidator.Analyze("a@sub.throwaway.local", customDisposableDomains: custom);
        Assert.True(customRes.IsDisposable);
    }

    [Fact]
    public void Analyze_RoleBasedAndTypoSuggestion_DetectedProperly()
    {
        var role = EmailSyntaxValidator.Analyze("admin+alerts@company.com");
        Assert.True(role.IsRoleBased);

        var typo = EmailSyntaxValidator.Analyze("john@gmial.com");
        Assert.True(typo.IsValid);
        Assert.Equal("john@gmail.com", typo.TypoSuggestion);
    }

    [Fact]
    public void ParseBulkInput_DeduplicatesCsvAndMultiline_SkipsHeader()
    {
        var raw = """
                  email,name
                  alice@example.com,Alice
                  ALICE@example.com,Alice Dup
                  "Bob <bob@example.org>"; carol@example.net
                  # comment line
                  bad-email
                  """;

        var (emails, duplicates) = EmailSyntaxValidator.ParseBulkInput(raw, deduplicate: true);

        Assert.Equal(4, emails.Count);
        Assert.Equal(1, duplicates);
        Assert.Contains("alice@example.com", emails);
        Assert.Contains("bob@example.org", emails);
        Assert.Contains("carol@example.net", emails);
        Assert.Contains("bad-email", emails);
    }
}
