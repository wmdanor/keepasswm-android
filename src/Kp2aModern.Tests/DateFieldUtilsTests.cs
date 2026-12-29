using System;
using System.Collections.Generic;
using System.Linq;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class DateFieldUtilsTests
  {
    [Fact]
    public void CanonicalYearMonth_ValidationAndFormatting_MatchesDesktop()
    {
      Assert.True(DateFieldUtils.IsCanonicalYearMonth("2029-09"));
      Assert.True(DateFieldUtils.IsCanonicalYearMonth("1900-01"));
      Assert.True(DateFieldUtils.IsCanonicalYearMonth("2199-12"));

      string?[] invalid =
      {
        null,
        "",
        "   ",
        "1899-12",
        "2200-01",
        "2029-00",
        "2029-13",
        "2029-9",
        "29-09",
        "09/29",
        "2029/09",
        "2029-09-01",
        " 2029-09",
        "2029-09 ",
        "2029-09\n",
        "2029-09\0",
        "\u0662\u0660\u0662\u0669-09", // Arabic-Indic digits
        "abcd-ef",
      };
      foreach (string? s in invalid)
        Assert.False(DateFieldUtils.IsCanonicalYearMonth(s), $"Expected invalid canonical YearMonth: '{s}'");

      Assert.Equal("2029-09", DateFieldUtils.FormatCanonicalYearMonth(new YearMonth(2029, 9)));
      Assert.Equal("1900-01", DateFieldUtils.FormatCanonicalYearMonth(new YearMonth(1900, 1)));
      Assert.Equal("2199-12", DateFieldUtils.FormatCanonicalYearMonth(new YearMonth(2199, 12)));
      Assert.Equal(string.Empty, DateFieldUtils.FormatCanonicalYearMonth(new YearMonth(1899, 12)));
      Assert.Equal(string.Empty, DateFieldUtils.FormatCanonicalYearMonth(new YearMonth(2200, 1)));
      Assert.Equal(string.Empty, DateFieldUtils.FormatCanonicalYearMonth(new YearMonth(2029, 0)));
      Assert.Equal(string.Empty, DateFieldUtils.FormatCanonicalYearMonth(new YearMonth(2029, 13)));
    }

    [Theory]
    [InlineData("2029-09", 2029, 9)]
    [InlineData(" 2029-09 ", 2029, 9)]
    [InlineData("2029/09", 2029, 9)]
    [InlineData("09/29", 2029, 9)]
    [InlineData("01/00", 2000, 1)]
    [InlineData("12/99", 2099, 12)]
    [InlineData("09-29", 2029, 9)]
    [InlineData("09/2029", 2029, 9)]
    [InlineData("09-2029", 2029, 9)]
    [InlineData("09 / 2029", 2029, 9)]
    [InlineData("2024-02-29", 2024, 2)]
    [InlineData("2029-09-15", 2029, 9)]
    public void LegacyYearMonthParsing_AcceptsValidFormats(string input, int expectedYear, int expectedMonth)
    {
      YearMonth? parsed = DateFieldUtils.ParseLegacyYearMonth(input);
      Assert.True(parsed.HasValue, $"Expected parse success for '{input}'");
      Assert.Equal(expectedYear, parsed!.Value.Year);
      Assert.Equal(expectedMonth, parsed.Value.Month);
    }

    [Fact]
    public void LegacyYearMonthParsing_RejectsInvalidAndControlChars()
    {
      string?[] rejected =
      {
        null,
        "",
        "   ",
        "00/29",
        "13/29",
        "9/29",
        "2026-02-30", // invalid calendar day must NOT silently become 2026-02
        "2025-02-29", // non-leap year
        "1899-12",
        "2200-01",
        "Sep 2029",
        "Expires next year",
        "09/29\n",
        "2029-09\r",
        "2029-09\x7F",
      };
      foreach (string? s in rejected)
        Assert.Null(DateFieldUtils.ParseLegacyYearMonth(s));
    }

    [Fact]
    public void YearMonthDisplayAndExpirySemantics_MatchDesktop()
    {
      Assert.Equal("09 / 2029", DateFieldUtils.FormatDisplayYearMonth(new YearMonth(2029, 9)));
      Assert.Equal("09 / 2029", DateFieldUtils.FormatDisplayYearMonthFromRaw("2029-09"));
      Assert.Equal("09 / 2028", DateFieldUtils.FormatDisplayYearMonthFromRaw("09/28"));
      Assert.Equal("End of decade", DateFieldUtils.FormatDisplayYearMonthFromRaw("End of decade"));

      var refToday = new DateOnly(2026, 12, 15);
      Assert.True(DateFieldUtils.IsYearMonthExpired(new YearMonth(2026, 11), refToday));
      Assert.True(DateFieldUtils.IsYearMonthExpired(new YearMonth(2025, 12), refToday));
      // Current month is valid through end of month
      Assert.False(DateFieldUtils.IsYearMonthExpired(new YearMonth(2026, 12), refToday));
      Assert.False(DateFieldUtils.IsYearMonthExpired(new YearMonth(2027, 1), refToday));
      Assert.False(DateFieldUtils.IsYearMonthExpired(new YearMonth(0, 0), refToday));

      Assert.True(DateFieldUtils.IsExpiryFieldSemantic("Expiration Date"));
      Assert.True(DateFieldUtils.IsExpiryFieldSemantic("Valid Thru"));
      Assert.True(DateFieldUtils.IsExpiryFieldSemantic("Card Expiry"));
      Assert.False(DateFieldUtils.IsExpiryFieldSemantic("Valid From"));
      Assert.False(DateFieldUtils.IsExpiryFieldSemantic("Issue Date"));
      Assert.False(DateFieldUtils.IsExpiryFieldSemantic("Start Date"));
    }

    [Fact]
    public void CanonicalDate_ValidationAndFormatting_MatchesDesktop()
    {
      Assert.True(DateFieldUtils.IsCanonicalDate("2026-12-29"));
      Assert.True(DateFieldUtils.IsCanonicalDate("2024-02-29")); // leap year
      Assert.True(DateFieldUtils.IsCanonicalDate("2000-02-29")); // century leap year
      Assert.True(DateFieldUtils.IsCanonicalDate("1900-01-01"));
      Assert.True(DateFieldUtils.IsCanonicalDate("2199-12-31"));

      string?[] invalid =
      {
        null,
        "",
        "2026-02-30",
        "2025-02-29", // non-leap year
        "1900-02-29", // non-leap century year
        "2100-02-29", // non-leap century year
        "2026-04-31",
        "2026-13-01",
        "2026-00-10",
        "2026-01-00",
        "1899-12-31",
        "2200-01-01",
        "2026/12/29",
        "03/04/2026",
        "2026-12-29T00:00:00Z",
        " 2026-12-29",
        "2026-12-29\n",
        "2026-12-29\0",
        "\uFF12\uFF10\uFF12\uFF16-12-29", // fullwidth digits
      };
      foreach (string? s in invalid)
        Assert.False(DateFieldUtils.IsCanonicalDate(s), $"Expected invalid canonical Date: '{s}'");

      Assert.Equal("2026-04-03", DateFieldUtils.FormatCanonicalDate(new DateOnly(2026, 4, 3)));
      Assert.Equal(string.Empty, DateFieldUtils.FormatCanonicalDate(new DateOnly(1899, 12, 31)));
      Assert.Equal(string.Empty, DateFieldUtils.FormatCanonicalDate(new DateOnly(2200, 1, 1)));
    }

    [Theory]
    [InlineData("2026-04-03", 2026, 4, 3)]
    [InlineData(" 2026-04-03 ", 2026, 4, 3)]
    [InlineData("2026/04/03", 2026, 4, 3)]
    [InlineData("2024/02/29", 2024, 2, 29)]
    [InlineData("2026-04-03T12:30:00Z", 2026, 4, 3)]
    [InlineData("2026-04-03T12:30:00.250Z", 2026, 4, 3)]
    [InlineData("2026-04-03T12:30:00+02:00", 2026, 4, 3)]
    [InlineData("2026-04-03 12:30:00", 2026, 4, 3)]
    public void LegacyDateParsing_AcceptsUnambiguousFormats(string input, int y, int m, int d)
    {
      DateOnly? parsed = DateFieldUtils.ParseLegacyDate(input);
      Assert.True(parsed.HasValue, $"Expected parse success for '{input}'");
      Assert.Equal(new DateOnly(y, m, d), parsed!.Value);
    }

    [Fact]
    public void LegacyDateParsing_PreservesAmbiguousAndRejectsInvalid()
    {
      // Ambiguous dates and invalid dates must NEVER be guessed
      string?[] rejected =
      {
        null,
        "",
        "   ",
        "03/04/2026",
        "04-03-2026",
        "03.04.2026",
        "2026-04",
        "2026-02-30",
        "2025-02-29",
        "2026-04-03Tnot-a-time",
        "2026-04-03 garbage",
        "1899-12-31",
        "2200-01-01",
        "Spring 2026",
        "2026-04-03\n",
        "2026-04-03\t",
      };
      foreach (string? s in rejected)
        Assert.Null(DateFieldUtils.ParseLegacyDate(s));

      Assert.Equal("2026-04-03", DateFieldUtils.FormatDisplayDateFromRaw("2026/04/03"));
      Assert.Equal("03/04/2026", DateFieldUtils.FormatDisplayDateFromRaw("03/04/2026"));
    }

    [Fact]
    public void MonthChoiceLabels_MatchDesktopFormat()
    {
      Assert.Equal("01 - Jan", DateFieldUtils.MonthChoiceLabel(1));
      Assert.Equal("09 - Sep", DateFieldUtils.MonthChoiceLabel(9));
      Assert.Equal("12 - Dec", DateFieldUtils.MonthChoiceLabel(12));
      Assert.Equal(string.Empty, DateFieldUtils.MonthChoiceLabel(0));
      Assert.Equal(string.Empty, DateFieldUtils.MonthChoiceLabel(13));
    }

    [Fact]
    public void TryResolveFieldValueForSave_PreservesUntouchedLegacyAndCanonicalizesEdits()
    {
      // Untouched ambiguous date is preserved verbatim
      Assert.True(DateFieldUtils.TryResolveFieldValueForSave(
          ModernFieldType.Date, "03/04/2026", "03/04/2026", wasEdited: false, "Date of Birth",
          out string preservedDate, out string? err1));
      Assert.Null(err1);
      Assert.Equal("03/04/2026", preservedDate);

      // Untouched unparseable card expiry is preserved verbatim
      Assert.True(DateFieldUtils.TryResolveFieldValueForSave(
          ModernFieldType.YearMonth, "Sep 2029", "Sep 2029", wasEdited: false, "Expiration Date",
          out string preservedYm, out string? err2));
      Assert.Null(err2);
      Assert.Equal("Sep 2029", preservedYm);

      // Edited legacy value is canonicalized
      Assert.True(DateFieldUtils.TryResolveFieldValueForSave(
          ModernFieldType.YearMonth, "09/29", "Sep 2029", wasEdited: true, "Expiration Date",
          out string canonicalYm, out string? err3));
      Assert.Null(err3);
      Assert.Equal("2029-09", canonicalYm);

      Assert.True(DateFieldUtils.TryResolveFieldValueForSave(
          ModernFieldType.Date, "2026/04/03", "03/04/2026", wasEdited: true, "Date of Birth",
          out string canonicalDate, out string? err4));
      Assert.Null(err4);
      Assert.Equal("2026-04-03", canonicalDate);

      // Clearing saves empty string (never sentinel)
      Assert.True(DateFieldUtils.TryResolveFieldValueForSave(
          ModernFieldType.Date, "", "2026-04-03", wasEdited: true, "Date of Birth",
          out string cleared, out string? err5));
      Assert.Null(err5);
      Assert.Equal(string.Empty, cleared);

      // Invalid edited value is rejected
      Assert.False(DateFieldUtils.TryResolveFieldValueForSave(
          ModernFieldType.Date, "03/04/2026", "2026-04-03", wasEdited: true, "Date of Birth",
          out _, out string? err6));
      Assert.NotNull(err6);
    }

    [Fact]
    public void TemplateSchema_EtmTypeRoundTrip_MatchesDesktopExactStrings()
    {
      // Built-in Credit Card & Identity materialize exact Desktop _etm_type_* strings
      var card = ModernTemplateSchema.FindBuiltInById(ModernTemplateSchema.BuiltInCreditCardId)!;
      var cardEdit = new ModernTemplateDefinitionEdit
      {
        Name = card.Name,
        IconNumber = card.IconNumber,
        Fields = card.Fields
      };
      Assert.True(ModernTemplateSchema.SerializeTemplateAttributes(cardEdit, out var cardAttrs, out var cardErr), cardErr);
      Assert.Equal("YearMonth", cardAttrs["_etm_type_Valid From"].Value);
      Assert.Equal("YearMonth", cardAttrs["_etm_type_Expiration Date"].Value);

      var identity = ModernTemplateSchema.FindBuiltInById(ModernTemplateSchema.BuiltInIdentityId)!;
      var idEdit = new ModernTemplateDefinitionEdit
      {
        Name = identity.Name,
        IconNumber = identity.IconNumber,
        Fields = identity.Fields
      };
      Assert.True(ModernTemplateSchema.SerializeTemplateAttributes(idEdit, out var idAttrs, out var idErr), idErr);
      Assert.Equal("Date", idAttrs["_etm_type_Date of Birth"].Value);
      Assert.Equal("Date", idAttrs["_etm_type_ID Expiration Date"].Value);

      // Custom template round-trip + default value canonicalization + alias parsing
      var customEdit = new ModernTemplateDefinitionEdit
      {
        Name = "Passport",
        IconNumber = 9,
        Fields = new List<ModernTemplateField>
        {
          new() { Key = "Issued", Label = "Issued", FieldType = ModernFieldType.Date, DefaultValue = "2024/02/29" },
          new() { Key = "Card Expiry", Label = "Card Expiry", FieldType = ModernFieldType.YearMonth, DefaultValue = "09/29" },
        }
      };
      Assert.True(ModernTemplateSchema.SerializeTemplateAttributes(customEdit, out var customAttrs, out var customErr), customErr);
      Assert.Equal("Date", customAttrs["_etm_type_Issued"].Value);
      Assert.Equal("2024-02-29", customAttrs["Issued"].Value);
      Assert.Equal("YearMonth", customAttrs["_etm_type_Card Expiry"].Value);
      Assert.Equal("2029-09", customAttrs["Card Expiry"].Value);

      var reparsed = ModernTemplateSchema.ParseTemplateSchema(customAttrs);
      Assert.Equal(ModernFieldType.Date, reparsed.Single(f => f.Key == "Issued").FieldType);
      Assert.Equal(ModernFieldType.YearMonth, reparsed.Single(f => f.Key == "Card Expiry").FieldType);

      // Legacy aliases parse cleanly
      Assert.Equal(ModernFieldType.YearMonth, ModernTemplateSchema.ParseFieldType("YearMonth", false, "Expiry"));
      Assert.Equal(ModernFieldType.YearMonth, ModernTemplateSchema.ParseFieldType("Year-Month", false, "Expiry"));
      Assert.Equal(ModernFieldType.YearMonth, ModernTemplateSchema.ParseFieldType("Year Month", false, "Expiry"));
      Assert.Equal(ModernFieldType.YearMonth, ModernTemplateSchema.ParseFieldType("Card Expiry", false, "Expiry"));
      Assert.Equal(ModernFieldType.Date, ModernTemplateSchema.ParseFieldType("Date", false, "Birthday"));
      Assert.Equal(ModernFieldType.Date, ModernTemplateSchema.ParseFieldType("Date Time", false, "Birthday"));

      // Invalid template defaults rejected
      var badDateTemplate = new ModernTemplateDefinitionEdit
      {
        Name = "Bad Date",
        Fields = new List<ModernTemplateField>
        {
          new() { Key = "Issued", Label = "Issued", FieldType = ModernFieldType.Date, DefaultValue = "03/04/2026" }
        }
      };
      Assert.False(ModernTemplateSchema.TryValidateTemplateEdit(badDateTemplate, out _, out var badDateErr));
      Assert.Contains("YYYY-MM-DD", badDateErr!);

      var badYmTemplate = new ModernTemplateDefinitionEdit
      {
        Name = "Bad YM",
        Fields = new List<ModernTemplateField>
        {
          new() { Key = "Expiry", Label = "Expiry", FieldType = ModernFieldType.YearMonth, DefaultValue = "13/29" }
        }
      };
      Assert.False(ModernTemplateSchema.TryValidateTemplateEdit(badYmTemplate, out _, out var badYmErr));
      Assert.Contains("YYYY-MM", badYmErr!);

      // Explicit _etm_type_* on custom entry fields is respected in ResolveEntryFields
      var entryAttrs = new Dictionary<string, ModernStringValue>
      {
        ["Title"] = new() { Value = "Membership" },
        ["Renewal"] = new() { Value = "2028-06" },
        ["_etm_type_Renewal"] = new() { Value = "YearMonth" },
        ["Joined"] = new() { Value = "2023-05-01" },
        ["_etm_type_Joined"] = new() { Value = "Date" },
      };
      var resolved = ModernTemplateSchema.ResolveEntryFields(entryAttrs, null, null);
      Assert.Equal(ModernFieldType.YearMonth, resolved.Single(f => f.Key == "Renewal").FieldType);
      Assert.Equal(ModernFieldType.Date, resolved.Single(f => f.Key == "Joined").FieldType);
    }
  }
}
