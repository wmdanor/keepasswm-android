// This file is part of Keepass2Android, Copyright 2026 Keepass2Android Modern UI Contributors.
//
//   Keepass2Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   Keepass2Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.

#nullable enable

using System;
using System.Globalization;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Represents a calendar year and month (no day component), used for card expiry / valid-from
  /// fields (<c>_etm_type_* = "YearMonth"</c>). Matches Desktop <c>DateFieldUtils::YearMonth</c>.
  /// </summary>
  public readonly record struct YearMonth(int Year, int Month)
  {
    public bool IsValid =>
        DateFieldUtils.IsYearInBounds(Year)
        && Month >= 1
        && Month <= 12;
  }

  /// <summary>
  /// Canonical date and card-expiry parsing, validation, and formatting utilities matching
  /// <c>wmdanor/keepasswm-desktop</c> (<c>src/core/DateFieldUtils.{h,cpp}</c>) 100%.
  /// Uses built-in .NET <see cref="DateOnly"/> and <see cref="DateTimeOffset"/> parsers with
  /// <see cref="CultureInfo.InvariantCulture"/> — never hand-written calendar/leap-year math.
  /// </summary>
  public static class DateFieldUtils
  {
    public const int MinYear = 1900;
    public const int MaxYear = 2199;
    public const int TwoDigitYearBase = 2000;

    private static readonly string[] IsoTimestampFormats =
    {
      "yyyy-MM-ddTHH:mm:ssK",
      "yyyy-MM-ddTHH:mm:ss.FFFFFFFK",
      "yyyy-MM-ddTHH:mm:ss",
      "yyyy-MM-ddTHH:mm:ss.FFFFFFF",
      "yyyy-MM-dd HH:mm:ssK",
      "yyyy-MM-dd HH:mm:ss.FFFFFFFK",
      "yyyy-MM-dd HH:mm:ss",
      "yyyy-MM-dd HH:mm:ss.FFFFFFF",
    };

    public static bool IsYearInBounds(int year) => year >= MinYear && year <= MaxYear;

    private static bool IsAsciiDigits(ReadOnlySpan<char> span)
    {
      if (span.IsEmpty)
        return false;

      for (int i = 0; i < span.Length; i++)
      {
        if (!char.IsAsciiDigit(span[i]))
          return false;
      }
      return true;
    }

    private static bool ContainsControlChar(ReadOnlySpan<char> span)
    {
      for (int i = 0; i < span.Length; i++)
      {
        char ch = span[i];
        if (ch < 0x20 || ch == 0x7F)
          return true;
      }
      return false;
    }

    private static DateOnly? ParseStrictIsoDateSpan(ReadOnlySpan<char> span)
    {
      if (span.Length != 10 || span[4] != '-' || span[7] != '-')
        return null;

      if (!IsAsciiDigits(span.Slice(0, 4))
          || !IsAsciiDigits(span.Slice(5, 2))
          || !IsAsciiDigits(span.Slice(8, 2)))
      {
        return null;
      }

      if (!DateOnly.TryParseExact(span, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
        return null;

      return IsYearInBounds(date.Year) ? date : null;
    }

    private static YearMonth? MakeValidatedYearMonth(ReadOnlySpan<char> yearDigits, ReadOnlySpan<char> monthDigits)
    {
      if (yearDigits.Length != 4 || monthDigits.Length != 2
          || !IsAsciiDigits(yearDigits) || !IsAsciiDigits(monthDigits))
      {
        return null;
      }

      Span<char> probe = stackalloc char[10];
      yearDigits.CopyTo(probe);
      probe[4] = '-';
      monthDigits.CopyTo(probe.Slice(5));
      probe[7] = '-';
      probe[8] = '0';
      probe[9] = '1';

      if (!DateOnly.TryParseExact(probe, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
        return null;

      return IsYearInBounds(date.Year) ? new YearMonth(date.Year, date.Month) : null;
    }

    /// <summary>
    /// Strict canonical validation for card expiry / year-month: exact ASCII <c>YYYY-MM</c>
    /// within [<see cref="MinYear"/>, <see cref="MaxYear"/>] and valid calendar month <c>01..12</c>.
    /// </summary>
    public static bool IsCanonicalYearMonth(string? raw)
    {
      if (string.IsNullOrEmpty(raw) || raw.Length != 7 || raw[4] != '-')
        return false;

      ReadOnlySpan<char> span = raw.AsSpan();
      if (ContainsControlChar(span))
        return false;

      return MakeValidatedYearMonth(span.Slice(0, 4), span.Slice(5, 2)).HasValue;
    }

    /// <summary>
    /// Strict canonical validation for full date: exact ASCII <c>YYYY-MM-DD</c> within
    /// [<see cref="MinYear"/>, <see cref="MaxYear"/>] validated via <see cref="DateOnly.TryParseExact"/>.
    /// </summary>
    public static bool IsCanonicalDate(string? raw)
    {
      if (string.IsNullOrEmpty(raw))
        return false;

      ReadOnlySpan<char> span = raw.AsSpan();
      if (ContainsControlChar(span))
        return false;

      return ParseStrictIsoDateSpan(span).HasValue;
    }

    /// <summary>
    /// Formats a valid <see cref="YearMonth"/> as canonical ASCII <c>YYYY-MM</c> (empty if invalid).
    /// </summary>
    public static string FormatCanonicalYearMonth(YearMonth ym)
    {
      if (!ym.IsValid)
        return string.Empty;

      return new DateOnly(ym.Year, ym.Month, 1).ToString("yyyy-MM", CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Formats a <see cref="DateOnly"/> within bounds as canonical ASCII <c>YYYY-MM-DD</c> (empty if out of bounds).
    /// </summary>
    public static string FormatCanonicalDate(DateOnly date)
    {
      if (!IsYearInBounds(date.Year))
        return string.Empty;

      return date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Non-destructive legacy parser for <c>YearMonth</c> fields:
    /// accepts <c>YYYY-MM</c>, <c>YYYY/MM</c>, <c>MM/YY</c>, <c>MM-YY</c> (<c>00..99</c> -> <c>2000..2099</c>),
    /// <c>MM/YYYY</c>, <c>MM-YYYY</c>, <c>MM / YYYY</c>, and strict valid calendar <c>YYYY-MM-DD</c>.
    /// </summary>
    public static YearMonth? ParseLegacyYearMonth(string? raw)
    {
      if (string.IsNullOrEmpty(raw))
        return null;

      ReadOnlySpan<char> rawSpan = raw.AsSpan();
      if (ContainsControlChar(rawSpan))
        return null;

      ReadOnlySpan<char> span = rawSpan.Trim();
      if (span.IsEmpty)
        return null;

      // 1. Canonical "YYYY-MM" or "YYYY/MM"
      if (span.Length == 7 && (span[4] == '-' || span[4] == '/'))
        return MakeValidatedYearMonth(span.Slice(0, 4), span.Slice(5, 2));

      // 1b. Unambiguous 6-digit compact "YYYYMM" (e.g. 1Password / KDBX import "202905")
      if (span.Length == 6 && IsAsciiDigits(span))
        return MakeValidatedYearMonth(span.Slice(0, 4), span.Slice(4, 2));

      // 2. Legacy card expiry "MM/YY" or "MM-YY" (00..99 -> 2000..2099)
      if (span.Length == 5 && (span[2] == '/' || span[2] == '-'))
      {
        ReadOnlySpan<char> mm = span.Slice(0, 2);
        ReadOnlySpan<char> yy = span.Slice(3, 2);
        if (!IsAsciiDigits(mm) || !IsAsciiDigits(yy))
          return null;

        int fullYear = TwoDigitYearBase + int.Parse(yy, NumberStyles.None, CultureInfo.InvariantCulture);
        Span<char> yearChars = stackalloc char[4];
        if (!fullYear.TryFormat(yearChars, out int written, "D4", CultureInfo.InvariantCulture) || written != 4)
          return null;

        return MakeValidatedYearMonth(yearChars, mm);
      }

      // 3. Legacy "MM/YYYY" or "MM-YYYY"
      if (span.Length == 7 && (span[2] == '/' || span[2] == '-'))
        return MakeValidatedYearMonth(span.Slice(3, 4), span.Slice(0, 2));

      // 4. Display round-trip "MM / YYYY" (single spaces around '/')
      if (span.Length == 9 && span[2] == ' ' && span[3] == '/' && span[4] == ' ')
        return MakeValidatedYearMonth(span.Slice(5, 4), span.Slice(0, 2));

      // 5. Strict ISO full date "YYYY-MM-DD" (only valid calendar dates accepted)
      DateOnly? fullDate = ParseStrictIsoDateSpan(span);
      if (fullDate.HasValue)
        return new YearMonth(fullDate.Value.Year, fullDate.Value.Month);

      return null;
    }

    /// <summary>
    /// Non-destructive legacy parser for full <c>Date</c> fields:
    /// accepts strict ISO <c>YYYY-MM-DD</c>, unambiguous <c>YYYY/MM/DD</c>, and valid ISO-8601
    /// timestamps starting with <c>YYYY-MM-DDT...</c> or <c>YYYY-MM-DD ...</c>.
    /// Ambiguous numeric dates (e.g. <c>03/04/2026</c>) and invalid/control-char strings return <c>null</c>.
    /// </summary>
    public static DateOnly? ParseLegacyDate(string? raw)
    {
      if (string.IsNullOrEmpty(raw))
        return null;

      ReadOnlySpan<char> rawSpan = raw.AsSpan();
      if (ContainsControlChar(rawSpan))
        return null;

      ReadOnlySpan<char> span = rawSpan.Trim();
      if (span.IsEmpty)
        return null;

      // 1. Strict ISO "YYYY-MM-DD"
      DateOnly? iso = ParseStrictIsoDateSpan(span);
      if (iso.HasValue)
        return iso;

      // 2. Unambiguous "YYYY/MM/DD"
      if (span.Length == 10 && span[4] == '/' && span[7] == '/')
      {
        Span<char> normalized = stackalloc char[10];
        span.CopyTo(normalized);
        normalized[4] = '-';
        normalized[7] = '-';
        return ParseStrictIsoDateSpan(normalized);
      }

      // 3. Valid ISO-8601 timestamp starting with "YYYY-MM-DDT..." or "YYYY-MM-DD ..."
      if (span.Length > 10 && (span[10] == 'T' || span[10] == ' '))
      {
        DateOnly? prefixDate = ParseStrictIsoDateSpan(span.Slice(0, 10));
        if (!prefixDate.HasValue)
          return null;

        if (!DateTimeOffset.TryParseExact(
                span,
                IsoTimestampFormats,
                CultureInfo.InvariantCulture,
                DateTimeStyles.None,
                out var dto))
        {
          return null;
        }

        DateOnly parsedDate = DateOnly.FromDateTime(dto.Date);
        return parsedDate == prefixDate.Value ? parsedDate : null;
      }

      return null;
    }

    /// <summary>
    /// Formats a valid <see cref="YearMonth"/> for display as <c>MM / YYYY</c> (e.g. <c>09 / 2029</c>).
    /// </summary>
    public static string FormatDisplayYearMonth(YearMonth ym)
    {
      if (!ym.IsValid)
        return string.Empty;

      return new DateOnly(ym.Year, ym.Month, 1).ToString("MM / yyyy", CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Non-destructive display formatting for raw <c>YearMonth</c> strings (falls back to raw text if unparseable).
    /// </summary>
    public static string FormatDisplayYearMonthFromRaw(string? raw)
    {
      if (string.IsNullOrEmpty(raw))
        return string.Empty;

      YearMonth? parsed = ParseLegacyYearMonth(raw);
      return parsed.HasValue ? FormatDisplayYearMonth(parsed.Value) : raw;
    }

    /// <summary>
    /// Formats a valid <see cref="DateOnly"/> for display as unambiguous ISO-8601 <c>YYYY-MM-DD</c>.
    /// </summary>
    public static string FormatDisplayDate(DateOnly date) => FormatCanonicalDate(date);

    /// <summary>
    /// Non-destructive display formatting for raw <c>Date</c> strings (falls back to raw text if unparseable).
    /// </summary>
    public static string FormatDisplayDateFromRaw(string? raw)
    {
      if (string.IsNullOrEmpty(raw))
        return string.Empty;

      DateOnly? parsed = ParseLegacyDate(raw);
      return parsed.HasValue ? FormatDisplayDate(parsed.Value) : raw;
    }

    /// <summary>
    /// Card expiry check: valid through the end of its expiry month.
    /// Returns true strictly when <paramref name="ym"/> is earlier than <paramref name="today"/>'s year/month.
    /// </summary>
    public static bool IsYearMonthExpired(YearMonth ym, DateOnly today)
    {
      if (!ym.IsValid)
        return false;

      return new DateOnly(ym.Year, ym.Month, 1) < new DateOnly(today.Year, today.Month, 1);
    }

    public static bool IsYearMonthExpired(YearMonth ym) =>
        IsYearMonthExpired(ym, DateOnly.FromDateTime(DateTime.Today));

    /// <summary>
    /// Returns true when a <c>YearMonth</c> field's key or label represents an expiration/valid-thru
    /// date (and NOT a start/valid-from/issue/birth/join date).
    /// </summary>
    public static bool IsExpiryFieldSemantic(string? key, string? label = null)
    {
      static bool IsStartLike(string? text)
      {
        if (string.IsNullOrEmpty(text))
          return false;

        return text.Contains("from", StringComparison.OrdinalIgnoreCase)
            || text.Contains("start", StringComparison.OrdinalIgnoreCase)
            || text.Contains("issue", StringComparison.OrdinalIgnoreCase)
            || text.Contains("since", StringComparison.OrdinalIgnoreCase)
            || text.Contains("birth", StringComparison.OrdinalIgnoreCase)
            || text.Contains("join", StringComparison.OrdinalIgnoreCase);
      }

      if (IsStartLike(key) || IsStartLike(label))
        return false;

      static bool IsExpiryLike(string? text)
      {
        if (string.IsNullOrEmpty(text))
          return false;

        return text.Contains("expir", StringComparison.OrdinalIgnoreCase)
            || text.Contains("exp_date", StringComparison.OrdinalIgnoreCase)
            || text.Contains("expdate", StringComparison.OrdinalIgnoreCase)
            || text.Contains("valid thru", StringComparison.OrdinalIgnoreCase)
            || text.Contains("valid through", StringComparison.OrdinalIgnoreCase)
            || text.Contains("valid until", StringComparison.OrdinalIgnoreCase)
            || text.Contains("valid to", StringComparison.OrdinalIgnoreCase);
      }

      return IsExpiryLike(key) || IsExpiryLike(label);
    }

    /// <summary>
    /// Returns true when the template name or field keys indicate a payment/credit/debit card
    /// entry (and NOT an ID card, passport, driver's license, or membership document).
    /// </summary>
    public static bool IsCardTemplateContext(string? templateName, System.Collections.Generic.IEnumerable<string>? fieldKeys)
    {
      if (fieldKeys != null)
      {
        foreach (string key in fieldKeys)
        {
          if (string.IsNullOrWhiteSpace(key))
            continue;
          string trimmed = key.Trim();
          if (string.Equals(trimmed, "CVV", StringComparison.OrdinalIgnoreCase)
              || string.Equals(trimmed, "CVC", StringComparison.OrdinalIgnoreCase)
              || string.Equals(trimmed, "Card Number", StringComparison.OrdinalIgnoreCase)
              || string.Equals(trimmed, "Cardholder", StringComparison.OrdinalIgnoreCase)
              || string.Equals(trimmed, "Card holder", StringComparison.OrdinalIgnoreCase)
              || string.Equals(trimmed, "Cardholder Name", StringComparison.OrdinalIgnoreCase)
              || string.Equals(trimmed, "Verification Number", StringComparison.OrdinalIgnoreCase))
          {
            return true;
          }
        }
      }

      if (!string.IsNullOrWhiteSpace(templateName))
      {
        string name = templateName.Trim();
        bool mentionsCard = name.Contains("card", StringComparison.OrdinalIgnoreCase);
        bool isIdentityOrDocumentCard =
            name.Contains("id card", StringComparison.OrdinalIgnoreCase)
            || name.Contains("identity", StringComparison.OrdinalIgnoreCase)
            || name.Contains("passport", StringComparison.OrdinalIgnoreCase)
            || name.Contains("driver", StringComparison.OrdinalIgnoreCase)
            || name.Contains("license", StringComparison.OrdinalIgnoreCase)
            || name.Contains("licence", StringComparison.OrdinalIgnoreCase)
            || name.Contains("membership", StringComparison.OrdinalIgnoreCase)
            || name.Contains("library", StringComparison.OrdinalIgnoreCase)
            || name.Contains("insurance", StringComparison.OrdinalIgnoreCase)
            || name.Contains("medical", StringComparison.OrdinalIgnoreCase);
        if (mentionsCard && !isIdentityOrDocumentCard)
          return true;
      }

      return false;
    }

    /// <summary>
    /// Returns true when a field key or label represents a card expiry or card valid-from field
    /// (excluding genuine full-date document fields like Date of Birth or ID/Passport Expiration).
    /// </summary>
    public static bool IsCardYearMonthFieldSemantic(string? key, string? label = null)
    {
      static bool IsFullDateDocumentField(string? text)
      {
        if (string.IsNullOrEmpty(text))
          return false;

        return text.Contains("birth", StringComparison.OrdinalIgnoreCase)
            || text.Contains("passport", StringComparison.OrdinalIgnoreCase)
            || text.Contains("license", StringComparison.OrdinalIgnoreCase)
            || text.Contains("licence", StringComparison.OrdinalIgnoreCase)
            || text.Contains("id expir", StringComparison.OrdinalIgnoreCase)
            || text.Contains("id issue", StringComparison.OrdinalIgnoreCase)
            || text.Contains("issue date", StringComparison.OrdinalIgnoreCase)
            || text.Contains("issued", StringComparison.OrdinalIgnoreCase)
            || text.Contains("join", StringComparison.OrdinalIgnoreCase);
      }

      if (IsFullDateDocumentField(key) || IsFullDateDocumentField(label))
        return false;

      if (IsExpiryFieldSemantic(key, label))
        return true;

      static bool IsCardStartLike(string? text)
      {
        if (string.IsNullOrEmpty(text))
          return false;

        return text.Contains("valid from", StringComparison.OrdinalIgnoreCase)
            || text.Contains("valid_from", StringComparison.OrdinalIgnoreCase)
            || text.Contains("validfrom", StringComparison.OrdinalIgnoreCase)
            || text.Contains("start date", StringComparison.OrdinalIgnoreCase);
      }

      return IsCardStartLike(key) || IsCardStartLike(label);
    }

    /// <summary>
    /// Resolves the effective field type for a <c>Date</c> field on legacy/imported vaults:
    /// upgrades <see cref="ModernFieldType.Date"/> to <see cref="ModernFieldType.YearMonth"/> when
    /// (a) the stored non-empty value strictly parses as <see cref="YearMonth"/> (e.g. <c>202905</c>,
    /// <c>2029-05</c>, <c>05/29</c>, <c>05/2029</c>) and NOT as a full <c>YYYY-MM-DD</c> date, OR
    /// (b) the field is a card expiry/valid-from field on a payment-card template (without a full date stored).
    /// Genuine full dates (e.g. <c>Date of Birth</c>, <c>ID Expiration Date</c>, <c>Passport Expiration Date</c>)
    /// remain <see cref="ModernFieldType.Date"/>.
    /// </summary>
    public static ModernFieldType ResolveEffectiveDateFieldType(
        ModernFieldType declaredType,
        string? key,
        string? label,
        string? rawValue,
        bool isCardTemplateContext)
    {
      if (declaredType != ModernFieldType.Date)
        return declaredType;

      // Never downgrade an existing full calendar date (YYYY-MM-DD) to YearMonth
      if (!string.IsNullOrWhiteSpace(rawValue) && ParseLegacyDate(rawValue).HasValue)
        return ModernFieldType.Date;

      // Stored non-empty value strictly parses as YearMonth (e.g. 202905, 2029-05, 05/29, 05/2029)
      if (!string.IsNullOrWhiteSpace(rawValue) && ParseLegacyYearMonth(rawValue).HasValue)
        return ModernFieldType.YearMonth;

      // Imported credit/payment card template where legacy _etm_type_* was "Date" / "Date Time"
      if (isCardTemplateContext && IsCardYearMonthFieldSemantic(key, label))
        return ModernFieldType.YearMonth;

      return ModernFieldType.Date;
    }

    /// <summary>
    /// Deterministic dropdown label for month <c>1..12</c>, e.g. <c>"01 - Jan"</c> .. <c>"12 - Dec"</c>.
    /// </summary>
    public static string MonthChoiceLabel(int month)
    {
      if (month < 1 || month > 12)
        return string.Empty;

      return new DateOnly(2000, month, 1).ToString("MM - MMM", CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Resolves a <c>Date</c> or <c>YearMonth</c> field value when saving an entry.
    /// Untouched legacy values are preserved verbatim; newly edited values are validated and
    /// canonicalized to <c>YYYY-MM-DD</c> or <c>YYYY-MM</c>; empty/whitespace clears the field.
    /// </summary>
    public static bool TryResolveFieldValueForSave(
        ModernFieldType fieldType,
        string? rawValue,
        string? originalRawValue,
        bool wasEdited,
        string fieldLabel,
        out string normalizedValue,
        out string? error,
        bool isProtected = false)
    {
      string raw = rawValue ?? string.Empty;
      error = null;

      if (isProtected || (fieldType != ModernFieldType.Date && fieldType != ModernFieldType.YearMonth))
      {
        normalizedValue = raw;
        return true;
      }

      // Preserve untouched legacy strings non-destructively when the user did not edit this field.
      if (!wasEdited && originalRawValue != null && string.Equals(raw, originalRawValue, StringComparison.Ordinal))
      {
        normalizedValue = originalRawValue;
        return true;
      }

      if (string.IsNullOrWhiteSpace(raw))
      {
        normalizedValue = string.Empty;
        return true;
      }

      if (fieldType == ModernFieldType.YearMonth)
      {
        YearMonth? parsed = ParseLegacyYearMonth(raw);
        if (!parsed.HasValue)
        {
          normalizedValue = raw;
          error = $"Enter a valid month and year for \"{fieldLabel}\" (YYYY-MM).";
          return false;
        }
        normalizedValue = FormatCanonicalYearMonth(parsed.Value);
        return true;
      }

      DateOnly? parsedDate = ParseLegacyDate(raw);
      if (!parsedDate.HasValue)
      {
        normalizedValue = raw;
        error = $"Enter a valid date for \"{fieldLabel}\" (YYYY-MM-DD).";
        return false;
      }
      normalizedValue = FormatCanonicalDate(parsedDate.Value);
      return true;
    }
  }
}
