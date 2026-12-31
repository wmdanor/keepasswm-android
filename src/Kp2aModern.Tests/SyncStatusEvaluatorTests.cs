using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Net.Sockets;
using keepass2android;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public sealed class SyncStatusEvaluatorTests
  {
    [Fact]
    public void Evaluate_CoversAllFourHashBasedSyncStatesWithDesktopWording()
    {
      // 1. Server unchanged, local unchanged -> Synced
      var synced = SyncStatusEvaluator.Evaluate(new SyncStatusInput
      {
        HasSyncBaseline = true,
        BaseVersionHash = "hash-base",
        LocalVersionHash = "hash-base",
        ObservedServerHash = "hash-base"
      });
      Assert.Equal(DetailedSyncStatus.Synced, synced.Status);
      Assert.Equal("Synced", synced.Title);
      Assert.False(synced.LocalChanged);
      Assert.False(synced.ServerChanged);

      // 2. Server unchanged, local changed -> Changes here to upload
      var localOnly = SyncStatusEvaluator.Evaluate(new SyncStatusInput
      {
        HasSyncBaseline = true,
        BaseVersionHash = "hash-base",
        LocalVersionHash = "hash-local-new",
        ObservedServerHash = "hash-base"
      });
      Assert.Equal(DetailedSyncStatus.LocalChanged, localOnly.Status);
      Assert.Equal("Changes here to upload", localOnly.Title);
      Assert.True(localOnly.LocalChanged);
      Assert.False(localOnly.ServerChanged);

      // 3. Server changed, local unchanged -> Newer version on the server
      var serverOnly = SyncStatusEvaluator.Evaluate(new SyncStatusInput
      {
        HasSyncBaseline = true,
        BaseVersionHash = "hash-base",
        LocalVersionHash = "hash-base",
        ObservedServerHash = "hash-remote-new"
      });
      Assert.Equal(DetailedSyncStatus.ServerChanged, serverOnly.Status);
      Assert.Equal("Newer version on the server", serverOnly.Title);
      Assert.False(serverOnly.LocalChanged);
      Assert.True(serverOnly.ServerChanged);

      // 4. Server changed, local changed -> Changes on both sides, will be merged
      var bothChanged = SyncStatusEvaluator.Evaluate(new SyncStatusInput
      {
        HasSyncBaseline = true,
        BaseVersionHash = "hash-base",
        LocalVersionHash = "hash-local-new",
        ObservedServerHash = "hash-remote-new"
      });
      Assert.Equal(DetailedSyncStatus.BothChanged, bothChanged.Status);
      Assert.Equal("Changes on both sides, will be merged", bothChanged.Title);
      Assert.True(bothChanged.LocalChanged);
      Assert.True(bothChanged.ServerChanged);
    }

    [Fact]
    public void Evaluate_HandlesReachabilityMissingFileAuthAndSaveStates()
    {
      var unreachable = SyncStatusEvaluator.Evaluate(new SyncStatusInput
      {
        HasSyncBaseline = true,
        HasLocalChanges = true,
        ErrorKind = SyncErrorKind.ServerUnreachable
      });
      Assert.Equal(DetailedSyncStatus.ServerUnreachable, unreachable.Status);
      Assert.Equal("Server not reachable", unreachable.Title);
      Assert.True(unreachable.LocalChanged);

      var missing = SyncStatusEvaluator.Evaluate(new SyncStatusInput
      {
        HasSyncBaseline = true,
        ErrorKind = SyncErrorKind.ServerFileMissing
      });
      Assert.Equal(DetailedSyncStatus.ServerFileMissing, missing.Status);
      Assert.Equal("Server file missing", missing.Title);

      var refused = SyncStatusEvaluator.Evaluate(new SyncStatusInput
      {
        HasSyncBaseline = true,
        ErrorKind = SyncErrorKind.SignInRefused
      });
      Assert.Equal(DetailedSyncStatus.SignInRefused, refused.Status);
      Assert.Equal("Sign-in refused", refused.Title);

      var neverSynced = SyncStatusEvaluator.Evaluate(new SyncStatusInput());
      Assert.Equal(DetailedSyncStatus.NeverSynced, neverSynced.Status);
      Assert.Equal("Not synced yet", neverSynced.Title);

      var saving = SyncStatusEvaluator.Evaluate(new SyncStatusInput { IsSaving = true });
      Assert.Equal(DetailedSyncStatus.Syncing, saving.Status);
      Assert.Equal("Saving changes\u2026", saving.Title);

      var syncing = SyncStatusEvaluator.Evaluate(new SyncStatusInput { IsSyncing = true });
      Assert.Equal(DetailedSyncStatus.Syncing, syncing.Status);
      Assert.Equal("Sync in progress\u2026", syncing.Title);

      var saveFailed = SyncStatusEvaluator.Evaluate(new SyncStatusInput { SaveFailed = true, IsSyncing = true });
      Assert.Equal(DetailedSyncStatus.SaveFailed, saveFailed.Status);
      Assert.True(saveFailed.LocalChanged);

      var saveLost = SyncStatusEvaluator.Evaluate(new SyncStatusInput { SaveChangesLost = true });
      Assert.Equal(DetailedSyncStatus.SaveChangesLost, saveLost.Status);
    }

    [Fact]
    public void Evaluate_PendingOrUnmergedFlagsMarkLocalChangedEvenWithoutDifferingHashes()
    {
      var pending = SyncStatusEvaluator.Evaluate(new SyncStatusInput
      {
        HasSyncBaseline = true,
        BaseVersionHash = "same",
        LocalVersionHash = "same",
        HasPendingOrFailedUpload = true
      });
      Assert.Equal(DetailedSyncStatus.LocalChanged, pending.Status);
      Assert.True(pending.LocalChanged);

      var unmerged = SyncStatusEvaluator.Evaluate(new SyncStatusInput
      {
        HasSyncBaseline = true,
        HasUnmergedCopies = true,
        ObservedServerChanged = true
      });
      Assert.Equal(DetailedSyncStatus.BothChanged, unmerged.Status);
      Assert.True(unmerged.LocalChanged);
      Assert.True(unmerged.ServerChanged);
    }

    [Fact]
    public void ClassifyError_IdentifiesMissingFileAuthRefusedNetworkAndMasterPasswordSeparately()
    {
      Assert.Equal(SyncErrorKind.ServerFileMissing,
          SyncStatusEvaluator.ClassifyError(new FileNotFoundException("No such file")));
      Assert.Equal(SyncErrorKind.ServerFileMissing,
          SyncStatusEvaluator.ClassifyError(new IOException("wrapped", new FileNotFoundException("missing"))));
      Assert.Equal(SyncErrorKind.ServerFileMissing,
          SyncStatusEvaluator.ClassifyError(null, "SFTP error 2: No such file or directory"));
      Assert.Equal(SyncErrorKind.ServerFileMissing,
          SyncStatusEvaluator.ClassifyError(null, "HTTP 404 Not Found"));

      Assert.Equal(SyncErrorKind.SignInRefused,
          SyncStatusEvaluator.ClassifyError(new UnauthorizedAccessException("denied")));
      Assert.Equal(SyncErrorKind.SignInRefused,
          SyncStatusEvaluator.ClassifyError(new Exception("com.jcraft.jsch.JSchException: Auth fail")));
      Assert.Equal(SyncErrorKind.SignInRefused,
          SyncStatusEvaluator.ClassifyError(null, "Permission denied (publickey)"));
      Assert.Equal(SyncErrorKind.SignInRefused,
          SyncStatusEvaluator.ClassifyError(null, "Vault SSH key unavailable while locked"));
      Assert.Equal(SyncErrorKind.SignInRefused,
          SyncStatusEvaluator.ClassifyError(null, "UnknownHostKey: host key verification failed"));
      Assert.Equal(SyncErrorKind.SignInRefused,
          SyncStatusEvaluator.ClassifyError(null, "401 Unauthorized"));

      Assert.Equal(SyncErrorKind.ServerUnreachable,
          SyncStatusEvaluator.ClassifyError(new SocketException((int)SocketError.HostUnreachable)));
      Assert.Equal(SyncErrorKind.ServerUnreachable,
          SyncStatusEvaluator.ClassifyError(new HttpRequestException("connection refused")));
      Assert.Equal(SyncErrorKind.ServerUnreachable,
          SyncStatusEvaluator.ClassifyError(null, "java.net.UnknownHostException: vault.example.test"));
      Assert.Equal(SyncErrorKind.ServerUnreachable,
          SyncStatusEvaluator.ClassifyError(null, "java.net.SocketTimeoutException: failed to connect"));
      Assert.Equal(SyncErrorKind.ServerUnreachable,
          SyncStatusEvaluator.ClassifyError(null, "OfflineModeException: cannot connect offline"));

      // Master password mismatch on server is a vault key error, NOT SSH/server sign-in refusal.
      Assert.Equal(SyncErrorKind.Other,
          SyncStatusEvaluator.ClassifyError(null, "Not synchronized: the database on the server has another master password."));
    }

    [Fact]
    public void SanitizeStatusMessage_RedactsRawStorageUrlsAndStripsControlBidiChars()
    {
      string raw = "Failed to sync\nsftp://alice:s3cr3t@vault.example.test:2222/srv/vault.kdbx\u202E (url=https://user:pw@cloud.example/dav/db.kdbx)";
      string sanitized = SyncStatusEvaluator.SanitizeStatusMessage(raw);

      Assert.DoesNotContain("sftp://", sanitized, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("https://", sanitized, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("s3cr3t", sanitized, StringComparison.Ordinal);
      Assert.DoesNotContain("vault.example.test", sanitized, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain('\n', sanitized);
      Assert.DoesNotContain('\u202E', sanitized);
      Assert.Contains("[remote location]", sanitized);
    }

    [Fact]
    public void SanitizeStatusMessage_RedactsPrefixedSchemesSpaceCredentialsSpacePathsAndCapsLength()
    {
      // Prefixed scheme bypasses (dots/hyphens before scheme)
      string prefixed = SyncStatusEvaluator.SanitizeStatusMessage(
          "Error opening url.sftp://alice:s3cr3t@vault.example.test/db.kdbx and err-https://bob:pw99@cloud.example/dav/db.kdbx.");
      Assert.DoesNotContain("s3cr3t", prefixed, StringComparison.Ordinal);
      Assert.DoesNotContain("pw99", prefixed, StringComparison.Ordinal);
      Assert.DoesNotContain("vault.example.test", prefixed, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("cloud.example", prefixed, StringComparison.OrdinalIgnoreCase);
      Assert.EndsWith(".", prefixed);

      // Space-containing credentials and space-containing vault filename
      string spacedCreds = SyncStatusEvaluator.SanitizeStatusMessage(
          "Connect failed: sftp://alice:my secret pass@vault.example.test:2222/srv/My Vault.kdbx: timeout");
      Assert.DoesNotContain("alice", spacedCreds, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("secret", spacedCreds, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("pass", spacedCreds, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("vault.example.test", spacedCreds, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("My Vault.kdbx", spacedCreds, StringComparison.OrdinalIgnoreCase);
      Assert.Contains("timeout", spacedCreds, StringComparison.OrdinalIgnoreCase);

      // Quoted URL with spaces (no .kdbx extension)
      string quotedPath = SyncStatusEvaluator.SanitizeStatusMessage(
          "Cannot read 'https://user:pw@cloud.example/dav/My Shared Folder/vault': 403");
      Assert.DoesNotContain("cloud.example", quotedPath, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("My Shared Folder", quotedPath, StringComparison.OrdinalIgnoreCase);
      Assert.Contains("'[remote location]'", quotedPath, StringComparison.Ordinal);

      // Bare user:pass@host without scheme
      string bareCreds = SyncStatusEvaluator.SanitizeStatusMessage(
          "Auth failed for alice:topSecret123@vault.example.test:22");
      Assert.DoesNotContain("topSecret123", bareCreds, StringComparison.Ordinal);
      Assert.DoesNotContain("vault.example.test", bareCreds, StringComparison.OrdinalIgnoreCase);
      Assert.Contains("[remote location]", bareCreds, StringComparison.Ordinal);

      // Unbounded long exception text is capped at MaxStatusMessageRunes after redaction
      string huge = "Error " + new string('x', 600) + " sftp://u:p@secret.example/v.kdbx";
      string capped = SyncStatusEvaluator.SanitizeStatusMessage(huge);
      Assert.True(capped.Length <= SyncStatusEvaluator.MaxStatusMessageRunes + 2);
      Assert.EndsWith("\u2026", capped);
      Assert.DoesNotContain("secret.example", capped, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SanitizeStatusMessage_RedactsIpv6SpacedDirsQueriesBracketsSemicolonsAtPasswordsAndBareSpacedCreds()
    {
      // Bracketed IPv6 SFTP URL
      string ipv6 = SyncStatusEvaluator.SanitizeStatusMessage(
          "Could not connect to sftp://alice:pass@[2001:db8::1]:2222/srv/vault.kdbx");
      Assert.DoesNotContain("2001:db8", ipv6, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("2222", ipv6, StringComparison.Ordinal);
      Assert.DoesNotContain("vault.kdbx", ipv6, StringComparison.OrdinalIgnoreCase);
      Assert.Equal("Could not connect to [remote location]", ipv6);

      // Space-containing directory path & query token
      string spacedDir = SyncStatusEvaluator.SanitizeStatusMessage(
          "Error syncing sftp://alice:s3cr3t@vault.example.test/My Shared Folder/vault.kdbx");
      Assert.DoesNotContain("Shared Folder", spacedDir, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("vault.kdbx", spacedDir, StringComparison.OrdinalIgnoreCase);
      Assert.Equal("Error syncing [remote location]", spacedDir);

      string spacedQuery = SyncStatusEvaluator.SanitizeStatusMessage(
          "Failed: https://user:pw@cloud.example/dav/My Folder/secret.kdbx?token=abc");
      Assert.DoesNotContain("Folder", spacedQuery, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("token=abc", spacedQuery, StringComparison.OrdinalIgnoreCase);
      Assert.Equal("Failed: [remote location]", spacedQuery);

      string localSpaced = SyncStatusEvaluator.SanitizeStatusMessage(
          "Open failed file:///data/user/0/io.github.wmdanor.keepasswm/My Vault/db.kdbx");
      Assert.DoesNotContain("My Vault", localSpaced, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("db.kdbx", localSpaced, StringComparison.OrdinalIgnoreCase);
      Assert.Equal("Open failed [remote location]", localSpaced);

      // Brackets and semicolons in URL paths
      string brackets = SyncStatusEvaluator.SanitizeStatusMessage("Missing sftp://u@nas/Pass[1].kdbx");
      Assert.DoesNotContain("[1]", brackets, StringComparison.Ordinal);
      Assert.DoesNotContain("Pass", brackets, StringComparison.OrdinalIgnoreCase);
      Assert.Equal("Missing [remote location]", brackets);

      string semicolon = SyncStatusEvaluator.SanitizeStatusMessage(
          "Error sftp://alice:pw@host.example/db.kdbx;token=secret");
      Assert.DoesNotContain("token=secret", semicolon, StringComparison.OrdinalIgnoreCase);
      Assert.Equal("Error [remote location]", semicolon);

      // Password containing both '@' and space
      string atAndSpace = SyncStatusEvaluator.SanitizeStatusMessage(
          "Rejected sftp://alice:p@ss word@host.example/db.kdbx");
      Assert.DoesNotContain("word", atAndSpace, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("host.example", atAndSpace, StringComparison.OrdinalIgnoreCase);
      Assert.Equal("Rejected [remote location]", atAndSpace);

      // Bare credentials containing spaces and IPv6
      string bareSpaced = SyncStatusEvaluator.SanitizeStatusMessage(
          "Auth failed for alice:my pass@vault.example.test:22");
      Assert.DoesNotContain("my pass", bareSpaced, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("vault.example.test", bareSpaced, StringComparison.OrdinalIgnoreCase);
      Assert.Equal("Auth failed for [remote location]", bareSpaced);

      string bareIpv6 = SyncStatusEvaluator.SanitizeStatusMessage(
          "Auth failed for alice:p@ss word@[2001:db8::1]:22");
      Assert.DoesNotContain("2001:db8", bareIpv6, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("word", bareIpv6, StringComparison.OrdinalIgnoreCase);
      Assert.Equal("Auth failed for [remote location]", bareIpv6);

      // English contractions around an unquoted URL are preserved cleanly
      string contractions = SyncStatusEvaluator.SanitizeStatusMessage(
          "Can't reach sftp://host.example/db.kdbx; it's offline");
      Assert.Equal("Can't reach [remote location]; it's offline", contractions);

      // Colon-heavy benign string without '@' completes cleanly without false timeout/redaction
      string colonHeavy = string.Join(":", new string[40]);
      string colonSanitized = SyncStatusEvaluator.SanitizeStatusMessage("Codes " + colonHeavy + " ok");
      Assert.StartsWith("Codes ", colonSanitized, StringComparison.Ordinal);
      Assert.DoesNotContain("[remote location]", colonSanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void ClassifyError_WalksAggregateExceptionInnerExceptions()
    {
      var agg = new AggregateException(
          new InvalidOperationException("generic wrapper"),
          new Exception("Permission denied (publickey)"));
      Assert.Equal(SyncErrorKind.SignInRefused, SyncStatusEvaluator.ClassifyError(agg));

      var aggMissing = new AggregateException(
          new InvalidOperationException("outer"),
          new Exception("SFTP error 2: No such file or directory"));
      Assert.Equal(SyncErrorKind.ServerFileMissing, SyncStatusEvaluator.ClassifyError(aggMissing));
    }

    [Fact]
    public void SyncDiffEngine_ComputesSingleDirectionAndMergedSummariesWithDesktopParity()
    {
      DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(1700001000L);
      var before = new SyncDiffSnapshot(new Dictionary<string, SyncDiffItemSnapshot>(StringComparer.OrdinalIgnoreCase)
      {
        ["e1"] = new SyncDiffItemSnapshot("e1", false, "Bank", 100, 100, false, "root"),
        ["e2"] = new SyncDiffItemSnapshot("e2", false, "Email", 100, 100, false, "root"),
        ["e3"] = new SyncDiffItemSnapshot("e3", false, "Old Service", 100, 100, false, "root"),
        ["e4"] = new SyncDiffItemSnapshot("e4", false, "Shared Conflict", 100, 100, false, "root")
      });

      var remote = new SyncDiffSnapshot(new Dictionary<string, SyncDiffItemSnapshot>(StringComparer.OrdinalIgnoreCase)
      {
        ["e1"] = new SyncDiffItemSnapshot("e1", false, "Bank", 200, 100, false, "root"),
        ["e2"] = new SyncDiffItemSnapshot("e2", false, "Email", 100, 100, false, "root"),
        ["e3"] = new SyncDiffItemSnapshot("e3", false, "Old Service", 100, 200, isRecycled: true, "bin"),
        ["e4"] = new SyncDiffItemSnapshot("e4", false, "Shared Conflict", 200, 100, false, "root"),
        ["e5"] = new SyncDiffItemSnapshot("e5", false, "New From Desktop", 200, 200, false, "root")
      });

      var local = new SyncDiffSnapshot(new Dictionary<string, SyncDiffItemSnapshot>(StringComparer.OrdinalIgnoreCase)
      {
        ["e1"] = new SyncDiffItemSnapshot("e1", false, "Bank", 100, 100, false, "root"),
        ["e2"] = new SyncDiffItemSnapshot("e2", false, "Email", 210, 100, false, "root"),
        ["e3"] = new SyncDiffItemSnapshot("e3", false, "Old Service", 100, 100, false, "root"),
        ["e4"] = new SyncDiffItemSnapshot("e4", false, "Shared Conflict", 210, 100, false, "root"),
        ["e6"] = new SyncDiffItemSnapshot("e6", false, "Added On Phone", 210, 210, false, "root")
      });

      var merged = new SyncDiffSnapshot(new Dictionary<string, SyncDiffItemSnapshot>(StringComparer.OrdinalIgnoreCase)
      {
        ["e1"] = new SyncDiffItemSnapshot("e1", false, "Bank", 200, 100, false, "root"),
        ["e2"] = new SyncDiffItemSnapshot("e2", false, "Email", 210, 100, false, "root"),
        ["e3"] = new SyncDiffItemSnapshot("e3", false, "Old Service", 100, 200, isRecycled: true, "bin"),
        ["e4"] = new SyncDiffItemSnapshot("e4", false, "Shared Conflict", 220, 100, false, "root"),
        ["e5"] = new SyncDiffItemSnapshot("e5", false, "New From Desktop", 200, 200, false, "root"),
        ["e6"] = new SyncDiffItemSnapshot("e6", false, "Added On Phone", 210, 210, false, "root")
      });

      SyncChangeSummary pullOnly = SyncDiffEngine.ComputeSingleDirection(before, remote, SyncChangeDirection.Received, now);
      Assert.True(pullOnly.HasChanges);
      Assert.Equal(1, pullOnly.AddedCount);
      Assert.Equal(2, pullOnly.ChangedCount);
      Assert.Equal(1, pullOnly.DeletedCount);
      Assert.Equal("Last sync changes \u00B7 1 added, 2 changed, 1 deleted", pullOnly.FormatHeader());
      Assert.Contains(pullOnly.Items, i => i.SafeLabel == "New From Desktop" && i.Action == SyncChangeAction.Added);
      Assert.Contains(pullOnly.Items, i => i.SafeLabel == "Old Service" && i.Action == SyncChangeAction.Deleted);
      Assert.Contains(pullOnly.Items, i => i.SafeLabel == "Bank" && i.Action == SyncChangeAction.Changed);

      SyncChangeSummary twoWay = SyncDiffEngine.ComputeMerged(local, remote, merged, now);
      Assert.True(twoWay.HasChanges);
      Assert.Equal(2, twoWay.AddedCount);
      Assert.Equal(3, twoWay.ChangedCount);
      Assert.Equal(1, twoWay.DeletedCount);
      Assert.Contains(twoWay.Items, i => i.SafeLabel == "Shared Conflict" && i.Direction == SyncChangeDirection.Both);
      Assert.Contains(twoWay.Items, i => i.SafeLabel == "Added On Phone" && i.Direction == SyncChangeDirection.Sent);
      Assert.Contains(twoWay.Items, i => i.SafeLabel == "New From Desktop" && i.Direction == SyncChangeDirection.Received);
    }

    [Fact]
    public void SyncChangeSummary_TruncatesLongTitlesAndCapsListAtEightItems()
    {
      DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(1700001000L);
      var items = new List<SyncChangeItem>();
      for (int i = 0; i < 11; i++)
      {
        string rawTitle = i == 0
            ? "Very Long Entry Title \u202E" + new string('A', 80) + "\nline2"
            : $"Item {i}";
        items.Add(new SyncChangeItem($"id-{i}", SyncChangeAction.Added, SyncChangeDirection.Received, isGroup: false, safeLabel: rawTitle));
      }

      var summary = new SyncChangeSummary(now, items);
      IReadOnlyList<string> lines = summary.FormatLines();

      Assert.Equal(9, lines.Count); // 8 items + overflow line
      Assert.Equal("\u2026 and 3 more", lines[8]);
      Assert.DoesNotContain('\u202E', lines[0]);
      Assert.DoesNotContain('\n', lines[0]);
      Assert.EndsWith("\u2026", lines[0]);
    }

    [Fact]
    public void SanitizeStatusMessage_RedactsApostrophesInQuotedAndUnquotedUrlsAndSingleLabelBareHosts()
    {
      // RFC 3986 apostrophe in single-quoted URL path
      string bobPath = SyncStatusEvaluator.SanitizeStatusMessage(
          "Cannot read 'https://user:pw@cloud.example/dav/Bob's Vault/db.kdbx': 403");
      Assert.Equal("Cannot read '[remote location]': 403", bobPath);
      Assert.DoesNotContain("Bob", bobPath, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("db.kdbx", bobPath, StringComparison.OrdinalIgnoreCase);

      // RFC 3986 apostrophe in single-quoted query token
      string queryApostrophe = SyncStatusEvaluator.SanitizeStatusMessage(
          "Error 'https://host.example/db.kdbx?token=a'b'");
      Assert.Equal("Error '[remote location]'", queryApostrophe);
      Assert.DoesNotContain("token", queryApostrophe, StringComparison.OrdinalIgnoreCase);

      // Single-quoted URL with inner single-quoted word in password
      string quotedInnerPass = SyncStatusEvaluator.SanitizeStatusMessage(
          "Error: 'sftp://alice:my 'pass' word@vault.example.test/db.kdbx'");
      Assert.Equal("Error: '[remote location]'", quotedInnerPass);
      Assert.DoesNotContain("pass", quotedInnerPass, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("word", quotedInnerPass, StringComparison.OrdinalIgnoreCase);

      // Unquoted URL containing apostrophe in folder name
      string unquotedApostrophe = SyncStatusEvaluator.SanitizeStatusMessage(
          "Cannot read https://user:pw@cloud.example/dav/Bob's Vault/db.kdbx: 403");
      Assert.Equal("Cannot read [remote location]: 403", unquotedApostrophe);

      // Separate quoted non-URL prose after a quoted URL stays intact
      string separateQuotes = SyncStatusEvaluator.SanitizeStatusMessage(
          "Cannot read 'https://a.example/db' with 'other info'");
      Assert.Equal("Cannot read '[remote location]' with 'other info'", separateQuotes);

      // Two quoted URLs in the same message are redacted independently
      string twoQuotedUrls = SyncStatusEvaluator.SanitizeStatusMessage(
          "Failed 'https://a.example/db' and 'https://b.example/db'");
      Assert.Equal("Failed '[remote location]' and '[remote location]'", twoQuotedUrls);

      // Bare credentials for single-label hosts (with password colon and/or /path)
      string bareNas = SyncStatusEvaluator.SanitizeStatusMessage(
          "Auth failed for alice:s3cr3t@nas/vault.kdbx");
      Assert.Equal("Auth failed for [remote location]", bareNas);

      string bareLocalhost = SyncStatusEvaluator.SanitizeStatusMessage(
          "Auth failed for alice:s3cr3t@localhost");
      Assert.Equal("Auth failed for [remote location]", bareLocalhost);

      string bareUserPath = SyncStatusEvaluator.SanitizeStatusMessage(
          "Auth failed for alice@nas/vault.kdbx");
      Assert.Equal("Auth failed for [remote location]", bareUserPath);

      // Bare credentials containing apostrophe or inner single quotes in password
      string bareApostrophe = SyncStatusEvaluator.SanitizeStatusMessage(
          "Auth failed: alice:o'brien@vault.example.test");
      Assert.Equal("Auth failed: [remote location]", bareApostrophe);

      string bareInnerQuotes = SyncStatusEvaluator.SanitizeStatusMessage(
          "Auth failed: alice:my 'pass' word@vault.example.test");
      Assert.Equal("Auth failed: [remote location]", bareInnerQuotes);

      // Plain prose single-label token without colon/dot/port/path is not false-positived
      string plainProse = SyncStatusEvaluator.SanitizeStatusMessage("Contact foo@bar");
      Assert.Equal("Contact foo@bar", plainProse);
    }

    [Fact]
    public void SanitizeStatusMessage_HandlesPathologicalAtBracketAndSpacedAtInputsInLinearTime()
    {
      string repeatedAtBracket = string.Concat(System.Linq.Enumerable.Repeat("@[", 20_000));
      string repeatedAtBracketA = string.Concat(System.Linq.Enumerable.Repeat("@[a", 20_000)) + "]";
      string repeatedSpacedAtHost = string.Concat(System.Linq.Enumerable.Repeat(" @a.b", 20_000));

      var sw = System.Diagnostics.Stopwatch.StartNew();
      string r1 = SyncStatusEvaluator.SanitizeStatusMessage(repeatedAtBracket);
      string r2 = SyncStatusEvaluator.SanitizeStatusMessage(repeatedAtBracketA);
      string r3 = SyncStatusEvaluator.SanitizeStatusMessage(repeatedSpacedAtHost);
      sw.Stop();

      Assert.True(sw.ElapsedMilliseconds < 2_000, $"Expected linear-time redaction, took {sw.ElapsedMilliseconds} ms.");
      Assert.True(r1.Length <= SyncStatusEvaluator.MaxStatusMessageRunes + 2);
      Assert.True(r2.Length <= SyncStatusEvaluator.MaxStatusMessageRunes + 2);
      Assert.True(r3.Length <= SyncStatusEvaluator.MaxStatusMessageRunes + 2);
    }

    [Fact]
    public void SyncDiffEngine_SuppressesEntryTitlesWhenEitherSideEnablesProtectTitle()
    {
      DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(1700002000L);
      // Remote has ProtectTitle = false (plaintext title present), local has ProtectTitle = true and deletes the entry.
      var remoteSnap = new SyncDiffSnapshot(
          new Dictionary<string, SyncDiffItemSnapshot>(StringComparer.OrdinalIgnoreCase)
          {
            ["e1"] = new SyncDiffItemSnapshot("e1", isGroup: false, safeTitle: "Top Secret Account", 100, 100, false, "root"),
            ["g1"] = new SyncDiffItemSnapshot("g1", isGroup: true, safeTitle: "Finance", 100, 100, false, "root")
          },
          protectTitle: false);

      var localProtectedEmpty = new SyncDiffSnapshot(
          new Dictionary<string, SyncDiffItemSnapshot>(StringComparer.OrdinalIgnoreCase)
          {
            ["g1"] = new SyncDiffItemSnapshot("g1", isGroup: true, safeTitle: "Finance", 100, 100, false, "root")
          },
          protectTitle: true);

      SyncChangeSummary single = SyncDiffEngine.ComputeSingleDirection(remoteSnap, localProtectedEmpty, SyncChangeDirection.Sent, now);
      Assert.Equal(1, single.DeletedCount);
      Assert.DoesNotContain(single.Items, i => i.SafeLabel.Contains("Top Secret", StringComparison.OrdinalIgnoreCase));
      Assert.Equal("(Untitled entry)", single.Items[0].SafeLabel);

      SyncChangeSummary merged = SyncDiffEngine.ComputeMerged(localProtectedEmpty, remoteSnap, localProtectedEmpty, now);
      Assert.Equal(1, merged.DeletedCount);
      Assert.DoesNotContain(merged.Items, i => i.SafeLabel.Contains("Top Secret", StringComparison.OrdinalIgnoreCase));
      Assert.Equal("(Untitled entry)", merged.Items[0].SafeLabel);
    }

    [Fact]
    public void SanitizeStatusMessage_RedactsNestedQueryUrlsAndConsecutiveDelimitedUrlsWithoutSpaces()
    {
      // Nested URL inside query string (unquoted) must redact host, path, and query token completely
      string nestedUnquoted = SyncStatusEvaluator.SanitizeStatusMessage(
          "Failed https://cloud.example/dav/db.kdbx?token=SECRET&redirect=https://other.example/cb");
      Assert.Equal("Failed [remote location]", nestedUnquoted);
      Assert.DoesNotContain("cloud.example", nestedUnquoted, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("SECRET", nestedUnquoted, StringComparison.Ordinal);
      Assert.DoesNotContain("other.example", nestedUnquoted, StringComparison.OrdinalIgnoreCase);

      // Nested URL inside single-quoted URL
      string nestedQuoted = SyncStatusEvaluator.SanitizeStatusMessage(
          "Failed 'https://cloud.example/dav/db.kdbx?token=SECRET&redirect=https://other.example/cb'");
      Assert.Equal("Failed '[remote location]'", nestedQuoted);
      Assert.DoesNotContain("cloud.example", nestedQuoted, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("SECRET", nestedQuoted, StringComparison.Ordinal);

      // Comma-, semicolon-, and parenthesis-separated URLs without whitespace
      string commaSep = SyncStatusEvaluator.SanitizeStatusMessage(
          "Error file:///data/user/0/io.github.wmdanor.keepasswm/MyVault/db.kdbx,sftp://other.example/db.kdbx");
      Assert.Equal("Error [remote location],[remote location]", commaSep);

      string semiSep = SyncStatusEvaluator.SanitizeStatusMessage(
          "Error https://a.example/db.kdbx;https://b.example/db.kdbx");
      Assert.Equal("Error [remote location];[remote location]", semiSep);

      string parenSep = SyncStatusEvaluator.SanitizeStatusMessage(
          "Error https://a.example/db.kdbx(https://b.example/db.kdbx)");
      Assert.Equal("Error [remote location]([remote location])", parenSep);

      // Comma-separated single-quoted URLs without whitespace
      string commaQuoted = SyncStatusEvaluator.SanitizeStatusMessage(
          "Failed 'https://a.example/db','https://b.example/db'");
      Assert.Equal("Failed '[remote location]','[remote location]'", commaQuoted);

      // Token containing false-prefix extension before real .kdbx extension
      string multiExt = SyncStatusEvaluator.SanitizeStatusMessage(
          "Missing sftp://u@nas/My Folder foo.kdbxa.kdbx");
      Assert.Equal("Missing [remote location]", multiExt);

      // Oversized input (>64K) is bounded early and still redacts leading URLs cleanly
      string huge = "Error sftp://u:p@secret.example/v.kdbx " + new string('z', 200_000);
      string hugeSanitized = SyncStatusEvaluator.SanitizeStatusMessage(huge);
      Assert.DoesNotContain("secret.example", hugeSanitized, StringComparison.OrdinalIgnoreCase);
      Assert.StartsWith("Error [remote location] ", hugeSanitized, StringComparison.Ordinal);
      Assert.True(hugeSanitized.Length <= SyncStatusEvaluator.MaxStatusMessageRunes + 2);
    }

    [Fact]
    public void SanitizeStatusMessage_RedactsUnquotedUrlsWithApostropheBeforeDelimitersAndQuotedBareCreds()
    {
      // Unquoted URL with apostrophe followed by space in folder path and query token
      string usersVault = SyncStatusEvaluator.SanitizeStatusMessage(
          "Error https://user:pw@cloud.example/dav/Users' Vault/db.kdbx?token=SECRET");
      Assert.Equal("Error [remote location]", usersVault);
      Assert.DoesNotContain("Vault", usersVault, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("SECRET", usersVault, StringComparison.Ordinal);

      // Unquoted URL with apostrophe followed by semicolon/comma/question/paren in query string
      string querySemi = SyncStatusEvaluator.SanitizeStatusMessage(
          "Error https://cloud.example/db.kdbx?token=a';secret=TOPSECRET");
      Assert.Equal("Error [remote location]", querySemi);
      Assert.DoesNotContain("TOPSECRET", querySemi, StringComparison.Ordinal);

      // Unquoted URL with apostrophe followed by space inside password
      string passApostrophe = SyncStatusEvaluator.SanitizeStatusMessage(
          "Connect failed: sftp://alice:my secret' word@vault.example/db.kdbx");
      Assert.Equal("Connect failed: [remote location]", passApostrophe);
      Assert.DoesNotContain("secret", passApostrophe, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("word", passApostrophe, StringComparison.OrdinalIgnoreCase);

      // Single-quoted bare credentials preserve enclosing quotes while redacting apostrophe passwords/paths
      string quotedBare = SyncStatusEvaluator.SanitizeStatusMessage(
          "Auth failed for 'alice:o'brien@vault.example.test/Users' Vault/db.kdbx': 401");
      Assert.Equal("Auth failed for '[remote location]': 401", quotedBare);
      Assert.DoesNotContain("brien", quotedBare, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("Vault", quotedBare, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SanitizeStatusMessage_RedactsNestedQuotedParenthesizedAndBracedQueryUrlsWithoutLeakingSecrets()
    {
      string[] cases =
      {
        "Error https://cloud.example/dav/db.kdbx?redirect='https://other.example/cb';token=SECRET",
        "Error https://cloud.example/dav/db.kdbx?redirect='https://other.example/cb',token=SECRET",
        "Error https://cloud.example/dav/db.kdbx?redirect='https://other.example/cb'?token=SECRET",
        "Error https://cloud.example/dav/db.kdbx?redirect=\"https://other.example/cb\"&token=SECRET",
        "Error https://cloud.example/dav/db.kdbx?next=(https://other.example/cb)&token=SECRET",
        "Error https://cloud.example/dav/db.kdbx?next={https://other.example/cb}&token=SECRET"
      };

      foreach (string raw in cases)
      {
        string sanitized = SyncStatusEvaluator.SanitizeStatusMessage(raw);
        Assert.Equal("Error [remote location]", sanitized);
        Assert.DoesNotContain("SECRET", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("cloud.example", sanitized, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("other.example", sanitized, StringComparison.OrdinalIgnoreCase);
      }

      string bareNested = SyncStatusEvaluator.SanitizeStatusMessage(
          "Auth failed for alice:pw@host.example/db.kdbx?next='https://other.example/cb';token=SECRET");
      Assert.Equal("Auth failed for [remote location]", bareNested);
      Assert.DoesNotContain("SECRET", bareNested, StringComparison.Ordinal);

      // Narrowed ServerFileMissing does not misclassify SSH key or host errors
      Assert.Equal(SyncErrorKind.SignInRefused, SyncStatusEvaluator.ClassifyError(null, "SSH key does not exist"));
      Assert.Equal(SyncErrorKind.Other, SyncStatusEvaluator.ClassifyError(null, "Host does not exist"));
      Assert.Equal(SyncErrorKind.ServerFileMissing, SyncStatusEvaluator.ClassifyError(null, "Remote file does not exist"));
    }

    [Fact]
    public void SanitizeStatusMessage_HandlesRepeatedDelimitedUrlsAndBareCredentialsInLinearTime()
    {
      string repeatedQuoteUrl = string.Concat(System.Linq.Enumerable.Repeat("a://\"_", 10_000));
      string repeatedBareCreds = string.Concat(System.Linq.Enumerable.Repeat("a:b@c.d ", 8_000));
      string repeatedQuotedBare = string.Concat(System.Linq.Enumerable.Repeat("'a:b@c.d' ", 8_000));
      string repeatedUnclosedQuoteBare = string.Concat(System.Linq.Enumerable.Repeat("'a@b.c\" ", 8_000));
      string repeatedUnclosedQuoteParen = string.Concat(System.Linq.Enumerable.Repeat("'a@b.c) ", 8_000)) + " 'https://x.example/db'";

      var sw = System.Diagnostics.Stopwatch.StartNew();
      string r1 = SyncStatusEvaluator.SanitizeStatusMessage(repeatedQuoteUrl);
      string r2 = SyncStatusEvaluator.SanitizeStatusMessage(repeatedBareCreds);
      string r3 = SyncStatusEvaluator.SanitizeStatusMessage(repeatedQuotedBare);
      string r4 = SyncStatusEvaluator.SanitizeStatusMessage(repeatedUnclosedQuoteBare);
      string r5 = SyncStatusEvaluator.SanitizeStatusMessage(repeatedUnclosedQuoteParen);
      sw.Stop();

      Assert.True(sw.ElapsedMilliseconds < 2_000, $"Expected linear-time redaction, took {sw.ElapsedMilliseconds} ms.");
      Assert.True(r1.Length <= SyncStatusEvaluator.MaxStatusMessageRunes + 2);
      Assert.True(r2.Length <= SyncStatusEvaluator.MaxStatusMessageRunes + 2);
      Assert.True(r3.Length <= SyncStatusEvaluator.MaxStatusMessageRunes + 2);
      Assert.True(r4.Length <= SyncStatusEvaluator.MaxStatusMessageRunes + 2);
      Assert.True(r5.Length <= SyncStatusEvaluator.MaxStatusMessageRunes + 2);
      Assert.Equal(SyncErrorKind.SignInRefused, SyncStatusEvaluator.ClassifyError(null, "SSH key: no such file or directory"));
    }

    [Theory]
    [InlineData(DetailedSyncStatus.Synced, TopBarSyncIndicatorKind.Synced, true)]
    [InlineData(DetailedSyncStatus.NeverSynced, TopBarSyncIndicatorKind.Hidden, false)]
    [InlineData(DetailedSyncStatus.Syncing, TopBarSyncIndicatorKind.Syncing, true)]
    [InlineData(DetailedSyncStatus.LocalChanged, TopBarSyncIndicatorKind.Pending, true)]
    [InlineData(DetailedSyncStatus.ServerChanged, TopBarSyncIndicatorKind.Pending, true)]
    [InlineData(DetailedSyncStatus.BothChanged, TopBarSyncIndicatorKind.Pending, true)]
    [InlineData(DetailedSyncStatus.ServerUnreachable, TopBarSyncIndicatorKind.Offline, true)]
    [InlineData(DetailedSyncStatus.ServerFileMissing, TopBarSyncIndicatorKind.Error, true)]
    [InlineData(DetailedSyncStatus.SignInRefused, TopBarSyncIndicatorKind.Error, true)]
    [InlineData(DetailedSyncStatus.SaveFailed, TopBarSyncIndicatorKind.Error, true)]
    [InlineData(DetailedSyncStatus.SaveChangesLost, TopBarSyncIndicatorKind.Error, true)]
    [InlineData(DetailedSyncStatus.Error, TopBarSyncIndicatorKind.Error, true)]
    public void TopBarSyncIndicator_HidesNeverSyncedAndSurfacesSyncedActiveOrAttentionStates(
        DetailedSyncStatus status,
        TopBarSyncIndicatorKind expectedKind,
        bool expectedVisible)
    {
      Assert.Equal(expectedKind, SyncStatusEvaluator.GetTopBarIndicatorKind(status));
      Assert.Equal(expectedVisible, SyncStatusEvaluator.ShouldShowTopBarSyncIndicator(status));
    }

    [Fact]
    public void TopBarSyncIndicator_CoversAllDetailedSyncStatusValuesAndUnknownFallback()
    {
      foreach (DetailedSyncStatus status in Enum.GetValues<DetailedSyncStatus>())
      {
        TopBarSyncIndicatorKind kind = SyncStatusEvaluator.GetTopBarIndicatorKind(status);
        bool shouldShow = SyncStatusEvaluator.ShouldShowTopBarSyncIndicator(status);
        Assert.Equal(kind != TopBarSyncIndicatorKind.Hidden, shouldShow);

        if (status == DetailedSyncStatus.NeverSynced)
        {
          Assert.Equal(TopBarSyncIndicatorKind.Hidden, kind);
        }
        else if (status == DetailedSyncStatus.Synced)
        {
          Assert.Equal(TopBarSyncIndicatorKind.Synced, kind);
        }
        else
        {
          Assert.NotEqual(TopBarSyncIndicatorKind.Hidden, kind);
        }
      }

      // Unknown out-of-range enum values stay hidden
      Assert.Equal(TopBarSyncIndicatorKind.Hidden, SyncStatusEvaluator.GetTopBarIndicatorKind((DetailedSyncStatus)999));
      Assert.False(SyncStatusEvaluator.ShouldShowTopBarSyncIndicator((DetailedSyncStatus)999));
    }

    [Theory]
    [InlineData("com.jcraft.jsch.JSchException: channel is not opened.")]
    [InlineData("Channel is broken")]
    [InlineData("failed to send channel request")]
    [InlineData("socket is not established")]
    [InlineData("Failed to open SSH exec sync streams.")]
    [InlineData("Unexpected end of stream")]
    public void ClassifyError_TreatsJschChannelDropsAndStreamFailuresAsServerUnreachable(string message)
    {
      Assert.Equal(SyncErrorKind.ServerUnreachable, SyncStatusEvaluator.ClassifyError(null, message));
    }
  }
}
