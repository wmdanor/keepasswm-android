#nullable enable

using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class SecurityHardeningTests
  {
    [Fact]
    public void QuickUnlockBiometricVerifier_VerifiesSentinelAndMasterPasswordInConstantTime()
    {
      Assert.True(QuickUnlockBiometricVerifier.VerifyDecryptedPayload(false, "QuickUnlock", null));
      Assert.False(QuickUnlockBiometricVerifier.VerifyDecryptedPayload(false, "WrongSentinel", null));
      Assert.False(QuickUnlockBiometricVerifier.VerifyDecryptedPayload(false, "", null));
      Assert.False(QuickUnlockBiometricVerifier.VerifyDecryptedPayload(false, null, null));

      Assert.True(QuickUnlockBiometricVerifier.VerifyDecryptedPayload(true, "CorrectHorseBatteryStaple!", "CorrectHorseBatteryStaple!"));
      Assert.False(QuickUnlockBiometricVerifier.VerifyDecryptedPayload(true, "QuickUnlock", "CorrectHorseBatteryStaple!"));
      Assert.False(QuickUnlockBiometricVerifier.VerifyDecryptedPayload(true, "CorrectHorseBatteryStaple?", "CorrectHorseBatteryStaple!"));
      Assert.False(QuickUnlockBiometricVerifier.VerifyDecryptedPayload(true, null, "CorrectHorseBatteryStaple!"));
      // Keyfile-only database in FullUnlock mode has empty password string
      Assert.True(QuickUnlockBiometricVerifier.VerifyDecryptedPayload(true, "", ""));
    }

    [Fact]
    public void AppTaskSecurityPolicy_EnforcesAllowlistBoundsAndIpcTokenVerification()
    {
      Assert.True(AppTaskSecurityPolicy.IsAllowedAppTaskTypeName("SaveLoginTask"));
      Assert.True(AppTaskSecurityPolicy.IsAllowedAppTaskTypeName("SearchUrlTask"));
      Assert.True(AppTaskSecurityPolicy.IsAllowedAppTaskTypeName("NavigateToFolder"));
      Assert.False(AppTaskSecurityPolicy.IsAllowedAppTaskTypeName("PasswordActivity"));
      Assert.False(AppTaskSecurityPolicy.IsAllowedAppTaskTypeName("System.Diagnostics.Process"));
      Assert.False(AppTaskSecurityPolicy.IsAllowedAppTaskTypeName(""));
      Assert.False(AppTaskSecurityPolicy.IsAllowedAppTaskTypeName(null));

      Assert.Equal(0, AppTaskSecurityPolicy.ClampGroupCount(-10));
      Assert.Equal(0, AppTaskSecurityPolicy.ClampGroupCount(0));
      Assert.Equal(12, AppTaskSecurityPolicy.ClampGroupCount(12));
      Assert.Equal(AppTaskSecurityPolicy.MaxNavigationGroups, AppTaskSecurityPolicy.ClampGroupCount(int.MaxValue));

      string tokenA = AppTaskSecurityPolicy.GenerateIpcTokenHex();
      string tokenB = AppTaskSecurityPolicy.GenerateIpcTokenHex();
      Assert.Equal(64, tokenA.Length);
      Assert.NotEqual(tokenA, tokenB);
      Assert.True(AppTaskSecurityPolicy.IsValidTokenFormat(tokenA));
      Assert.True(AppTaskSecurityPolicy.VerifyIpcToken(tokenA, tokenA));
      Assert.False(AppTaskSecurityPolicy.VerifyIpcToken(tokenA, tokenB));
      Assert.False(AppTaskSecurityPolicy.VerifyIpcToken(tokenA, ""));
      Assert.False(AppTaskSecurityPolicy.VerifyIpcToken(tokenA, null));
      Assert.False(AppTaskSecurityPolicy.VerifyIpcToken(tokenA, "not-valid-hex"));

      Assert.True(AppTaskSecurityPolicy.IsInternalCallerPackage("io.github.wmdanor.keepasswm", "io.github.wmdanor.keepasswm"));
      Assert.False(AppTaskSecurityPolicy.IsInternalCallerPackage("com.attacker.app", "io.github.wmdanor.keepasswm"));
      Assert.False(AppTaskSecurityPolicy.IsInternalCallerPackage(null, "io.github.wmdanor.keepasswm"));
      Assert.False(AppTaskSecurityPolicy.IsInternalCallerPackage("", "io.github.wmdanor.keepasswm"));
    }

    [Fact]
    public void UriCredentialSanitizer_StripsEmbeddedPasswordsAndSensitiveQueryParams()
    {
      string rawSftp = "sftp://alice:SuperSecret123@nas.example.com:2222/vaults/db.kdbx?key=id_ed25519&phrase=KeyPass99&connectTimeout=15";
      string cleaned = UriCredentialSanitizer.StripCredentials(rawSftp);
      Assert.DoesNotContain("SuperSecret123", cleaned);
      Assert.DoesNotContain("KeyPass99", cleaned);
      Assert.DoesNotContain("phrase=", cleaned);
      Assert.Contains("alice@nas.example.com:2222/vaults/db.kdbx", cleaned);
      Assert.Contains("key=id_ed25519", cleaned);
      Assert.Contains("connectTimeout=15", cleaned);

      // Clean URIs and local/content paths are preserved unchanged
      string cleanSftp = "sftp://alice@nas.example.com/vaults/db.kdbx?key=vault%3Aauto";
      Assert.Equal(cleanSftp, UriCredentialSanitizer.StripCredentials(cleanSftp));
      Assert.Equal("/storage/emulated/0/vault.kdbx", UriCredentialSanitizer.StripCredentials("/storage/emulated/0/vault.kdbx"));
      Assert.Equal("content://com.android.externalstorage.documents/document/primary%3Avault.kdbx",
        UriCredentialSanitizer.StripCredentials("content://com.android.externalstorage.documents/document/primary%3Avault.kdbx"));

      // WebDAV / HTTPS credentials and token query params are stripped too
      string webdav = "https://bob:pw123@cloud.example.com/remote.php/dav/files/bob/db.kdbx?token=xyz&safe=1";
      string cleanDav = UriCredentialSanitizer.StripCredentials(webdav);
      Assert.DoesNotContain("pw123", cleanDav);
      Assert.DoesNotContain("xyz", cleanDav);
      Assert.Contains("bob@cloud.example.com", cleanDav);
      Assert.Contains("safe=1", cleanDav);

      // Fail-closed mode prevents leaking unparseable sftp:// and non-sftp:// URIs containing secrets
      string malformedSftp = "sftp://alice:secret@%3A%3A1:2222/vault.kdbx?phrase=topsecret";
      Assert.True(UriCredentialSanitizer.IsSftpUri(malformedSftp));
      string failedClosed = UriCredentialSanitizer.StripCredentials(malformedSftp, failClosedOnUnparseable: true);
      Assert.DoesNotContain("secret", failedClosed);
      Assert.DoesNotContain("topsecret", failedClosed);

      string malformedHttps = "https://bob:supersecret@bad[host/db.kdbx?token=xyz";
      string failedHttps = UriCredentialSanitizer.StripCredentials(malformedHttps, failClosedOnUnparseable: true);
      Assert.Equal("https://", failedHttps);
      Assert.DoesNotContain("supersecret", failedHttps);
      Assert.DoesNotContain("xyz", failedHttps);

      // Password-only edits yield identical normalized SFTP paths (L2: must not delete the updated recent entry)
      string legacyBeforeEdit = "sftp://alice:oldpass@nas.example.com:22/vaults/db.kdbx";
      string cleanAfterEdit = "sftp://alice@nas.example.com:22/vaults/db.kdbx";
      Assert.Equal(
          UriCredentialSanitizer.StripCredentials(legacyBeforeEdit),
          UriCredentialSanitizer.StripCredentials(cleanAfterEdit));
    }

    [Fact]
    public void PlanStoredPathMigrations_PreservesRowsWhoseMigrationFailsAndAllowsRetry()
    {
      var rows = new[]
      {
        new ModernSftpVaultKeyHelper.StoredPathRow { Id = 1, FileName = "sftp://alice:only-copy@nas.example.com/db1.kdbx", KeyFile = "" },
        new ModernSftpVaultKeyHelper.StoredPathRow { Id = 2, FileName = "sftp://bob:pw2@nas.example.com/db2.kdbx", KeyFile = "" },
      };

      // Simulate row 1 failing Keystore write (returned unchanged) while row 2 succeeds
      var actions = ModernSftpVaultKeyHelper.PlanStoredPathMigrations(
          rows,
          fn => fn.Contains("alice") ? fn : UriCredentialSanitizer.StripCredentials(fn),
          kf => (kf, null),
          out var changes);

      Assert.Single(actions);
      Assert.Equal(2, actions[0].Id);
      Assert.Equal("sftp://bob@nas.example.com/db2.kdbx", actions[0].NewFileName);
      Assert.Single(changes);
      Assert.Equal("sftp://bob:pw2@nas.example.com/db2.kdbx", changes[0].OldPath);
    }
  }
}
