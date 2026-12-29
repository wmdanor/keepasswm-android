// This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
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

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using Android.Content;
using Android.Content.PM;
using Android.Preferences;
using keepass2android;
using keepass2android.services.Kp2aCredentialProvider;
using Kp2aAutofillParser;

namespace keepass2android.services.AutofillBase
{
  internal class Kp2aDigitalAssetLinksDataSource : IKp2aDigitalAssetLinksDataSource
  {
    private const string Autofilltrustedapps = "AutoFillTrustedApps";
    private const string Autofilltrustedlinks = "AutoFillTrustedLinks";
    private readonly Context _ctx;

    public Kp2aDigitalAssetLinksDataSource(Context ctx)
    {
      _ctx = ctx;
    }

    public bool IsTrustedBrowser(string packageName)
    {
      string certFingerprint = GetInstalledSigningCertFingerprint(_ctx, packageName);
      return IsTrustedBrowser(packageName, certFingerprint);
    }

    private bool IsTrustedBrowser(string packageName, string certFingerprint)
    {
      if (string.IsNullOrWhiteSpace(packageName) || string.IsNullOrWhiteSpace(certFingerprint))
        return false;

      var allowedApps = PrivilegedAppsAllowlist.GetBundledApps(_ctx)
        .Concat(PrivilegedAppsAllowlist.GetCustomApps(_ctx))
        .Select(app => (app.PackageName, (IEnumerable<string>)app.Fingerprints));
      return AutofillTrustPinHelper.IsCertificatePinnedAllowed(packageName, certFingerprint, allowedApps);
    }

    public bool IsTrustedApp(string packageName)
    {
      string certFingerprint = GetInstalledSigningCertFingerprint(_ctx, packageName);
      return IsTrustedApp(packageName, certFingerprint);
    }

    private bool IsTrustedApp(string packageName, string certFingerprint)
    {
      if (string.IsNullOrWhiteSpace(packageName) || string.IsNullOrWhiteSpace(certFingerprint))
        return false;
      if (IsTrustedBrowser(packageName, certFingerprint))
        return true;

      var prefs = PreferenceManager.GetDefaultSharedPreferences(_ctx);
      var trustedApps = prefs.GetStringSet(Autofilltrustedapps, new List<string>());
      return AutofillTrustPinHelper.IsPinnedAppTrusted(trustedApps, packageName, certFingerprint);
    }

    public bool IsTrustedLink(string domain, string targetPackage)
    {
      if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrWhiteSpace(targetPackage))
        return false;

      string certFingerprint = GetInstalledSigningCertFingerprint(_ctx, targetPackage);
      if (string.IsNullOrWhiteSpace(certFingerprint))
        return false;

      // We can fill everything into certificate-verified trusted apps (browsers)
      if (IsTrustedApp(targetPackage, certFingerprint))
        return true;

      // See if the user explicitly allowed filling credentials for domain into this certificate-pinned package
      var prefs = PreferenceManager.GetDefaultSharedPreferences(_ctx);
      var trustedLinks = prefs.GetStringSet(Autofilltrustedlinks, new List<string>());
      return AutofillTrustPinHelper.IsPinnedLinkTrusted(trustedLinks, domain, targetPackage, certFingerprint);
    }

    public bool IsEnabled()
    {
      return !PreferenceManager.GetDefaultSharedPreferences(_ctx).GetBoolean(_ctx.GetString(Resource.String.NoDalVerification_key), false);
    }

    public void RememberAsTrustedApp(string packageName)
    {
      string certFingerprint = GetInstalledSigningCertFingerprint(_ctx, packageName);
      string pinnedKey = AutofillTrustPinHelper.BuildPinnedAppKey(packageName, certFingerprint);
      if (pinnedKey == null)
      {
        Kp2aLog.Log($"Autofill DAL: refused to remember unverified app '{packageName}' without a single signing certificate.");
        return;
      }

      var prefs = PreferenceManager.GetDefaultSharedPreferences(_ctx);
      var trustedApps = prefs.GetStringSet(Autofilltrustedapps, new List<string>()).ToHashSet();
      trustedApps.Add(pinnedKey);
      prefs.Edit().PutStringSet(Autofilltrustedapps, trustedApps).Commit();
    }

    public void RememberTrustedLink(string domain, string package)
    {
      string certFingerprint = GetInstalledSigningCertFingerprint(_ctx, package);
      string pinnedLink = AutofillTrustPinHelper.BuildPinnedLinkKey(domain, package, certFingerprint);
      if (pinnedLink == null)
      {
        Kp2aLog.Log($"Autofill DAL: refused to remember unverified link for '{package}' without a single signing certificate.");
        return;
      }

      var prefs = PreferenceManager.GetDefaultSharedPreferences(_ctx);
      var trustedLinks = prefs.GetStringSet(Autofilltrustedlinks, new List<string>()).ToHashSet();
      trustedLinks.Add(pinnedLink);
      prefs.Edit().PutStringSet(Autofilltrustedlinks, trustedLinks).Commit();
    }

    internal static string GetInstalledSigningCertFingerprint(Context ctx, string packageName)
    {
      if (ctx == null || string.IsNullOrWhiteSpace(packageName))
        return null;

      try
      {
        var pm = ctx.PackageManager;
        if (pm == null)
          return null;

        if (OperatingSystem.IsAndroidVersionAtLeast(28))
        {
          var packageInfo = pm.GetPackageInfo(packageName, PackageInfoFlags.SigningCertificates);
          var signingInfo = packageInfo?.SigningInfo;
          // Reject multi-signer APKs and do not fall back to deprecated v1 Signatures on API 28+.
          if (signingInfo == null || signingInfo.HasMultipleSigners)
            return null;

          var signers = signingInfo.GetApkContentsSigners();
          if (signers == null || signers.Length != 1)
            return null;

          byte[] certBytes = signers[0]?.ToByteArray();
          if (certBytes == null || certBytes.Length == 0)
            return null;

          return AutofillTrustPinHelper.FormatCertFingerprint(SHA256.HashData(certBytes));
        }

#pragma warning disable CS0618, CA1422 // PackageInfoFlags.Signatures is only used on API < 28
        var legacyInfo = pm.GetPackageInfo(packageName, PackageInfoFlags.Signatures);
        var legacySignatures = legacyInfo?.Signatures;
#pragma warning restore CS0618, CA1422
        if (legacySignatures == null || legacySignatures.Count != 1)
          return null;

        byte[] legacyBytes = legacySignatures[0]?.ToByteArray();
        if (legacyBytes == null || legacyBytes.Length == 0)
          return null;

        return AutofillTrustPinHelper.FormatCertFingerprint(SHA256.HashData(legacyBytes));
      }
      catch (Exception e)
      {
        Kp2aLog.Log($"Autofill DAL: failed to resolve signing certificate for {packageName}: {e.Message}");
        return null;
      }
    }
  }
}
