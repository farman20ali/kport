# Windows Code Signing & Smart App Control Guide

When Windows 11 **Smart App Control** (`VerifiedAndReputablePolicyState = 1`) is enabled, unsigned executables downloaded from the internet (via **WinGet**, **Chocolatey**, or a browser) are checked against Microsoft Defender's cloud **Intelligent Security Graph (ISG)**. If an unsigned `.exe` has not yet built cloud reputation (`DefenderTrust = -16777216`), Smart App Control blocks it (`0xc0e90002`), causing WinGet to fail with `0x8007029c : An assertion failure has occurred`.

`kport`'s Windows NSIS installer ([installer.nsi](../packaging/windows/installer.nsi)) has been hardened to remove PowerShell child-process execution, add complete PE `VersionInfo`, use LZMA solid compression, and match WinGet/Chocolatey metadata. To eliminate Smart App Control and SmartScreen blocks across every release, use one or both of the options below.

---

## Option 1: Free Open-Source Code Signing (SignPath.io)

[SignPath Foundation](https://signpath.org/) provides free Authenticode code signing for eligible open-source GitHub repositories:

1. Apply for a free open-source organization on [signpath.org](https://signpath.org/) linked to `farman20ali/kport`.
2. Configure a SignPath project & artifact configuration to sign:
   - `dist/win/kport.exe`
   - `dist/win/kport-*-setup.exe`
3. Integrate the `signpath/github-action-submit-signing-request` step into [build-packages.yml](../.github/workflows/build-packages.yml) (triggered on version tags `v*`).

Signed binaries pass Windows Smart App Control immediately on release day.

---

## Option 2: CI PFX Certificate Secrets (Azure Trusted Signing / OV / EV Cert)

[build-packages.yml](../.github/workflows/build-packages.yml) already supports automatic `signtool.exe` signing of both `kport.exe` and `kport-*-setup.exe` when these two GitHub Actions repository secrets are configured:

- `WINDOWS_CERT_PFX_B64`: Base64-encoded `.pfx` code-signing certificate
- `WINDOWS_CERT_PASSWORD`: Password protecting the `.pfx` file

If these secrets are not set, CI skips signing cleanly and builds unsigned release installers as before.

---

## Option 3: Microsoft Security Intelligence Reputation Submission (Unsigned Releases)

For any unsigned release already published on GitHub Releases (e.g., `kport-setup.exe` and `kport.exe`):

1. Open the Microsoft Security Intelligence submission portal:  
   https://www.microsoft.com/en-us/wdsi/filesubmission
2. Sign in and select **Software developer**.
3. Upload `kport-<version>-setup.exe` (and `kport.exe`), select **Microsoft Defender SmartScreen** / **Incorrectly detected or blocked**, and link to `https://github.com/farman20ali/kport`.
4. Once Microsoft's analyst/cloud pipeline clears the file hash in ISG, Smart App Control and SmartScreen allow `winget install AlienHub.kport` and `choco install kport` without a certificate error.
