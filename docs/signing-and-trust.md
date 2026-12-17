# Windows SmartScreen & SignPath Foundation OSS Code Signing Guide

Microsoft Defender SmartScreen displays *"Windows protected your PC — Don't run / Run anyway"* on any newly published `.exe` downloaded from the internet unless the binary carries a trusted **Authenticode Digital Signature** and accumulated Microsoft reputation.

SecureLocker's build pipeline is pre-wired for **Option A: SignPath Foundation (Free Code Signing for Open Source)** as well as **Microsoft WDSI** reputation submissions.

---

## Step 1 — Apply for Free SignPath Foundation Open-Source Signing

1. Visit **https://signpath.io/oss** and apply as a non-commercial MIT open-source project (`https://github.com/sumit01-coder/FIle-folder-secure`).
2. Once approved, SignPath provides your **Organization ID**, **Project Slug**, **Artifact Configuration Slug**, **Signing Policy Slug** (e.g. `release-signing`), and **API Token**.
3. Create an Artifact Configuration in SignPath covering `SecureLockerSetup-v*.exe` (and `SecureLocker.exe` if extracted separately).

---

## Step 2 — Configure GitHub Repository Variables & Secrets

In **GitHub Repository -> Settings -> Secrets and variables -> Actions**:

| Kind | Name | Value |
| :--- | :--- | :--- |
| **Secret** | `SIGNPATH_API_TOKEN` | Your SignPath CI User API token |
| **Variable** | `SIGNPATH_ORGANIZATION_ID` | Your SignPath Organization UUID |
| **Variable** | `SIGNPATH_PROJECT_SLUG` | Your SignPath project slug (e.g. `securelocker`) |
| **Variable** | `SIGNPATH_SIGNING_POLICY_SLUG` | Policy slug (e.g. `release-signing`) |
| **Variable** *(optional)* | `SIGNPATH_ARTIFACT_CONFIGURATION_SLUG` | Defaults to `default` if omitted |

Once set, `.github/workflows/release-desktop.yml` automatically switches from `publish-release` to `signpath-sign-and-release`, signs your Windows release installer via SignPath HSMs, verifies `(Get-AuthenticodeSignature ...).Status -eq 'Valid'`, regenerates `SHA256SUMS.txt` & `update-manifest.json` with `"authenticode_signed": true`, and publishes cleanly.

---

## Step 3 — Submit Releases to Microsoft WDSI (Speeds Up SmartScreen Trust)

After tagging a release:
1. Download `SecureLockerSetup-vX.Y.Z.exe` and verify its checksum against `SHA256SUMS.txt`.
2. Visit **https://www.microsoft.com/en-us/wdsi/filesubmission**.
3. Sign in, choose **Software developer**, upload `SecureLockerSetup-vX.Y.Z.exe`, and submit as *"Incorrectly detected / clean open-source installer"*.
4. Clearing WDSI accelerates SmartScreen reputation so Windows stops showing *"Run anyway / Don't run"*.

---

## Local Verification Commands for End Users

Users can verify integrity and digital signature status on Windows before running any downloaded installer:

```powershell
# Verify Authenticode digital signature (shows 'Valid' on SignPath-signed releases)
Get-AuthenticodeSignature "$env:USERPROFILE\Downloads\SecureLockerSetup-v1.0.9.exe"

# Verify exact SHA-256 digest against SHA256SUMS.txt
Get-FileHash "$env:USERPROFILE\Downloads\SecureLockerSetup-v1.0.9.exe" -Algorithm SHA256
```
