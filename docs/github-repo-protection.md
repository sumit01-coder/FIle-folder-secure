# Protecting Public GitHub Repos (Encrypted Repo Mode)

GitHub does **not** allow disabling `git clone` on a **public** repository. If someone can view a public repo, they can clone it.

**SecureLocker Encrypted Repo Mode** protects public repositories so that **even when someone runs `git clone`, they cannot read any file, filename, `.env` secret, or commit diff** — they only receive an opaque `VLSVLT01` container (`vault.vlslock`) encrypted with `AES-256-GCM`, `Scrypt`, Windows `DPAPI`, and Google Authenticator 2FA.

## Quick Setup (CLI)

```powershell
# 1. Pair a vault identity for your repository (if you haven't already)
python -B -m secure_locker.cli init --target "D:\MyProject" --label "MyProject"

# 2. Install default-deny .gitignore + pre-commit/pre-push leak guard hooks
python -B -m secure_locker.cli git-protect init "D:\MyProject"

# 3. Audit for any already-committed plaintext files or prior history leaks
python -B -m secure_locker.cli git-protect audit "D:\MyProject"

# 4. Seal working tree into vault.vlslock (keeps .git/ outside so Git push works)
python -B -m secure_locker.cli git-protect lock "D:\MyProject"

# 5. Commit & push only encrypted artifacts
cd "D:\MyProject"
git add .gitignore LOCKED_README.txt vault.vlslock
git commit -m "chore: update encrypted vault"
git push origin main
```

## Working Locally Again

```powershell
python -B -m secure_locker.cli git-protect unlock "D:\MyProject"
```

After unlocking, `.git/` and `.gitignore` remain intact. The installed `pre-commit` and `pre-push` hooks automatically **block** accidentally committing or pushing any plaintext file before you run `git-protect lock` again.

## Desktop GUI (No CLI Required)

Open **Tools → Protect GitHub Repo (Encrypted Mode)...** to run the full workflow visually:
1. Pick your local Git folder (**Browse...**) and select your **Vault Identity**.
2. Click **Install Guardrails** to write the default-deny `.gitignore` and leak-guard hooks.
3. Enter your **Master Passphrase** and click **Lock Repo** to create `vault.vlslock` and `LOCKED_README.txt`.
4. Click **Commit Vault** (safely untrack plaintext files and commit only encrypted artifacts), then **Push to GitHub**.
5. To work locally again, enter your **Master Passphrase + 6-digit 2FA Code** and click **Unlock Repo**.

## Important Notes

- **Prior Plaintext History:** If plaintext files were committed *before* enabling Encrypted Repo Mode, `git-protect audit` lists them under `historical_plaintext`. Rewrite history with `git filter-repo` or push a fresh orphan branch before making the repo public.
- **Large Repos (>100 MB):** GitHub rejects individual files above `100 MB`. Use `git lfs track "*.vlslock"` or list heavy build caches (`node_modules/`, `dist/`) in `.lockerignore`.
- **Cloning on a New PC:** Clone the repo, open **Recovery** in SecureLocker, and restore access using your `SLK-REC-...` Emergency Recovery Key + Master Passphrase.
