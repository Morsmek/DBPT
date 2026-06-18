# Build CTPA.exe in the cloud with GitHub Actions

This repo includes a workflow (`.github/workflows/build-windows.yml`) that builds
a Windows `CTPA.exe` on GitHub's Windows runners — so you get a ready-to-run exe
without building anything locally.

## What the workflow does

- **On every push to `main`** → builds `CTPA.exe`, smoke-tests that it boots and
  serves the UI, and uploads it as a downloadable **artifact** (kept ~90 days).
- **On a version tag** (e.g. `v1.0`) → also publishes a **GitHub Release** with
  `CTPA.exe` attached (a permanent download link you can share).
- **Manual run** → a "Run workflow" button in the Actions tab.

## One-time setup (this folder is not a git repo yet)

1. **Create an empty repo on GitHub** (github.com → New repository). Don't add a
   README/.gitignore there — this folder already has them. Copy its URL, e.g.
   `https://github.com/<you>/ctpa.git`.

2. **In a terminal, from this folder**, run:

   ```bash
   git init
   git branch -M main
   git add .
   git commit -m "CTPA v3.0 + Windows build workflow"
   git remote add origin https://github.com/<you>/ctpa.git
   git push -u origin main
   ```

3. **Watch it build:** open your repo on GitHub → **Actions** tab → the
   "Build Windows EXE" run. When it finishes (~2–3 min), open the run and
   download **CTPA-windows** from the *Artifacts* section. Unzip → `CTPA.exe`.

## Getting a permanent download link (release)

```bash
git tag v1.0
git push origin v1.0
```

This triggers the workflow again and, because it's a tag, attaches `CTPA.exe`
to a new Release at `https://github.com/<you>/ctpa/releases`.

## Notes

- `dist/` and `build/` are git-ignored — the exe is produced by CI, not committed.
- The smoke test pins the server to port 8765 via the `CTPA_PORT` env var.
- No secrets are needed for the build. If you later add GUS/Shodan keys, set them
  as **repository secrets** and reference them in the workflow — never commit keys.
