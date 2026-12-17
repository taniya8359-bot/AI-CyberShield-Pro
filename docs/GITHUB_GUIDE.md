# Exporting and Maintaining AI CyberShield on GitHubr
## Option 1: Export Directly from Google AI Studiox

1. Click the **GitHub** integration button in Google AI Studio (or the inline GitHub action button in chat).
2. Authorize your GitHub account and choose an organization or personal namespace.
3. Create a new repository (recommended: **Private** while configuring secrets) and push the workspace files.

## Option 2: Push via Local Git CLI

If you downloaded the project archive locally:

```bash
# Verify .env files are ignored before staging
git status

git init
git add .
git commit -m "feat: initial AI CyberShield workbench"
git branch -M main
git remote add origin https://github.com/<your-username>/ai-cybershield.git
git push -u origin main
```

## Repository Hygiene Checklist

- **Never commit `.env`**: `.gitignore` already excludes `.env*` while keeping `!.env.example`.
- **Enable Secret Scanning**: In GitHub **Settings > Code security and analysis**, enable **Secret scanning** and **Push protection**.
- **CI Workflow**: `.github/workflows/ci.yml` automatically verifies TypeScript types (`npm run lint`), builds the Vite bundle (`npm run build`), and checks that no `.env` files were committed.
