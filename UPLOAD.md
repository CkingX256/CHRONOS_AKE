# Publishing this folder on GitHub

Create an empty GitHub repository without adding a README, license, or `.gitignore`, because those files are already included here.

From this folder, run:

```bash
git init
git add .
git commit -m "Initial CHRONOS-AKE artifact release"
git branch -M main
git remote add origin https://github.com/OWNER/REPOSITORY.git
git push -u origin main
```

Before pushing, replace `OWNER/REPOSITORY` with the intended GitHub location. The folder contains no file near GitHub's 100 MiB per-file limit; Git LFS is not required for this source release.

After publication:

1. verify that the `lightweight-checks` workflow passes;
2. add the repository URL and paper DOI to `CITATION.cff` when available;
3. publish the full raw artifact separately and retain the exact SHA-256 from `evidence/release_record.json`; and
4. create a signed or annotated `v1.0.0` tag for the reviewed release commit.
