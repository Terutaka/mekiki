# Homebrew tap

The release workflow can publish a formula to a separate tap repository. The
`homebrew` job in `.github/workflows/release.yml` renders
`packaging/homebrew/mekiki.rb.tmpl` and pushes `Formula/mekiki.rb` on every
`v*` tag. The job is skipped until `HOMEBREW_TAP_REPO` is set.

The formula covers macOS on Apple Silicon and Linux on x86_64 and arm64.

## 1. Create the tap repository

Homebrew maps the tap `sahenjp/tap` to the repository `sahenjp/homebrew-tap`.
Create it as a public repository with an initial commit (a README is enough),
because the workflow cannot check out an empty repository.

```sh
gh repo create sahenjp/homebrew-tap --public --add-readme
```

To publish the current release without waiting for the next tag, render the
formula from that release and commit it to the tap:

```sh
version=X.Y.Z   # an existing release, without the leading "v"
gh release download "v$version" --repo sahenjp/mekiki --pattern SHA256SUMS.txt
gh repo clone sahenjp/homebrew-tap ../homebrew-tap
python3 scripts/render_homebrew_formula.py --version "$version" SHA256SUMS.txt \
  --output ../homebrew-tap/Formula/mekiki.rb
git -C ../homebrew-tap add Formula/mekiki.rb
git -C ../homebrew-tap commit -m "mekiki $version"
git -C ../homebrew-tap push
rm SHA256SUMS.txt
```

## 2. Configure automatic updates

1. Create a fine-grained personal access token limited to
   `sahenjp/homebrew-tap`, with **Contents: Read and write** permission.
2. In `sahenjp/mekiki`, open **Settings > Secrets and variables > Actions**.
3. Under **Variables**, add `HOMEBREW_TAP_REPO` with the value
   `sahenjp/homebrew-tap`.
4. Under **Secrets**, add `HOMEBREW_TAP_TOKEN` with the token.

The same settings from the command line (`gh secret set` prompts for the token):

```sh
gh variable set HOMEBREW_TAP_REPO --repo sahenjp/mekiki --body sahenjp/homebrew-tap
gh secret set HOMEBREW_TAP_TOKEN --repo sahenjp/mekiki
```

Renew the token before it expires, or the `homebrew` job fails at checkout.

## 3. Verify the installation

```sh
brew update
brew install sahenjp/tap/mekiki
mekiki --version
brew test sahenjp/tap/mekiki
```
