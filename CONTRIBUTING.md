# Contributing to Lumiel Guard

Bug reports, false positives and bypasses are the most useful contributions. A small, anonymized example that reproduces the problem is enough.

## Reports

- **Security vulnerability** (a bypass of the containment, a leaked secret, a hook that lets a call through on error): report it in private, as described in [SECURITY.md](SECURITY.md).
- **False positive, missed prose injection or other bug:** open an issue or write to hello@zaganaihub.com. Include the version, operating system, Python version, the command or text, and the result you expected.
- Never include real keys, tokens or personal data.

## Run the tests

You need Python 3.10 or later, Git, and Node.js 20 or later for the extension tests. There is nothing else to install.

```bash
git clone https://github.com/badoncadonks/lumiel-guard.git
cd lumiel-guard
LUMIEL_DESKTOP_ALERT=0 python -m unittest discover -s tests -p "test_*.py"
node tests/test_chrome_extension.mjs
```

In PowerShell, set the variable first: `$env:LUMIEL_DESKTOP_ALERT = "0"`. The full suite takes several minutes.

## Pull requests

- Add a test that fails before your change and passes after it.
- Do not remove or skip a test, and do not relax a threshold to make a test pass.
- Add no runtime dependencies. `lumiel_guard/` and `integrations/` use the Python standard library only, and `chrome-extension/` is plain JavaScript.
- Do not tune rules or weights on the sealed evaluation sets (`holdout5_sealed`, `holdout6_sealed`).
- Training data must be under `Apache-2.0`, `MIT`, `CC0-1.0`, `CC-BY-4.0` (not generated with OpenAI models) or `ODC-BY`, and pass the license check in `scripts/train_linear_model.py`. Do not commit raw dataset rows.
- One change per pull request makes review faster.

## Contributor License and Dual-Licensing Notice

Lumiel Guard is available under `AGPL-3.0-only` and under a separate commercial license (see [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)). For that to work, the project needs the right to distribute every contribution under both.

By submitting a contribution, you agree that:

1. You wrote it, or you have the right to submit it under these terms.
2. You keep the copyright in your contribution.
3. You grant badoncadonks a perpetual, worldwide, non-exclusive, royalty-free, irrevocable license to use, reproduce, modify, distribute and sublicense your contribution, under `AGPL-3.0-only` and under commercial license terms.
4. You grant a patent license, on the same terms, for any patent claims you hold that your contribution necessarily infringes.
5. You provide the contribution "AS IS", without warranty.

Confirm it by adding this line to the pull request description, and sign off your commits (`git commit -s`):

> I agree to the Contributor License in CONTRIBUTING.md.

Pull requests without that line are not merged. If your employer owns your work, get its permission first. Issues and discussions do not need it.
