# Keys and passwords

Secure first. No key, password, token or wallet secret is ever in this repo, its history, its logs or its command lines.

## Where keys live
- **Bitwarden** holds every key. On a server or in CI, keys come from environment variables or the platform's secret store (GitHub Actions secrets, Cloudflare secrets), never from a tracked file.
- **Code** reads keys only from environment variables. Never type a key into code, tests, docs or config.
- **`env.example`** (or `.env.example`) lists the names of the keys, with empty values. Never real values.
- **Logs and error messages** never print a key, a full request URL with a key in it, or a provider's raw error text. Print only whether a key is set.
- **Commands** never take a key as an argument. Pass keys in a file or the environment.

## The blocks
- `.githooks/pre-commit` refuses `.env` files, key files and key-shaped text. Turn it on once per clone: `git config core.hooksPath .githooks`
- GitHub runs `Key scan` (gitleaks over all history, plus a check for key files) on every push and pull request.
- A false alarm goes in `.gitleaksignore`, by its fingerprint, with a comment saying why it is safe.

## If a key leaks
1. Revoke it at the provider first. Deleting the commit is not enough: the key is already copied.
2. Make a new key and put it in Bitwarden.
3. Then clean the repo.
