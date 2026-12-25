# PlugProof WP Security Audit

Reviews the source code of a WordPress plugin for security flaws and writes a report developers can fix from. For plugin developers, agencies and site owners.

## What it checks

- Permission checks on AJAX actions, REST routes, forms and other entry points
- Nonces and CSRF, SQL injection, XSS
- File uploads, file access, code execution and object injection
- Server-side requests, redirects, exposed secrets and weak tokens
- Multisite: whether one site's admin can affect users on other sites
- Security promises in the readme that can be bypassed
- Bundled libraries and signs of a possible backdoor

Each finding gets a severity, the file and line, who could exploit it, and a suggested fix. Findings are labelled Confirmed, Likely or Hardening.

## How to use it

Give Claude the plugin as a zip or folder, then try:

1. "Audit this WordPress plugin for security problems."
2. "Is this plugin safe to release on WordPress.org? Give me a verdict."
3. "Check only the AJAX and REST endpoints in this plugin for missing permission checks."

## What it runs, sends and fetches

- The plugin contains instructions only. It has no server, hooks or bundled programs, and its author collects no data.
- The instructions ask Claude to save and run a short, read-only shell script of `grep` and `find` commands on the plugin being audited.
- They tell Claude not to run the audited plugin's code or install its dependencies.
- If web access is available, Claude may look up known vulnerabilities in bundled libraries by name and version.
- Code is changed only when you ask for fixes.

## Limits

This is a source-code review, not a guarantee of security or a replacement for a professional penetration test. Audit only code you own or are authorised to review.

## Privacy

See [PRIVACY.md](PRIVACY.md).

## Support

Open an issue in this GitHub repository.

This is an independent project, not affiliated with or endorsed by the WordPress Foundation or Anthropic.

## License

MIT
