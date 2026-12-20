# Security

Please report vulnerabilities privately through GitHub's "Report a vulnerability" button
(Security tab), not in a public issue.

Design notes for reviewers:
- The OPNsense API key lives only on the portal server and is never sent to browsers.
- Credentials are verified with a normal GUI login against OPNsense; the portal stores no passwords.
- A user can only download their own profile and see their own sessions.
- Login throttling is in memory (per client IP, single worker). Behind a reverse proxy it reads `X-Forwarded-For`,
  so never expose gunicorn directly to untrusted clients.
