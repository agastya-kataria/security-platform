# PhishGuard

A local campaign management and awareness reporting application. Start it with
`make demo` from the repository root, then open <http://localhost:5002>.
The lab inbox is <http://localhost:8025>.

1. Create a draft with a template and selected fictional participants.
2. Review or edit the draft, then launch it to the lab inbox.
3. Open the delivered message in Mailpit and follow its exercise or reporting link.
4. The landing page offers a simulated submission button; no password field exists.
5. Review unique interactions and delivery failures. Retry failed deliveries if needed.
6. Complete the campaign to freeze an automatically generated awareness report.

Reports are also downloadable while a campaign is active. Open pixels may be
blocked or prefetched, so a missing open is not inferred from a click. Completed
campaigns return 410 for expired tracking links.

`make seed` adds 12 fictional participants at `example.test` and three templates.
It is idempotent and preserves existing campaigns. It does not invent sent/opened/
clicked interactions. Data and a generated session key live under
`artifacts/phishguard`, outside Git. The baseline SQLite file is not used.

Delivery is restricted to Mailpit (`localhost`, `127.0.0.1`, or the Compose service).
This release has local operator pages with CSRF protection, not hosted multi-user
authentication. Keep its loopback port bindings. A delivery left in `sending`
indicates an uncertain SMTP outcome after interruption; inspect the inbox rather
than retrying it automatically.
