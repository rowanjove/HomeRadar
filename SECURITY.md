# Security

Use HomeRadar on a trusted Linux host. Keep the HTTP listener on loopback and use SSH forwarding. Local users can read basic observations, including device and network details. The node CLI requires a management key for protected operations. Cookie-authenticated V2 writes also require a CSRF token.

Keep the key, logs, databases, router sessions, backups and integration configuration outside the checkout. Run as an unprivileged user. The example service disables privilege escalation. Review any helper installation and host policy independently.

Report suspected vulnerabilities through GitHub private vulnerability reporting if available. Otherwise open a minimal issue asking for a private contact channel. Omit reproduction details, real addresses, personal screenshots and credentials from public reports.
