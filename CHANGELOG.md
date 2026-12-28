# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff.

## 1.0.1 - 2026-12-28

### Fixes

- Check visitors who come from a trusted proxy's own network, such as a Cloudflare Worker behind Cloudflare: they were let in with no lookup ([`ffe6d73`](https://github.com/vpndetection-io/traefik-plugin/commit/ffe6d7304965fea80e35b482b23093f6374dd097)) ([`3b34ead`](https://github.com/vpndetection-io/traefik-plugin/commit/3b34ead26583914dae4065aa64695259aa6dc19f))
- Check a path that steps out of `allowPaths` behind a second encoding, a tab, a NUL or a space, such as `/webhooks/%252e%252e/admin`: it was let through with no lookup ([`ffe6d73`](https://github.com/vpndetection-io/traefik-plugin/commit/ffe6d7304965fea80e35b482b23093f6374dd097)) ([`3b34ead`](https://github.com/vpndetection-io/traefik-plugin/commit/3b34ead26583914dae4065aa64695259aa6dc19f))
- Go on answering when VPN IP Extended takes VPN IP's place in the folder, where every lookup failed until Traefik restarted ([`ffe6d73`](https://github.com/vpndetection-io/traefik-plugin/commit/ffe6d7304965fea80e35b482b23093f6374dd097))

## 1.0.0 - 2026-12-27

### Features

- Check each visitor at Traefik, by the API or from MMDB files, and refuse the ones on a VPN, Tor or whatever else you name, or tell the service behind it ([`2e2b019`](https://github.com/vpndetection-io/traefik-plugin/commit/2e2b019338d70ea760d3bd0a43a32945c4354e9f))
