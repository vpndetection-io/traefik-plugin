# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff.

## 1.0.2 - 2026-12-28

### Fixes

- Check a path that steps out of `allowPaths` with a dot or a slash spelled the way some older servers still read, such as `/webhooks/%c0%ae%c0%ae/admin`: it was let through with no lookup ([`d7e40e5`](https://github.com/vpndetection-io/traefik-plugin/commit/d7e40e57cf0f23b9f38c2e8d7b599d61bd38d716))
- Say in the log when a trusted proxy on a private address names no visitor. Nobody behind it was checked, and nothing said so ([`d7e40e5`](https://github.com/vpndetection-io/traefik-plugin/commit/d7e40e57cf0f23b9f38c2e8d7b599d61bd38d716)) ([`71787e9`](https://github.com/vpndetection-io/traefik-plugin/commit/71787e9872a97a860fd0ac473c66c51d50d85636))
- Let a file name with a dot between two spaces through `allowPaths` with no lookup ([`c5bd7f1`](https://github.com/vpndetection-io/traefik-plugin/commit/c5bd7f1fde81809a026a1c4c16cef3615b392378))

## 1.0.1 - 2026-12-28

### Fixes

- Check visitors who come from a trusted proxy's own network, such as a Cloudflare Worker behind Cloudflare: they were let in with no lookup ([`ffe6d73`](https://github.com/vpndetection-io/traefik-plugin/commit/ffe6d7304965fea80e35b482b23093f6374dd097)) ([`3b34ead`](https://github.com/vpndetection-io/traefik-plugin/commit/3b34ead26583914dae4065aa64695259aa6dc19f))
- Check a path that steps out of `allowPaths` behind a second encoding, a tab, a NUL or a space, such as `/webhooks/%252e%252e/admin`: it was let through with no lookup ([`ffe6d73`](https://github.com/vpndetection-io/traefik-plugin/commit/ffe6d7304965fea80e35b482b23093f6374dd097)) ([`3b34ead`](https://github.com/vpndetection-io/traefik-plugin/commit/3b34ead26583914dae4065aa64695259aa6dc19f))
- Go on answering when VPN IP Extended takes VPN IP's place in the folder, where every lookup failed until Traefik restarted ([`ffe6d73`](https://github.com/vpndetection-io/traefik-plugin/commit/ffe6d7304965fea80e35b482b23093f6374dd097))

## 1.0.0 - 2026-12-27

### Features

- Check each visitor at Traefik, by the API or from MMDB files, and refuse the ones on a VPN, Tor or whatever else you name, or tell the service behind it ([`2e2b019`](https://github.com/vpndetection-io/traefik-plugin/commit/2e2b019338d70ea760d3bd0a43a32945c4354e9f))
