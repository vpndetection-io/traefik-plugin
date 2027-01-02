# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff.

## 1.0.10 - 2027-01-02

### Fixes

- Check visitors who ask for `/assets../admin` when `allowPaths` names `/assets`. A service that maps the path to a folder can open the one above it. A folder name further down that ends in two dots counts too, and so do more ways to end a path early, such as `/files/.%00x`. ([`8f4f82c`](https://github.com/vpndetection-io/traefik-plugin/commit/8f4f82cb853cacc30da05cc6f31c192305bca944)) ([`3f4baac`](https://github.com/vpndetection-io/traefik-plugin/commit/3f4baaccc2ba1edb7298d0c84adb8ee1a2076984))

## 1.0.9 - 2027-01-01

### Fixes

- Check visitors on a path in `allowPaths` when the request carries `X-Script-Name`, `SCRIPT_NAME` or `PATH_INFO`, which can send your service to another page. More ways to write a path that leaves an allowed folder are checked too. ([`227b800`](https://github.com/vpndetection-io/traefik-plugin/commit/227b8002931da69647cf57ba708fd5e591f13854)) ([`2f2795c`](https://github.com/vpndetection-io/traefik-plugin/commit/2f2795cc3bdc0914cb8048754053ba47a95f5675))

## 1.0.8 - 2026-12-31

### Fixes

- Check visitors even on a path in `allowPaths` when `X-Original-URL` or `X-Rewrite-URL` can send them to another page. The check also covers more ways to write a path that can leave the allowed folder ([`50d8218`](https://github.com/vpndetection-io/traefik-plugin/commit/50d821815a42e89c92277463591fcc219453001b)). ([`43db07a`](https://github.com/vpndetection-io/traefik-plugin/commit/43db07a4fb80d550b1563b44f965c30c4feb2e7a))

## 1.0.7 - 2026-12-31

### Fixes

- Look up one more spelling of a path that can step out of `allowPaths`, such as `/health/%E9.%E9.%FFadmin`. It was let through with no lookup, though some servers read the parent folder in it. A file name whose initials are written in KOI8-R can be looked up now too ([`dc20571`](https://github.com/vpndetection-io/traefik-plugin/commit/dc20571cd3d280029eb94823a3424de23678721e))

## 1.0.6 - 2026-12-30

### Fixes

- Look up three more spellings of a path that can step out of `allowPaths`, such as `/health/.%80.%E9admin`. They were let through with no lookup, though some servers read the parent folder in them ([`9f9997d`](https://github.com/vpndetection-io/traefik-plugin/commit/9f9997d7696c9341aa9fdef23607422348efba42), [`a21e4f7`](https://github.com/vpndetection-io/traefik-plugin/commit/a21e4f71f4327360994ffdf796b03e30c7f07950))
- Leave names of emoji written as `%ud83d%ude00` alone under `allowPaths`. One such as `😀.😀.😀x.pdf` was looked up, and its visitor could be refused ([`9f9997d`](https://github.com/vpndetection-io/traefik-plugin/commit/9f9997d7696c9341aa9fdef23607422348efba42), [`a21e4f7`](https://github.com/vpndetection-io/traefik-plugin/commit/a21e4f71f4327360994ffdf796b03e30c7f07950))

## 1.0.5 - 2026-12-30

### Fixes

- Read any path under `allowPaths` in milliseconds. One request with a crafted path, which Traefik takes up to a megabyte long, could keep it busy ([`8d01498`](https://github.com/vpndetection-io/traefik-plugin/commit/8d014987c9e18299404edc689490addfcd2ec614), [`81b3b8b`](https://github.com/vpndetection-io/traefik-plugin/commit/81b3b8bc752bf01e8b96aaef5c4b3b0f40416f57), [`c51840e`](https://github.com/vpndetection-io/traefik-plugin/commit/c51840e450a78278b69f768290315c08859bb02f))
- Look up more paths that can step out of `allowPaths`, such as `/health/..%E9admin`. They were let through with no lookup, though some servers read `/admin` or its parent folder in them ([`8d01498`](https://github.com/vpndetection-io/traefik-plugin/commit/8d014987c9e18299404edc689490addfcd2ec614), [`81b3b8b`](https://github.com/vpndetection-io/traefik-plugin/commit/81b3b8bc752bf01e8b96aaef5c4b3b0f40416f57), [`c51840e`](https://github.com/vpndetection-io/traefik-plugin/commit/c51840e450a78278b69f768290315c08859bb02f))
- Leave more ordinary names alone under `allowPaths`. One such as `. notes.txt` or `5¥. Sale.pdf` was looked up, and its visitor could be refused ([`8d01498`](https://github.com/vpndetection-io/traefik-plugin/commit/8d014987c9e18299404edc689490addfcd2ec614), [`81b3b8b`](https://github.com/vpndetection-io/traefik-plugin/commit/81b3b8bc752bf01e8b96aaef5c4b3b0f40416f57), [`c51840e`](https://github.com/vpndetection-io/traefik-plugin/commit/c51840e450a78278b69f768290315c08859bb02f))

## 1.0.4 - 2026-12-29

### Fixes

- Check more paths that can step out of `allowPaths`, such as `/webhooks/..%ff/admin` or one with an invisible character between its dots. They were let through with no lookup, though some servers read `/admin` in them ([`6b6df2c`](https://github.com/vpndetection-io/traefik-plugin/commit/6b6df2cf3b7a3dc611fc0eac5df5d025130f7a7b)) ([`39ba9f3`](https://github.com/vpndetection-io/traefik-plugin/commit/39ba9f306d054bf6814cfc672b524005b15fff5a)) ([`7dd937c`](https://github.com/vpndetection-io/traefik-plugin/commit/7dd937ccb5c616cd6087d02a08d67d22de04fa74))

## 1.0.3 - 2026-12-28

### Fixes

- Check a path under an `allowPaths` prefix that spells a dot or a slash with a look-alike, such as `/webhooks/%e2%80%a5/admin` or one with full-width dots: it was let through with no lookup, though some servers read `/admin` in it ([`0bbbe8e`](https://github.com/vpndetection-io/traefik-plugin/commit/0bbbe8e216f6d8023b0b616fd07502cf68bc32f8)), ([`8a1063d`](https://github.com/vpndetection-io/traefik-plugin/commit/8a1063dca513135841c2927fc90c377ccfb7f5b7))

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
