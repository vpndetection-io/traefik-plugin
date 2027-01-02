# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=traefik-plugin) VPNDetection Traefik Plugin

[![release](https://img.shields.io/github/v/release/vpndetection-io/traefik-plugin)](CHANGELOG.md)
[![license](https://img.shields.io/github/license/vpndetection-io/traefik-plugin)](LICENSE)

Turn VPN, Tor and proxy visitors away at Traefik, on the routers you choose, and leave the rest of the site open to them. Or let everyone in, and tell the app behind Traefik what each visitor came through.

It asks the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=traefik-plugin) API about each new visitor. It can also [read our databases from your own disk](#from-files-on-your-own-disk), and then no visitor's address leaves the server.

## Getting Started

Say you host the Git server of an open-source project. Anybody may read the code, and anybody may sign up. Most weekends that's one person making thirty accounts for casino links, each from another VPN address. People on a VPN should still get at the code. They can do without the sign-up form.

1. [Sign up](https://app.vpndetection.io/auth/signup?utm_source=readme&utm_medium=referral&utm_campaign=traefik-plugin) and copy your key from the console. It's free, without a card, and enough to recognize VPNs, Tor and privacy relays.
2. Add the plugin to Traefik's static configuration. Then restart Traefik with the key in its environment, as `VPNDETECTION_API_KEY`:

```yaml
experimental:
  plugins:
    vpndetection:
      moduleName: github.com/vpndetection-io/traefik-plugin
      version: v1.0.10
```

3. In a file of the dynamic configuration, give the sign-up form a router of its own:

```yaml
http:
  routers:
    git:
      rule: Host(`git.example.com`)
      service: git
    git-sign-up:
      rule: Host(`git.example.com`) && PathPrefix(`/user/sign_up`)
      service: git
      middlewares:
        - no-vpn

  middlewares:
    no-vpn:
      plugin:
        vpndetection:
          apiKey: '{{ env "VPNDETECTION_API_KEY" }}'
          block:
            - vpn
            - tor

  services:
    git:
      loadBalancer:
        servers:
          - url: http://forgejo:3000
```

4. Open the form with a VPN on:

> This site doesn't accept connections through a VPN. Turn it off and reload the page.

Anything that isn't a browser gets the same `403` as JSON. Each refusal is a line in Traefik's output:

```json
{"ip":"185.65.134.1","path":"/user/sign_up","signals":["vpn"],"vpndetection":"block"}
```

Traefik tries the longest rule first, so the form's router needs no priority. If people can also sign up with a GitHub account, that path needs the middleware too. The plugin runs on Traefik 2.11 and 3.

### In Docker labels

A list is one label, with commas. Compose takes the key from the `.env` file beside it:

```yaml
labels:
  - traefik.http.routers.git.rule=Host(`git.example.com`)
  - traefik.http.routers.git-sign-up.rule=Host(`git.example.com`) && PathPrefix(`/user/sign_up`)
  - traefik.http.routers.git-sign-up.middlewares=no-vpn
  - traefik.http.middlewares.no-vpn.plugin.vpndetection.apiKey=${VPNDETECTION_API_KEY}
  - traefik.http.middlewares.no-vpn.plugin.vpndetection.block=vpn,tor
```

### On Kubernetes

The key can stay in a Secret, here `api-key` in the Secret `vpndetection`:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: no-vpn
spec:
  plugin:
    vpndetection:
      apiKey: urn:k8s:secret:vpndetection:api-key
      block:
        - vpn
        - tor
```

## Make sure it sees the visitor

With a load balancer or a CDN in front of Traefik, every request comes from that proxy's address. A private one is never looked up, so nobody is refused. A public one is looked up in place of your visitor. Name the proxy's ranges in the middleware:

```yaml
          trustedProxies:
            - 10.0.0.0/8
```

The visitor is then the last address in `X-Forwarded-For` that isn't one of those. A request that names nobody there, such as a CDN's own health check, isn't checked. With a second proxy between the CDN and Traefik, the CDN's address is in the header and the health check is checked too, so put its path in `allowPaths`. Traefik keeps that header only from the proxies it trusts itself, so name the same ranges in the entry point's `forwardedHeaders.trustedIPs`. Never name a range that isn't your proxy's, since anyone in it can claim any address. [Other proxies and CDNs](https://docs.vpndetection.io/get-started/visitor-address?utm_source=readme&utm_medium=referral&utm_campaign=traefik-plugin) have their own ranges.

## Let them in, and ask for more

Some of your contributors are on a VPN all day. An app of your own can ask those for an email code instead of losing them. Leave `block` out, or set `action` to `log`, and every request reaches the app with the answer in its headers. In Go:

```go
func whatToDo(visitor http.Header) string {
	switch {
	case visitor.Get("X-VPNDetection-Error") != "":
		return "allow" // no answer came
	case visitor.Get("X-VPNDetection-Relay") == "1":
		return "allow" // iCloud Private Relay: an iPhone, most often
	case visitor.Get("X-VPNDetection-Tor") == "1":
		return "refuse"
	case visitor.Get("X-VPNDetection-VPN") == "1":
		return "ask" // for a code sent by email
	}
	return "allow"
}
```

The middleware throws away whatever a visitor sends under these names. A router without it passes a forged one on, so an app that reads them needs the middleware on every router that leads to it.

## Read the visitor

A header is there when its answer is known and missing when it isn't. A missing `X-VPNDetection-Hosting` means that nobody looked, never that the visitor is at home.

| Header | Example | What it says |
| --- | --- | --- |
| `X-VPNDetection-VPN` | `1` | `1` for a VPN, `0` for none |
| `X-VPNDetection-VPN-Provider` | `mullvad` | which VPN service, if that's known |
| `X-VPNDetection-Tor` | `0` | `1` for a Tor node |
| `X-VPNDetection-Proxy` | `0` | `1` for a public, residential, mobile, datacenter or ISP proxy |
| `X-VPNDetection-Relay` | `0` | `1` for iCloud Private Relay or a company gateway |
| `X-VPNDetection-Hosting` | `1` | `1` for a server at a hosting or cloud provider |
| `X-VPNDetection-Matched` | `vpn,hosting` | which signals of `block` the visitor met, when `action` is `log` |
| `X-VPNDetection-Error` | `quota_exceeded` | why no answer came |

## Signals

What `block` can name, what it takes from your key, and which of our databases answers it on your own disk:

| Signal | Who it refuses | Your key | Database |
| --- | --- | --- | --- |
| `vpn` | people on a VPN, a company's or their own included | any | VPN IP |
| `tor` | Tor users | any | Tor IP |
| `relay` | iPhone and Mac users with iCloud Private Relay, and staff behind a company gateway | any | Relay IP |
| `hosting` | servers and the scripts that run on them, webhooks included | a paid plan | Hosting IP |
| `pubproxy` | users of the open proxies anyone can find in a list | a paid plan that includes it | Public Proxy IP |
| `resproxy` | whoever rents a home connection as a proxy, and the household it belongs to | a paid plan that includes it | Residential Proxy IP |
| `mobproxy` | the same on a phone network, where one address holds a crowd | a paid plan that includes it | Mobile Proxy IP |
| `dcproxy` | users of proxies that run in datacenters | a paid plan that includes it | Datacenter Proxy IP |
| `ispproxy` | users of proxies on an internet provider's addresses | a paid plan that includes it | ISP Proxy IP |
| `smtp` | addresses that run a mail server | a paid plan that includes it | none |

A signal that nothing answers never matches, and Traefik's output says so once an hour. The [pricing page](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=traefik-plugin) lists what each plan answers.

- **Someone on a privacy relay is judged by `relay` alone.** Many of its addresses are also on hosting networks, in proxy pools or in VPN IP, and those signals would refuse [iPhone users](https://docs.vpndetection.io/guides/relays?utm_source=readme&utm_medium=referral&utm_campaign=traefik-plugin) by the thousand. Turn `relay` on if you want them refused too.
- **A crawler whose operator vouches for its address is never refused**, if your plan answers that or Bot IP is in the folder. Otherwise put the ranges that Google and Bing publish in `allowIps` before you name `hosting`, or your pages drop out of search.

## Settings

| Setting | At first | What it's for |
| --- | --- | --- |
| `apiKey` | | your key; use this or `databases` |
| `databases` | | a folder with our MMDB files, read in place of the API |
| `block` | | the signals to refuse, from the table above |
| `action` | `block` | `log` lets everyone in and only names what matched, a good first week |
| `trustedProxies` | | addresses and ranges of the proxies in front of Traefik |
| `allowIps` | | addresses and ranges to leave alone, such as your office; they're never looked up |
| `allowPaths` | | path prefixes to leave alone, such as `/webhooks/` |
| `blockMessage` | | your own sentence for the page a refused visitor reads |
| `failClosed` | `false` | `true` refuses everybody while no answer comes, unless `action` is `log` |
| `forward` | `true` | whether the app gets the headers |
| `timeoutMs` | `2500` | how long a lookup may hold up a request |
| `cacheTtl` | `3600` | how many seconds an answer is kept |
| `cacheSize` | `10000` | how many addresses' answers are kept |

If a request carries `X-Original-URL`, `X-Rewrite-URL`, `X-Script-Name`, `SCRIPT_NAME` or `PATH_INFO`, your server may serve a different page. In that case `allowPaths` doesn't skip the check. An address in `allowIps` still goes through. That holds whoever set the header, so list this middleware before one of yours that adds it.

If a setting is wrong, Traefik doesn't load the middleware and answers every router that names it with a `404`. Its log says which setting.

## From files on your own disk

Any account can download Tor IP and Relay IP, and use them for free. VPN IP and the rest take [a license](https://vpndetection.io/contact?purpose=licensing&utm_source=readme&utm_medium=referral&utm_campaign=traefik-plugin). Turn on **Download databases** in your key's permissions, and fetch the files into a folder that Traefik can read:

```bash
mkdir -p databases
for id in tor_ip_v1 relay_ip_v1; do
  curl -fsSL -o "databases/$id.mmdb.tmp" -H "Authorization: Bearer $VPNDETECTION_API_KEY" \
    "https://api.vpndetection.io/api/v1/database/download?id=$id&format=mmdb" &&
    mv "databases/$id.mmdb.tmp" "databases/$id.mmdb"
done
```

Then name the folder where the key was. In Docker, mount it into Traefik's container first, here as `/databases`:

```yaml
http:
  middlewares:
    no-tor:
      plugin:
        vpndetection:
          databases: /databases
          block:
            - tor
```

The files are rebuilt daily, so run the script from cron. A new one is in use within a minute, with no restart. Its name doesn't matter, because each file says itself which database it is. The proxy databases come in [windows of 1 to 90 days](https://docs.vpndetection.io/database?utm_source=readme&utm_medium=referral&utm_campaign=traefik-plugin), and for the person who is here now, 1 day is the one to take.

Keep Relay IP in the folder with any other file. Without it, `hosting` and the proxy signals refuse iPhone users too.

## When no answer comes

People get in unchecked, with the reason in `X-VPNDetection-Error`:

- `network`: nothing came within `timeoutMs`. After three failures in a row the plugin stops asking for half a minute, so an outage slows a few visitors down and not everyone.
- `quota_exceeded`: your [quota](https://docs.vpndetection.io/api/rate-limits?utm_source=readme&utm_medium=referral&utm_campaign=traefik-plugin#past-your-quota) is used up.
- `unauthorized`: the key isn't one we know.
- `database`: a file that was in the folder is gone, or was written over where it lay. The other files still answer, but without Relay IP or Bot IP nobody is refused for `hosting` or a proxy.

An address is looked up once an hour, however many routers it visits and however often Traefik's configuration changes. A restart forgets the answers.

## What leaves your server

With `apiKey`, the visitor's IP address and your key go to `https://api.vpndetection.io`. Private addresses and the ones you allow never do. With `databases`, nothing leaves.

## Working on the plugin

`make test` runs the tests, `make yaegi` runs them again in the interpreter that Traefik runs plugins with, and `make e2e` runs the plugin in five Traefiks, in Docker. `testdata/` holds a few rows of each database, which `scripts/testdata.sh` writes.

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=traefik-plugin)

## License

This project is licensed under the [MIT License](LICENSE).
