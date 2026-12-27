#!/bin/bash
# The plugin as Traefik interprets it, in Traefik's own images, by the API and from the MMDB files in testdata/, each
# version beside the others. A version ending in +v2 runs it with Traefik's second interpreter:
#   bash scripts/e2e.sh [<traefik version>[+v2]...]
set -euo pipefail

node="${NODE_IMAGE:-node:24-slim}"
versions=("$@")
[ "${#versions[@]}" -gt 0 ] || versions=(v3.8.2 v3.8.2+v2 v3.7.22 v2.11.66 v2.11.0)

here="$(cd "$(dirname "$0")/.." && pwd)"
network="vpndetection-traefik-$$"
work="$(mktemp -d)"
trap 'docker ps -aq --filter "network=$network" | xargs -r docker rm -f > /dev/null; docker network rm "$network" > /dev/null; rm -rf "$work"' EXIT
docker network create "$network" > /dev/null
subnet="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$network")"

cat > "$work/dynamic.yml" <<YAML
http:
  routers:
    plain: { rule: "Host(\`plain.test\`)", service: site }
    api: { rule: "Host(\`api.test\`)", service: site, middlewares: [api] }
    api-too: { rule: "Host(\`api-too.test\`)", service: site, middlewares: [api] }
    refuse: { rule: "Host(\`refuse.test\`)", service: site, middlewares: [refuse] }
    files: { rule: "Host(\`files.test\`)", service: site, middlewares: [files] }
    broken: { rule: "Host(\`broken.test\`)", service: site, middlewares: [broken] }
  services:
    site: { loadBalancer: { servers: [{ url: "http://stand-in:9002" }] } }
  middlewares:
    api: { plugin: { vpndetection: { apiKey: '{{ env "TEST_KEY" }}', baseUrl: "http://stand-in:9001", trustedProxies: ["$subnet"] } } }
    # Its lists as a Docker label writes them.
    refuse:
      plugin:
        vpndetection: { apiKey: test-key, baseUrl: "http://stand-in:9001", trustedProxies: "$subnet", block: "tor, vpn,hosting" }
    files:
      plugin:
        vpndetection: { databases: /databases, trustedProxies: ["$subnet"], block: [tor, vpn, hosting], action: log }
    broken: { plugin: { vpndetection: { apiKey: test-key, block: [proxies] } } }
YAML

run() {
    local asked="$1" version="${1%+v2}"
    local host="${asked//[.+]/-}" runtime=()
    [ "$asked" = "$version" ] || runtime=(--experimental.defaultRuntimeVersion=v2)
    docker run --rm --detach --name "$network-$host" --network "$network" --network-alias "$host" \
        -v "$here:/plugins-local/src/github.com/vpndetection-io/traefik-plugin:ro" -v "$here/testdata:/databases:ro" \
        -v "$work/dynamic.yml:/dynamic.yml:ro" -e TEST_KEY=test-key "traefik:$version" \
        --experimental.localPlugins.vpndetection.moduleName=github.com/vpndetection-io/traefik-plugin \
        --providers.file.filename=/dynamic.yml --entryPoints.web.address=:80 \
        --entryPoints.web.forwardedHeaders.trustedIPs="$subnet" --log.level=INFO "${runtime[@]}" > /dev/null
    docker run --rm --network "$network" -v "$here/scripts/visit.mjs:/visit.mjs:ro" "$node" node /visit.mjs "http://$host" || return 1
    grep -q 'block names \\*"proxies' <<< "$(docker logs "$network-$host" 2>&1)" || { echo "never said which setting is wrong"; return 1; }
}

docker run --rm --detach --network "$network" --network-alias stand-in -v "$here/scripts/stand-in.mjs:/stand-in.mjs:ro" \
    "$node" node /stand-in.mjs > /dev/null
declare -A runs
for asked in "${versions[@]}" ; do
    run "$asked" > "$work/$asked.log" 2>&1 &
    runs[$asked]=$!
done
failed=0
for asked in "${versions[@]}" ; do
    if wait "${runs[$asked]}"; then
        echo "ok: Traefik $asked runs the plugin, by the API and from MMDB files ($(tail -1 "$work/$asked.log"))"
        continue
    fi
    failed=1
    echo "Traefik $asked:" >&2
    cat "$work/$asked.log" >&2
    docker logs "$network-${asked//[.+]/-}" 2>&1 | grep -v 'WRN\|INF' | head -40 >&2
done
exit "$failed"
