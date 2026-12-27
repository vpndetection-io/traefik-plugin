// Visits Traefik from addresses of its choosing, named in X-Forwarded-For as a proxy in front would.
import assert from 'node:assert/strict';
import { request } from 'node:http';

const { hostname } = new URL(process.argv[2]);

function visit(host, ip, headers = {}) {
    return new Promise((resolve, reject) => {
        request({ hostname: hostname, path: '/page', headers: { host: host, 'x-forwarded-for': ip, ...headers } }, (res) => {
            let body = '';
            res.on('data', (chunk) => (body += chunk)).on('end', () => resolve({ status: res.statusCode, body: body }));
        }).on('error', reject).end();
    });
}

async function ready() {
    for (let i = 0; i < 60; i++) {
        const res = await visit('files.test', '10.0.0.1').catch(() => undefined);
        if (res?.status === 200) {
            return;
        }
        await new Promise((resolve) => setTimeout(resolve, 500));
    }
    throw new Error('Traefik never answered');
}

await ready();
const site = async (host, ip, headers) => {
    const res = await visit(host, ip, headers);
    assert.equal(res.status, 200, `${host} from ${ip}: ${res.status} ${res.body.slice(0, 200)}`);
    return JSON.parse(res.body);
};

const home = { vpn: '0', proxy: '0', tor: '0', relay: '0', hosting: '0' };
assert.deepEqual(await site('api.test', '185.65.134.1', { 'x-vpndetection-vpn': '0', 'X_VPNDetection_Tor': '1' }),
    { ...home, vpn: '1', 'vpn-provider': 'mullvad' });
assert.deepEqual(await site('api.test', '2606:4700::1111'), { ...home, hosting: '1' });
assert.deepEqual(await site('api.test', '45.33.32.1'), { error: 'server_error' });
assert.deepEqual(await site('api.test', '10.9.8.7', { 'x-vpndetection-vpn': '0' }), {});

// The proxy drops what Connection names on the way to the site, so a visitor must not get to name these.
assert.equal((await site('api.test', '185.65.134.1', { connection: 'close, X-VPNDetection-VPN' })).vpn, '1');
// An address of this run's own, through two routers.
const own = `45.32.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;
await site('api.test', own);
await site('api-too.test', own);
assert.equal((await (await fetch('http://stand-in:9001/asked')).json())[own], 1);

assert.deepEqual(await visit('refuse.test', '185.65.134.1'), { status: 403, body: '{"error":"access denied"}' });
const page = await visit('refuse.test', '8.8.8.8', { accept: 'text/html' });
assert.deepEqual([page.status, page.body.includes('from a hosting or cloud network.')], [403, true]);
assert.deepEqual(await site('refuse.test', '172.225.46.65'), { ...home, relay: '1', hosting: '1' });
assert.deepEqual(await site('refuse.test', '81.2.69.142'), home);
assert.equal((await visit('broken.test', '81.2.69.142')).status, 404);

assert.deepEqual(await site('files.test', '185.65.134.1'),
    { ...home, vpn: '1', 'vpn-provider': 'mullvad', hosting: '1', matched: 'vpn,hosting' });
assert.equal((await site('files.test', '171.25.193.25')).matched, 'tor');
assert.deepEqual(await site('files.test', '172.225.46.65'), { ...home, relay: '1', hosting: '1' });
assert.equal((await site('files.test', '66.249.66.1')).matched, undefined);
assert.equal((await site('files.test', '2a03:1b20::1')).vpn, '1');

async function each(host, address) {
    const count = 200;
    const started = performance.now();
    for (let i = 0; i < count; i++) {
        await visit(host, address(i));
    }
    return (performance.now() - started) / count;
}
await each('plain.test', () => '45.32.0.1');
const plain = await each('plain.test', () => '45.32.0.1');
const fresh = await each('files.test', (i) => `45.33.40.${i}`);
const again = await each('files.test', () => '45.33.40.1');
console.log(`a request takes ${plain.toFixed(1)} ms without it, ${fresh.toFixed(1)} for a new visitor, ${again.toFixed(1)} for a known one`);
