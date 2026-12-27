// The VPNDetection API, on 9001, and the site behind Traefik, on 9002, which answers with the headers it got.
import { createServer } from 'node:http';

const flags = ['vpn', 'tor', 'relay', 'resproxy', 'dcproxy', 'mobproxy', 'ispproxy', 'pubproxy', 'hosting', 'smtp'];
const known = {
    '185.65.134.1': { is_vpn: true, vpn: { provider: 'mullvad' } },
    '8.8.8.8': { is_hosting: true },
    '2606:4700::1111': { is_hosting: true },
    '172.225.46.65': { is_relay: true, is_hosting: true },
    '81.2.69.142': {},
};
const none = Object.fromEntries(flags.map((flag) => [`is_${flag}`, false]));

const asked = {};
createServer((req, res) => {
    const ip = decodeURIComponent(req.url.slice(1));
    if (ip === 'asked') {
        res.end(JSON.stringify(asked));
        return;
    }
    asked[ip] = (asked[ip] ?? 0) + 1;
    const found = known[ip];
    const allowed = req.headers.authorization === 'Bearer test-key' && /^vpndetection-traefik\//.test(req.headers['user-agent']);
    res.writeHead(!allowed ? 401 : (found ? 200 : 500), { 'content-type': 'application/json' });
    res.end(JSON.stringify(found ? { ip: ip, ...none, vpn: {}, bot: {}, ...found } : {}));
}).listen(9001);

createServer((req, res) => {
    // In any spelling a server behind might read as the plugin's own.
    const got = Object.entries(req.headers).filter(([name]) => /^x[-_.]vpndetection/.test(name));
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(Object.fromEntries(got.map(([name, value]) => [name.replace(/^x-vpndetection-/, ''), value]))));
}).listen(9002);
