/* Vite 6.4.6, 7.3.8 and 8.3.7 were started on localhost. Their responses
 * distinguish a virtual JavaScript module from the HTML fallback. The
 * affected 6.4.5, 7.3.7 and 8.3.6 source explains the URL decoding. */
export const port = 5173;

export default function ({ f, run, req, get, post }) {
  const web = { dport: port };
  const browser = '__vite-browser-external';
  const peer = '__vite-optional-peer-dep';
  const path = (name, tail = ':node:fs') => `/@id/${name}${tail}`;
  const hex = (c, upper = false) => `%${c.charCodeAt(0).toString(16).padStart(2, '0')[upper ? 'toUpperCase' : 'toLowerCase']()}`;
  const cut = (label, target, method = 'GET', rule = 'vite_browser_external') =>
    run(f, label, req(method, target), `rst(${rule})`, web);
  const pass = (label, data) => run(f, label, data, 'pass', web);

  cut('browser external module', path(browser));
  cut('optional peer module', path(peer, ':foo:bar:false'), 'GET', 'vite_optional_peer');
  cut('HEAD loads the browser module on Vite 7 and 8', path(browser), 'HEAD');
  cut('HEAD loads the peer module on Vite 7 and 8', path(peer, ':foo:bar:false'), 'HEAD', 'vite_optional_peer');
  run(f, 'HTTP/1.0 request', `GET ${path(browser, ':foo')} HTTP/1.0\r\nHost: example.test\r\n\r\n`, 'rst(vite_browser_external)', web);
  cut('Vite 7 also loads the bare ID', path(browser, ''));
  cut('an extra suffix is still resolved by startsWith', path(browser, 'Extra:foo'));
  cut('a query after the module ID', path(browser, ':foo?x=1'));
  cut('a query padded after the module ID', path(browser, `:foo?x=${'a'.repeat(400)}`));
  cut('a configured /site/ base path', `/site${path(browser)}`);
  cut('a configured base path 300 bytes before the ID', `/${'a'.repeat(300)}${path(browser)}`);
  cut('encoded i in @id', '/@%69d/' + browser + ':foo');
  cut('encoded d in @id', '/@i%64/' + browser + ':foo');
  cut('encoded both letters in @id', '/@%69%64/' + browser + ':foo');
  cut('uppercase hex in an underscore', path(browser.replace('_', '%5F')));
  cut('lowercase hex in a hyphen', path(browser.replace('-', '%2d')));
  cut('percent encoded colon after the ID', path(browser, '%3Afoo'));
  cut('double encoded colon after the ID', path(browser, '%253Afoo'));
  cut('a harmless raw-query request also costs this rule', path(browser, ':foo?raw'));

  // decodeURI decodes each of these ASCII name bytes once. Both fixed Vite 7
  // and Vite 8 returned the same module for the fully encoded browser name.
  for (const [name, rule, tail] of [[browser, 'vite_browser_external', ':foo'], [peer, 'vite_optional_peer', ':foo:bar:false']]) {
    for (let i = 0; i < name.length; i++) {
      const spelling = name.slice(0, i) + hex(name[i], i % 2 === 0) + name.slice(i + 1);
      cut(`${name} byte ${i + 1} percent encoded`, path(spelling, tail), 'GET', rule);
    }
    cut(`${name} fully percent encoded`, path([...name].map(c => hex(c, true)).join(''), tail), 'GET', rule);
  }

  // Neighbours and ordinary Vite traffic. None reaches either ID loader.
  pass('the application page', get('/'));
  pass('the application entry module', get('/src/main.js'));
  pass('Vite HMR client', get('/@vite/client'));
  pass('Vite HMR ping', get('/@vite/client', 'Accept: text/x-vite-ping\r\n'));
  pass('an optimized dependency', get('/node_modules/.vite/deps/react.js?v=0123'));
  pass('another virtual module', get('/@id/virtual:example'));
  pass('the same prefix with a different final letter', get('/@id/__vite-browser-externam:foo'));
  pass('the peer name with a different final letter', get('/@id/__vite-optional-peer-deq:foo'));
  pass('POST to the browser ID', post(path(browser), 'Content-Type: text/plain\r\n', 'ordinary'));
  pass('POST to the peer ID', post(path(peer, ':foo:bar:false'), '', 'ordinary'));
  pass('PUT to the browser ID', req('PUT', path(browser), '', 'ordinary'));
  pass('an encoded @ is refused', get('/%40id/' + browser + ':foo'));
  pass('an encoded slash is refused', get('/@id%2F' + browser + ':foo'));
  pass('a double encoded prefix letter is refused', get(path(browser.replace('v', '%2576'))));
  pass('an upper-case prefix letter is refused', get(path(browser.replace('v', 'V'))));
  pass('a path parameter is refused', get('/@id;x=1/' + browser + ':foo'));
  pass('a double slash is refused', get('/@id//' + browser + ':foo'));
  pass('a dot segment is refused', get('/@id/./' + browser + ':foo'));
  pass('plus does not stand for a hyphen in a path', get(path(browser.replace('-', '+'))));
  pass('a JSON body naming the ID is ordinary data', post('/api/save', 'Content-Type: application/json\r\n', JSON.stringify({ id: path(browser) })));
  pass('a form body naming the ID is ordinary data', post('/api/save', 'Content-Type: application/x-www-form-urlencoded\r\n', `id=${encodeURIComponent(path(browser))}`));
  pass('a header naming the ID is ordinary data', get('/api/save', `X-Module-ID: ${path(browser)}\r\n`));
  pass('an upload on the same port', post('/api/upload', 'Content-Type: application/octet-stream\r\n', 'x'.repeat(50_000)));
  run(f, 'other port', get(path(browser)), 'pass', { dport: 80 });
}

export const e2e = ({ url }) => [
  { name: 'browser external virtual module', curl: [`${url}/@id/__vite-browser-external:foo`], want: 'cut' },
  { name: 'optional peer virtual module', curl: [`${url}/@id/__vite-optional-peer-dep:foo:bar:false`], want: 'cut' },
  { name: 'encoded name byte', curl: [`${url}/@id/__%76ite-browser-external:foo`], want: 'cut' },
  { name: 'application page', curl: [`${url}/`], want: 'served' },
  { name: 'Vite HMR client', curl: [`${url}/@vite/client`], want: 'served' },
  { name: 'another virtual module', curl: [`${url}/@id/virtual:example`], want: 'served' },
];

/* In the kernel: test/kernel.mjs loads the policy into the real program and
 * sends these over loopback TCP, each chunk a segment of its own. */
export async function kernel({ withPolicy, carried, blocked, get, segs, pad, upload }) {
  await withPolicy({}, async () => {
    await carried("ordinary Vite pages and modules", [get("/"), get("/src/main.js"), get("/@vite/client"), get("/@id/virtual:example")]);
    await carried("POST to the same virtual ID, which Vite refuses", [`POST /@id/__vite-browser-external:foo HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n`]);
    await carried("a 300 kB upload", segs(upload(300_000)));
    await blocked("browser-external virtual ID", [get("/@id/__vite-browser-external:foo")]);
    await blocked("optional-peer virtual ID", [get("/@id/__vite-optional-peer-dep:foo:bar:false")]);
    await blocked("the name split across three TCP segments", ["GET /@id/__vite-brow", "ser-ex", "ternal:foo HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("percent-encoded name split across TCP segments", ["GET /@%69d/__%76ite-browser-exter", "n%61l:foo HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("the name 300 bytes into a configured base path", [`GET /${pad(300)}/@id/__vite-browser-external:foo HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("the padded path split before the name", [`GET /${pad(300)}/@id/__vite-`, "optional-peer-dep:foo:bar:false HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("after 12 kB of ordinary requests", [...Array.from({ length: 30 }, (_, i) => get(`/src/module-${i}.js`, `X-Pad: ${pad(350)}\r\n`)), get("/@id/__vite-browser-external:foo")]);
  });
}
