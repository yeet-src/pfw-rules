/* The directly accessible preview script is named in Wordfence's CVE record.
 * The plugin itself and its web-server path handling were not run here. */
export const port = 80;

export default function ({ f, run, stream, req, get, post }) {
  const web = { dport: port };
  const path = "/wp-content/plugins/locateandfilter/admin/partials/locate-and-filter-preview.php";
  for (const target of [
    path, `${path}?map=1`, `${path}/extra`, `/blog${path}`,
    path.replace("preview.php", "prev%69ew%2Ephp"),
    path.replace("locate-and-filter", "%6Cocate%2Dand%2Dfilter"),
    `${path}%2Fextra`, `http://example.test${path}`,
  ]) {
    run(f, `GET ${target}`, get(target), "rst(locateandfilter_preview)", web);
  }
  const filename = "locate-and-filter-preview.php";
  for (let i = 0; i < filename.length; i++) {
    const encoded = `%${filename.charCodeAt(i).toString(16).toUpperCase()}`;
    const target = path.replace(filename, filename.slice(0, i) + encoded + filename.slice(i + 1));
    run(f, `encoded character ${i}`, get(target), "rst(locateandfilter_preview)", web);
  }
  run(f, "POST to preview", post(path, "Content-Type: application/x-www-form-urlencoded\r\n", "map_id=preview"), "rst(locateandfilter_preview)", web);
  run(f, "other method", req("HEAD", path), "rst(locateandfilter_preview)", web);
  run(f, "second request on a connection", get("/") + get(path), "rst(locateandfilter_preview)", web);
  stream(f, "request line across segments", [`GET ${path.slice(0, -8)}`, `GET ${path} HTTP/1.1\r\nHost: x\r\n\r\n`], "rst(locateandfilter_preview)", web);

  run(f, "WordPress front page", get("/"), "pass", web);
  run(f, "normal map AJAX request", get("/wp-admin/admin-ajax.php?action=getMarkers&map_id=1"), "pass", web);
  run(f, "another plugin file", get("/wp-content/plugins/locateandfilter/public/map.js"), "pass", web);
  run(f, "similar filename", get(`${path}.html`), "pass", web);
  run(f, "filename only in query", get("/search?q=locate-and-filter-preview.php"), "pass", web);
  run(f, "filename mentioned in a body", post("/post", "Content-Type: text/plain\r\n", "Remove locate-and-filter-preview.php"), "pass", web);
  run(f, "another port", get(path), "pass", { dport: 8080 });
}

export const e2e = ({ url }) => [
  { name: "LocateAndFilter preview script", curl: [`${url}/wp-content/plugins/locateandfilter/admin/partials/locate-and-filter-preview.php`], want: "cut" },
  { name: "preview with an encoded character", curl: [`${url}/wp-content/plugins/locateandfilter/admin/partials/locate-and-filter-prev%69ew.php`], want: "cut" },
  { name: "normal map AJAX request", curl: [`${url}/wp-admin/admin-ajax.php?action=getMarkers&map_id=1`], want: "served" },
];
