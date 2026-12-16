/* Source check: Liferay 7.4.3.129-ga129 Marketplace icon.jsp and
 * 7.4.3.132-ga132 blogs entry_cover_image_caption.jsp, their JSP registration,
 * and Tomcat 9.0.111 routing. Harmless requests to fixed DXP 2025.Q1.5
 * and 6000 generated spellings are checked by test/real/liferay.mjs. */
export const port = 8080;

export default function ({ f, run, stream, get, post, req }) {
  const web = { dport: port };
  const target = "/o/marketplace-app-manager-web/icon.jsp";
  const blog = "/o/blogs-web/blogs/entry_cover_image_caption.jsp";
  const cut = (name, path, method = "GET") =>
    run(f, name, req(method, path), "rst(liferay_marketplace_icon)", web);
  const blogCut = (name, path, method = "GET") =>
    run(f, name, req(method, path), "rst(liferay_blogs_caption)", web);
  const pass = (name, data) => run(f, name, data, "pass", web);

  cut("direct icon JSP", target);
  cut("HEAD of direct icon JSP", target, "HEAD");
  cut("POST with a query value", `${target}?iconURL=%2Fimages%2Fapp.svg`, "POST");
  cut("PUT on the same JSP", target, "PUT");
  cut("query with ordinary icon URL", `${target}?iconURL=%2Fo%2Ficons.svg%23portlets`);
  cut("query with unrelated parameter", `${target}?x=ordinary`);
  cut("repeated iconURL parameters", `${target}?iconURL=%2Fone.svg&iconURL=%2Ftwo.svg`);
  cut("empty query", `${target}?`);
  cut("encoded context first letter", "/o/%6darketplace-app-manager-web/icon.jsp");
  cut("encoded context hyphen", "/o/marketplace%2dapp-manager-web/icon.jsp");
  cut("encoded context last letter", "/o/marketplace-app-manager-we%62/icon.jsp");
  cut("encoded JSP first letter", "/o/marketplace-app-manager-web/%69con.jsp");
  cut("encoded JSP dot", "/o/marketplace-app-manager-web/icon%2ejsp");
  cut("encoded JSP last letter", "/o/marketplace-app-manager-web/icon.js%70");
  cut("upper-case hex escape", "/o/marketplace%2Dapp-manager-web/icon%2Ejsp");
  cut("encoded letters in both tokens", "/o/%6darketplace-app-manager-web/%69con.jsp");
  cut("path parameter on context", "/o/marketplace-app-manager-web;x=y/icon.jsp");
  cut("path parameter on JSP", "/o/marketplace-app-manager-web/icon.jsp;x=y");
  cut("double slash", "/o//marketplace-app-manager-web//icon.jsp");
  cut("dot segment", "/o/./marketplace-app-manager-web/icon.jsp");
  cut("parent segment", "/o/x/../marketplace-app-manager-web/icon.jsp");
  cut("query padded past the window", `${target}?x=${"a".repeat(600)}`);
  run(f, "form body on the direct route", post(target, "Content-Type: application/x-www-form-urlencoded\r\n", "iconURL=%2Ficons.svg"), "rst(liferay_marketplace_icon)", web);
  run(f, "JSON body on the direct route", post(target, "Content-Type: application/json\r\n", '{"iconURL":"/icons.svg"}'), "rst(liferay_marketplace_icon)", web);
  stream(f, "context and JSP in separate interpreter segments", ["GET /o/marketplace-app-manager-web;", "x=1/icon.jsp HTTP/1.1\r\nHost: t\r\n\r\n"], "rst(liferay_marketplace_icon)", web);

  blogCut("direct blogs caption JSP", blog);
  blogCut("HEAD of blogs caption JSP", blog, "HEAD");
  blogCut("POST to blogs caption JSP", blog, "POST");
  blogCut("ordinary image URL in query", `${blog}?coverImageURL=%2Fo%2Fimage.jpg`);
  blogCut("ordinary view URL in query", `${blog}?viewEntryURL=%2Fweb%2Fguest%2Fpost`);
  blogCut("encoded blogs context first letter", "/o/%62logs-web/blogs/entry_cover_image_caption.jsp");
  blogCut("encoded blogs context hyphen", "/o/blogs%2dweb/blogs/entry_cover_image_caption.jsp");
  blogCut("encoded caption first letter", "/o/blogs-web/blogs/%65ntry_cover_image_caption.jsp");
  blogCut("encoded caption underscore", "/o/blogs-web/blogs/entry%5fcover_image_caption.jsp");
  blogCut("encoded caption dot", "/o/blogs-web/blogs/entry_cover_image_caption%2ejsp");
  blogCut("encoded caption last letter", "/o/blogs-web/blogs/entry_cover_image_caption.js%70");
  blogCut("upper-case percent hex in caption", "/o/blogs-web/blogs/entry%5Fcover_image_caption.jsp");
  blogCut("path parameter on blogs context", "/o/blogs-web;x=y/blogs/entry_cover_image_caption.jsp");
  blogCut("path parameter on caption", "/o/blogs-web/blogs/entry_cover_image_caption.jsp;x=y");
  blogCut("double slash in blogs route", "/o//blogs-web//blogs/entry_cover_image_caption.jsp");
  blogCut("dot segment in blogs route", "/o/blogs-web/./blogs/entry_cover_image_caption.jsp");
  blogCut("parent segment in blogs route", "/o/x/../blogs-web/blogs/entry_cover_image_caption.jsp");
  blogCut("padded query on blogs route", `${blog}?x=${"a".repeat(600)}`);
  run(f, "form body on blogs caption route", post(blog, "Content-Type: application/x-www-form-urlencoded\r\n", "coverImageURL=%2Fo%2Fimage.jpg"), "rst(liferay_blogs_caption)", web);
  stream(f, "blogs context and JSP in separate interpreter segments", ["GET /o/blogs-web;", "x=1/blogs/entry_cover_image_caption.jsp HTTP/1.1\r\nHost: t\r\n\r\n"], "rst(liferay_blogs_caption)", web);

  pass("portal front page", get("/"));
  pass("portal public site", get("/web/guest/home"));
  pass("Marketplace App Manager module root", get("/o/marketplace-app-manager-web/"));
  pass("Marketplace App Manager view JSP", get("/o/marketplace-app-manager-web/view.jsp"));
  pass("Marketplace App Manager image", get("/o/marketplace-app-manager-web/images/icons.svg"));
  pass("icon JSP in another module", get("/o/other-module/icon.jsp"));
  pass("icon JavaScript neighbour", get("/o/marketplace-app-manager-web/icon.js"));
  pass("nearby context name", get("/o/marketplace-app-manager-wex/icon.jsp"));
  pass("nearby JSP name", get("/o/marketplace-app-manager-web/icom.jsp"));
  pass("headless document upload", post("/o/headless-delivery/v1.0/sites/20118/documents",
    "Content-Type: multipart/form-data; boundary=B\r\n",
    '--B\r\nContent-Disposition: form-data; name="file"; filename="notes.txt"\r\nContent-Type: text/plain\r\n\r\n' +
    "x".repeat(50_000) + "\r\n--B--\r\n"));
  pass("API body names only the module", post("/api/save", "Content-Type: application/json\r\n", '{"name":"marketplace-app-manager-web"}'));
  pass("API body names only icon.jsp", post("/api/save", "Content-Type: application/json\r\n", '{"file":"icon.jsp"}'));
  pass("request header names only the module", get("/api/status", "X-Module: marketplace-app-manager-web\r\n"));
  pass("request header names only the JSP", get("/api/status", "X-File: icon.jsp\r\n"));
  run(f, "documented cost: document upload names both Marketplace tokens",
    post("/o/headless-delivery/v1.0/sites/20118/documents", "Content-Type: multipart/form-data; boundary=B\r\n",
      '--B\r\nContent-Disposition: form-data; name="file"; filename="notes.txt"\r\nContent-Type: text/plain\r\n\r\nmarketplace-app-manager-web icon.jsp\r\n--B--\r\n'),
    "rst(liferay_marketplace_icon)", web);
  stream(f, "documented cost: two requests supply Marketplace tokens",
    [get("/api?module=marketplace-app-manager-web"), get("/api?file=icon.jsp")],
    "rst(liferay_marketplace_icon)", web);
  pass("ordinary blogs page", get("/web/guest/blogs"));
  pass("JSON web services index", get("/api/jsonws"));
  pass("headless delivery API", get("/o/headless-delivery/v1.0/sites"));
  pass("headless delivery API POST", post("/o/headless-delivery/v1.0/sites", "Content-Type: application/json\r\n", "{}"));
  pass("blogs module root", get("/o/blogs-web/"));
  pass("ordinary blogs view JSP", get("/o/blogs-web/blogs/view.jsp"));
  pass("caption JSP in another module", get("/o/other-module/blogs/entry_cover_image_caption.jsp"));
  pass("nearby caption JSP name", get("/o/blogs-web/blogs/entry_cover_image_captioo.jsp"));
  pass("nearby blogs context name", get("/o/blogs-wex/blogs/entry_cover_image_caption.jsp"));
  pass("blog article body with only the caption JSP name", post("/api/article", "Content-Type: text/plain\r\n", "entry_cover_image_caption.jsp"));
  run(f, "documented cost: document upload names both blogs tokens",
    post("/o/headless-delivery/v1.0/sites/20118/documents", "Content-Type: multipart/form-data; boundary=B\r\n",
      '--B\r\nContent-Disposition: form-data; name="file"; filename="notes.txt"\r\nContent-Type: text/plain\r\n\r\nblogs-web entry_cover_image_caption.jsp\r\n--B--\r\n'),
    "rst(liferay_blogs_caption)", web);
  run(f, "different port", get(target), "pass", { dport: 80 });
  run(f, "port knob", get(target), "rst(liferay_marketplace_icon)", { dport: 80, knobs: { port: 80 } });
}

export const e2e = ({ url }) => [
  { name: "direct Marketplace icon JSP", curl: [`${url}/o/marketplace-app-manager-web/icon.jsp?iconURL=%2Ficons.svg`], want: "cut" },
  { name: "encoded module name", curl: [`${url}/o/%6darketplace-app-manager-web/icon.jsp`], want: "cut" },
  { name: "direct blogs caption JSP", curl: [`${url}/o/blogs-web/blogs/entry_cover_image_caption.jsp?coverImageURL=%2Fo%2Fimage.jpg`], want: "cut" },
  { name: "encoded caption name", curl: [`${url}/o/blogs-web/blogs/entry%5Fcover_image_caption.jsp`], want: "cut" },
  { name: "portal front page", curl: [`${url}/`], want: "served" },
  { name: "Marketplace module view", curl: [`${url}/o/marketplace-app-manager-web/view.jsp`], want: "served" },
  { name: "ordinary blogs page", curl: [`${url}/web/guest/blogs`], want: "served" },
];

/* CI loads the policy into the kernel and sends each chunk as a TCP segment. */
export async function kernel({ withPolicy, carried, blocked, get, segs, pad, upload }) {
  await withPolicy({}, async () => {
    await carried("ordinary portal and Marketplace pages", [get("/"), get("/web/guest/home"), get("/o/marketplace-app-manager-web/view.jsp")]);
    await carried("large ordinary upload", segs(upload(300_000)));
    await blocked("direct icon JSP", [get("/o/marketplace-app-manager-web/icon.jsp")]);
    await blocked("encoded context and JSP letters", [get("/o/%6darketplace-app-manager-web/%69con.jsp")]);
    await blocked("context name split across segments", ["GET /o/marketplace-app-", "manager-web/icon.jsp HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("JSP name split across segments", ["GET /o/marketplace-app-manager-web/ic", "on.jsp HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("name 300 bytes into the path", [`GET /o/${pad(300)}/../marketplace-app-manager-web/icon.jsp HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("direct blogs caption JSP", [get("/o/blogs-web/blogs/entry_cover_image_caption.jsp")]);
    await blocked("encoded blogs context and caption", [get("/o/%62logs-web/blogs/%65ntry_cover_image_caption.jsp")]);
    await blocked("blogs context split across segments", ["GET /o/blo", "gs-web/blogs/entry_cover_image_caption.jsp HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("caption name split across segments", ["GET /o/blogs-web/blogs/entry_cover_image_", "caption.jsp HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("caption 300 bytes into a path value", [`GET /o/${pad(300)}/../blogs-web/blogs/entry_cover_image_caption.jsp HTTP/1.1\r\nHost: t\r\n\r\n`]);
  });
}
