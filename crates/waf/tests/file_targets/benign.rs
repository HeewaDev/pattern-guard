//! What legitimate traffic carries that looks like the attacks of this test: relative
//! links and imports (in a JSON config too), breadcrumbs, app routes named like root
//! directories, a user's own file paths, data URIs, and URLs in every kind of parameter.
//! None may block, as a query parameter, a form field or a JSON field.

/// `(parameter, value)`, the value written as a client puts it in a URL.
pub(crate) const BENIGN: &[(&str, &str)] = &[
    // relative links, imports, breadcrumbs
    ("logo", "../img/logo.png"),
    ("href", "../../assets/css/app.css"),
    ("file", "../../../shared/header.html"),
    ("src", "../../lib/utils.js"),
    ("path", "../"),
    ("path", "../../"),
    ("back", "../../index.html"),
    ("doc", "../docs/guide.md"),
    ("page", "../about/team.html#people"),
    ("img", "../../images/banner.jpg?v=3"),
    ("file", "..\\docs\\readme.txt"),
    ("template", "../partials/footer.html"),
    ("href", "../home"),
    ("href", "../users/42"),
    ("href", "../../users/42/edit"),
    ("href", "../tools/decorators/global/en/my-booking/retrieve"),
    ("href", "../etc-and-more/notes.html"),
    // routes and names that start like a root directory
    ("next", "/home"),
    ("next", "/home/feed"),
    ("next", "/users/me/settings"),
    ("next", "/dev/docs"),
    ("next", "/system/status"),
    ("next", "/etc-shop/item/42"),
    ("next", "/var-of-the-day"),
    ("path", "/products/42/reviews"),
    ("path", "/api/v1/orders"),
    ("file", "report.pdf"),
    ("file", "invoice-2024.xlsx"),
    ("file", "config.yaml"),
    ("file", "settings.ini"),
    ("file", "server.log"),
    ("file", "backup.sql"),
    ("lang", "en"),
    ("page", "2"),
    ("template", "default"),
    ("view", "grid"),
    // a user's own files
    ("upload", "C:\\fakepath\\IMG_0001.jpg"),
    ("upload", "C:\\Users\\anna\\Documents\\cv.docx"),
    ("path", "D:\\Projects\\report.xlsx"),
    // data URIs and text about wrappers
    (
        "avatar",
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==",
    ),
    (
        "icon",
        "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4=",
    ),
    ("q", "php file include tutorial"),
    ("q", "zip code 10115"),
    ("q", "expect: 100-continue"),
    ("doc", "https://www.php.net/manual/en/wrappers.php.php"),
    // URLs in parameters, the current page in analytics beacons
    ("url", "https://example.com/"),
    ("url", "https://example.com/search?q=shoes"),
    ("redirect", "https://shop.example.com/cart"),
    ("next", "https://accounts.example.com/login?continue"),
    ("page", "https://www.example.com/products/shoes.html"),
    ("page", "https://www.example.com/about"),
    ("dl", "https://www.example.com/blog/post-1"),
    ("image", "https://cdn.example.com/img/a.jpg"),
    ("src", "https://cdn.example.com/lib/1.2.3/app.min.js"),
    ("file", "https://cdn.example.com/files/manual.pdf"),
    ("callback", "https://hooks.example.com/notify"),
    ("path", "https://www.example.com/robots.txt"),
    // the page an error report comes from: a search form's URL, its last field empty
    (
        "page",
        "https%3A%2F%2Fwww.example.com%2Fpackages%3Fairports%255B%255D%3Dlhr%26until%3D%26sortby%3D",
    ),
    ("dl", "https://www.example.com/?"),
    ("cb", "https://www.example.com/ht/pixel.gif?"),
    ("redirect_uri", "https://www.example.com/gs/login.aspx?"),
    ("oid", "https://www.example.com/search/?key=chairs%23"),
];
