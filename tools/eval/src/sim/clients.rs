//! The clients the simulator sends as: browsers (weighted by share), libraries, tools and
//! bots, each a TLS fingerprint and a user agent.

use super::Profile;

pub(super) const BROWSERS: [(Profile, u32); 7] = [
    (
        Profile {
            fp: "t13d1516h2_8daaf6152771_chrome_win",
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
        },
        30,
    ),
    (
        Profile {
            fp: "t13d1516h2_8daaf6152771_chrome_mac",
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
        },
        15,
    ),
    (
        Profile {
            fp: "t13d2014h2_a09f3c656075_safari_ios",
            ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
        },
        20,
    ),
    (
        Profile {
            fp: "t13d1516h2_8daaf6152771_chrome_android",
            ua: "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36",
        },
        15,
    ),
    (
        Profile {
            fp: "t13d1715h2_5b57614c22b0_firefox",
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
        },
        6,
    ),
    (
        Profile {
            fp: "t13d2014h2_a09f3c656075_safari_mac",
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
        },
        7,
    ),
    (
        Profile {
            fp: "t13d1516h2_8daaf6152771_edge_win",
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 Edg/130.0",
        },
        7,
    ),
];

pub(super) const CHROME_WIN: Profile = BROWSERS[0].0;
pub(super) const CHROME_MAC: Profile = BROWSERS[1].0;
pub(super) const SAFARI_IOS: Profile = BROWSERS[2].0;
pub(super) const EDGE_WIN: Profile = BROWSERS[6].0;
pub(super) const PYTHON: Profile = Profile {
    fp: "t13d1812h1_python_requests",
    ua: "python-requests/2.32.3",
};
pub(super) const GO_HTTP: Profile = Profile {
    fp: "t13d1311h1_go_http",
    ua: "Go-http-client/1.1",
};
pub(super) const NODE: Profile = Profile {
    fp: "t13d1714h1_node_fetch",
    ua: "node-fetch/3.3",
};
pub(super) const CURL: Profile = Profile {
    fp: "t13d3112h1_curl",
    ua: "curl/8.5.0",
};
pub(super) const HEADLESS: Profile = Profile {
    fp: "t13d1516h2_8daaf6152771_headless",
    ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/130.0 Safari/537.36",
};
pub(super) const ZGRAB: Profile = Profile {
    fp: "t12d1009h1_zgrab",
    ua: "Mozilla/5.0 zgrab/0.x",
};
pub(super) const OKHTTP: Profile = Profile {
    fp: "t13d1714h2_okhttp",
    ua: "okhttp/4.12.0",
};
pub(super) const UPTIME: Profile = Profile {
    fp: "t13d1311h1_uptime",
    ua: "UptimeRobot/2.0",
};

pub(super) const JAVA_CLIENT: Profile = Profile {
    fp: "t13d1715h1_java_httpclient",
    ua: "Apache-HttpClient/4.5.14 (Java/17.0.9)",
};
