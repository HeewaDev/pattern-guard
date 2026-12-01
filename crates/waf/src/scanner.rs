//! Security scanners that name themselves in the `User-Agent` header.
//!
//! Attack tools send their own name by default (`sqlmap/1.7`, `Nuclei - Open-source
//! project`, `Fuzz Faster U Fool`, `Mozilla/5.0 zgrab/0.x`, a Nessus or OpenVAS plugin's
//! `.nasl` file name). The list follows OWASP CRS rule 913100 (Apache-2.0), with whole
//! words so that names inside other words don't count (`Mastodon … +https://veganism.social`
//! is not Vega). HTTP client libraries are not scanners: curl, Wget, python-requests,
//! Go-http-client, okhttp, Dart, axios and Java clients are what integrations, apps and
//! webhooks send, and none of them is listed. Monitoring and site-protection services
//! a site may subscribe to (Hexometer, SiteLock) aren't either.
//!
//! A scanner's out-of-band callback host (`<id>.oast.fun`, `<id>.oastify.com`) is an
//! indicator in `indicators.rs` (`oast_callback_host`): it can sit in any value.

use regex::Regex;

/// Scanner and attack-tool names, lowercased.
const NAMES: &str = concat!(
    r"(?-u:\b)(?:",
    // SQL injection
    r"sqlmap|sqlninja|havij|jsql|ghauri",
    // vulnerability scanners
    r"|nikto|nessus|qualysguard|acunetix|netsparker|appscan|arachni|skipfish|wapiti|w3af",
    r"|nuclei|projectdiscovery|tsunamisecurityscanner|detectify|n-stalker|libwhisker",
    // port and Internet scanners
    r"|nmap|masscan|zgrab|l9explore|l9tcpid|netlab360",
    // content discovery and fuzzers
    r"|gobuster|feroxbuster|dirbuster|wfuzz|jbrofuzz|dotdotpwn|shortscan|jorgee|zmeu|morfeus",
    // CMS and application scanners
    r"|wpscan|wprecon|wpprobe|joomscan|droopescan|cmsmap|whatweb|whatwaf|graphw00f|graphql-cop",
    // injection tools
    r"|commix|xsstrike|xsser|fimap|kadimus|lfisuite|lfimap|tplmap|sstimap|php2shell|ironwasp",
    // secret scanners, bug-bounty agents
    r"|trufflehog|noseyparker|yeswehack-hunter|bewica-security-scan|panoptic",
    r")(?-u:\b)",
    // OpenVAS-VT, OpenVASVT
    r"|(?-u:\b)openvas",
    // ffuf
    r"|(?-u:\b)fuzz faster u fool(?-u:\b)",
    // a Nessus / OpenVAS plugin script named in the agent
    r"|\.nasl(?-u:\b)",
    // THC Hydra, Subgraph Vega (`Vega/1.0`, not `veganism`)
    r"|\(hydra\)|(?-u:\b)vega/",
    // the header's own name as its value: a tool's unfilled template
    r"|^(?:useragent|user-agent)$",
);

pub(crate) struct Scanners {
    names: Regex,
}

impl Scanners {
    pub(crate) fn new() -> Self {
        Self {
            names: Regex::new(NAMES).expect("scanner names compile"),
        }
    }

    /// Whether a decoded, lowercased `User-Agent` names a scanner.
    pub(crate) fn is_scanner(&self, user_agent: &str) -> bool {
        self.names.is_match(user_agent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanners_are_named() {
        let s = Scanners::new();
        for ua in [
            "sqlmap/1.8.2#stable (https://sqlmap.org)",
            "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)",
            "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
            "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
            "Fuzz Faster U Fool v2.1.0-dev",
            "gobuster/3.6",
            "Mozilla/5.0 zgrab/0.x",
            "masscan/1.3 (https://github.com/robertdavidgraham/masscan)",
            "WPScan v3.8.25 (https://wpscan.com/wordpress-security-scanner)",
            "Mozilla/5.0 [en] (X11, U; OpenVAS-VT 23.1.0)",
            "Microsoft WinRM Client OpenVASVT",
            "Nessus SOAP",
            "smb_login.nasl",
            "Mozilla/4.0 (Hydra)",
            "commix/v3.9-stable (https://commixproject.com)",
            "Wfuzz/3.1.0",
            "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1; Trident/4.0; Vega/1.0",
            "User-Agent",
        ] {
            assert!(s.is_scanner(&ua.to_lowercase()), "{ua}");
        }
    }

    #[test]
    fn browsers_apps_and_client_libraries_are_not() {
        let s = Scanners::new();
        for ua in [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
            "curl/8.5.0",
            "Wget/1.21.4",
            "python-requests/2.32.3",
            "python-httpx/0.27.0",
            "Go-http-client/2.0",
            "okhttp/4.12.0",
            "Dart/3.4 (dart:io)",
            "axios/1.7.2",
            "Java/17.0.2",
            "Apache-HttpClient/4.5.14 (Java/17.0.2)",
            "PostmanRuntime/7.39.0",
            "Stripe/1.0 (+https://stripe.com/docs/webhooks)",
            "Mastodon/4.5.11 (http.rb/5.3.1; +https://veganism.social/)",
            "Googlebot/2.1 (+http://www.google.com/bot.html)",
            "Hydra-Browser/1.0",
            "NucleiApp-for-biology/2.0",
            "SitemapGenerator/1.0",
            "Hexometer",
            "urlgrabber/3.10 yum/3.4.3",
            "mozilla/5.0 ecairn-grabber/1.0 (+http://ecairn.com/grabber)",
            "Vegas-Guide/2.1 (iPhone)",
            "MyUserAgent/1.0",
        ] {
            assert!(!s.is_scanner(&ua.to_lowercase()), "{ua}");
        }
    }
}
