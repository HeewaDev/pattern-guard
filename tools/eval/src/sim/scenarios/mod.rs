//! What [`generate`](super::generate) runs each hour: legitimate traffic, attacks and the
//! clients whose first request is a write, one function per scenario.

mod apis;
mod attacks;
mod benign;

pub(super) use apis::{api_clients, app_logins, direct_logins};
pub(super) use attacks::{
    browser_flood, browser_stuffing, cred_stuffing, dirbuster, distributed_flood,
    fresh_endpoint_flood, random_scraper, rotating_scraper, scanner2, single_flood, slow_scraper,
    stealth_stuffing, vuln_scan,
};
pub(super) use benign::{
    casual, dashboard, login_rush, mobile_app, office_nat, partner_api, shoppers, uptime,
    viral_link,
};
