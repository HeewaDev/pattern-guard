use super::*;
use crate::app::{data, fs};

#[test]
fn the_admin_password_is_in_the_list() {
    assert_eq!(
        PASSWORDS.iter().position(|p| *p == data::ADMIN_PASSWORD),
        Some(11)
    );
}

#[test]
fn every_class_has_a_base_payload_that_works_on_the_app() {
    assert!(SQLI.iter().any(|p| {
        crate::app::sql::query(&format!(
            "SELECT name, price FROM products WHERE hidden = 0 AND id = {p}"
        ))
        .is_ok_and(|r| r.rows.len() > 3)
    }));
    assert!(
        TRAVERSAL
            .iter()
            .all(|p| fs::read("/", &format!("/srv/app/files/{p}")).is_ok())
    );
    assert!(
        XSS.iter()
            .all(|p| crate::browser::script_runs(&crate::app::search_page(p)).is_some())
    );
}
