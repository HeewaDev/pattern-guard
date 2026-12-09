//! `[block_response]`: what a blocked client is answered.

mod answers;
mod sandbox;
mod shadow;

const XSS: &str = "?q=%3Cscript%3Ealert(1)%3C/script%3E";
