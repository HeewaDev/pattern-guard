//! Look-alikes that are cleared: values an indicator matches that run, load or reach
//! nothing (`javascript:void(0)`, an SVG of shapes, a GraphQL `$where` variable, a
//! Markdown table row), and what a value's NUL bytes and file paths tell.

mod graphql;
mod paths;
mod script_uris;
mod svg;
mod tables;

pub(super) use graphql::graphql_where_variables;
pub(super) use paths::{nul_ends_a_path, nul_in_binary, path_value};
pub(super) use script_uris::inert_script_uris;
pub(super) use svg::inert_svg_drawing;
pub(super) use tables::is_table_row;
