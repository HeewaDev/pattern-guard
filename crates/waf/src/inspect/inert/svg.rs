//! SVG drawings of shapes alone: markup that runs, loads and links nothing.

use crate::markup;

/// SVG elements that draw shapes and text, group and name them, or paint them with
/// gradients, clips and masks: none runs script, loads a resource or navigates. `use`
/// draws a copy of another element: of one in the same document when its `href` is a
/// fragment (`<use href="#icon">`, an icon sprite), the only `href` an inert drawing has.
/// Not in it: `a`, `image`, `foreignobject`, `script`, `style`, the animation elements
/// (`set`, `animate`…, which can set an attribute to a script URI), `feimage`.
const SVG_DRAWING: &[&str] = &[
    "svg",
    "g",
    "defs",
    "symbol",
    "use",
    "title",
    "desc",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "lineargradient",
    "radialgradient",
    "stop",
    "clippath",
    "mask",
];

/// Attributes that load, link or submit (`xlink:href` included).
const LOADING_ATTRIBUTES: &[&str] = &[
    "href",
    "src",
    "srcdoc",
    "srcset",
    "action",
    "formaction",
    "background",
    "lowsrc",
    "dynsrc",
    "data",
];

/// Whether `v` (decoded, lower-cased) is an SVG of shapes alone: it has an `<svg` tag,
/// every tag in it, opening or closing, wherever it stands (in a comment or CDATA too, as
/// HTML outside SVG would read those) is one of [`SVG_DRAWING`], and nothing in it is an
/// event handler (`on…=`), an attribute of [`LOADING_ATTRIBUTES`] (but an `href` to a
/// fragment, `#icon`), a CSS `url(` other than
/// a reference inside the document (`url(#clip)`), another CSS function that loads
/// (`image-set(`…), a backslash that could be a CSS escape, `expression(`, `@import`, a
/// behaviour binding or a script URI. Such markup runs and loads nothing wherever it is
/// reflected:
/// as page content it draws; after a quote breaks out of an attribute, what follows is
/// shapes, which HTML outside SVG reads as unknown, inert elements; served as an image or
/// a file it is a picture.
pub(in crate::inspect) fn inert_svg_drawing(v: &str) -> bool {
    let b = v.as_bytes();
    let mut svg = false;
    for (i, _) in v.match_indices('<') {
        // `< svg`, `</ svg>` as the tag indicators read them
        let rest = v[i + 1..].trim_start();
        let rest = rest.strip_prefix('/').map_or(rest, str::trim_start);
        if !rest.starts_with(|c: char| c.is_ascii_alphabetic()) {
            continue; // `<!--`, `<![cdata[`, `<?xml`, `< 3`
        }
        let len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.')))
            .unwrap_or(rest.len());
        let name = &rest[..len];
        if !SVG_DRAWING.contains(&name) {
            return false;
        }
        svg |= name == "svg";
    }
    if !svg {
        return false;
    }
    // `name` as an attribute: not glued to a longer name before it, `=` after it; an
    // `href` (`xlink:href`) to a fragment of the same document loads nothing
    let attribute = |name: &str| {
        v.match_indices(name).any(|(i, _)| {
            let glued =
                i > 0 && (b[i - 1].is_ascii_alphanumeric() || matches!(b[i - 1], b'-' | b'_'));
            let value = v[i + name.len()..].trim_start().strip_prefix('=');
            !glued && value.is_some_and(|a| name != "href" || markup::outside_reference(a))
        })
    };
    let handler = v.match_indices("on").any(|(i, _)| {
        let glued = i > 0 && b[i - 1].is_ascii_alphanumeric();
        let rest = &v[i + 2..];
        let len = rest.len()
            - rest
                .trim_start_matches(|c: char| c.is_ascii_alphabetic())
                .len();
        !glued && len > 0 && rest[len..].trim_start().starts_with('=')
    });
    let outside_url = v.match_indices("url(").any(|(i, _)| {
        !v[i + 4..]
            .trim_start()
            .trim_start_matches(['"', '\''])
            .starts_with('#')
    });
    // a backslash other than JSON's `\"` and `\/` could be a CSS escape (`\75 rl(` is
    // `url(`)
    let css_escape = v
        .match_indices('\\')
        .any(|(i, _)| !v[i + 1..].starts_with(['"', '/']));
    !handler
        && !outside_url
        && !css_escape
        && !LOADING_ATTRIBUTES.iter().any(|a| attribute(a))
        && ![
            "image-set(",
            "image(",
            "cross-fade(",
            "src(",
            "expression(",
            "@import",
            "behavior",
            "-moz-binding",
            "javascript:",
            "vbscript:",
            "livescript:",
        ]
        .iter()
        .any(|p| v.contains(p))
}
