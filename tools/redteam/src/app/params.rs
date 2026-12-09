//! Request parameters, read like PHP's `$_REQUEST` with cookies: the body (form,
//! multipart or JSON), then the query string, then cookies.

/// `application/x-www-form-urlencoded` decoding: `+` is a space, `%XX` a byte; invalid
/// escapes stay as they are.
pub fn form_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                        continue;
                    }
                    None => out.push(b'%'),
                }
            }
            x => out.push(x),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (form_decode(k), form_decode(v)),
            None => (form_decode(p), String::new()),
        })
        .collect()
}

fn multipart(body: &str, boundary: &str) -> Vec<(String, String)> {
    let delim = format!("--{boundary}");
    let mut out = Vec::new();
    for part in body.split(delim.as_str()).skip(1) {
        if part.starts_with("--") {
            break;
        }
        let part = part.strip_prefix("\r\n").unwrap_or(part);
        let Some((head, value)) = part.split_once("\r\n\r\n") else {
            continue;
        };
        let name = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition"))
            .and_then(|l| l.split(';').find_map(|kv| kv.trim().strip_prefix("name=")))
            .map(|n| n.trim_matches('"').to_string());
        if let Some(n) = name {
            out.push((n, value.strip_suffix("\r\n").unwrap_or(value).to_string()));
        }
    }
    out
}

fn json_fields(body: &str) -> Option<Vec<(String, String)>> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let obj = v.as_object()?;
    Some(
        obj.iter()
            .map(|(k, v)| {
                let s = match v {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Null => String::new(),
                    serde_json::Value::Bool(b) => {
                        if *b {
                            "1".into()
                        } else {
                            String::new()
                        }
                    }
                    other => other.to_string(),
                };
                (k.clone(), s)
            })
            .collect(),
    )
}

/// Request parameters, in lookup order: body, query, cookies.
pub struct Params {
    sources: [Vec<(String, String)>; 3],
}

impl Params {
    pub fn parse(query: &str, content_type: &str, body: &[u8], cookie: &str) -> Params {
        let text = String::from_utf8_lossy(body);
        let body_fields = if text.trim_start().starts_with('{') {
            json_fields(&text).unwrap_or_default()
        } else if let Some(b) = content_type
            .to_ascii_lowercase()
            .contains("multipart/form-data")
            .then(|| content_type.split("boundary=").nth(1))
            .flatten()
        {
            multipart(&text, b.trim_matches('"'))
        } else {
            pairs(&text)
        };
        let cookies = cookie
            .split(';')
            .filter_map(|c| c.trim().split_once('='))
            .map(|(k, v)| (k.to_string(), form_decode(v)))
            .collect();
        Params {
            sources: [body_fields, pairs(query), cookies],
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.sources.iter().find_map(|s| {
            s.iter()
                .rev()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        })
    }
}
