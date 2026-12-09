//! What legitimate traffic carries that looks like a lookup or a function import:
//! placeholders of other languages and tools, Log4j lookups that look nothing up
//! remotely, directory URLs, and code with `() {` in it. None may block, wherever it is.

/// Look-alikes of a Log4j lookup.
pub(crate) const LOOKUP_LIKE: &[&str] = &[
    "${HOME}/projects/app",
    "${user.home}/workspace",
    "${server.port:8080}",
    "${VAR:-default}",
    "${DB_HOST:-localhost}:${DB_PORT:-5432}",
    "Hello ${name}, your total is ${total}",
    "${env.API_URL}/v1/users",
    "${{ secrets.GITHUB_TOKEN }}",
    "${var.region}-${var.stage}",
    "$${escaped} and $$100",
    "price: $12 {large}",
    "`${a}:${b}`",
    "${lower:Hello} ${upper:world}",
    "<PatternLayout pattern=\"%d ${ctx:requestId} %m%n\"/>",
    "${sys:catalina.base}/logs/app.log",
    "${env:HOME:-/tmp}/cache",
    "${date:yyyy-MM-dd}",
    "${jndi}",
    "${main:0}",
    "java:comp/env/jdbc/mydb",
    "rmi://localhost:1099/Service",
    "dns://8.8.8.8/example.com",
    "Log4Shell used JNDI lookups such as jndi:ldap to load remote classes",
    "the {jndi:ldap} syntax was patched in 2.17",
    "{\"template\":\"${firstName} ${lastName}\"}",
    "${#array[@]} and ${var//a/b} and ${var:0:3}",
    "${x:+set} ${y:=assigned} ${z:?missing}",
    "${::}",
];

/// Look-alikes of a Bash function import.
pub(crate) const FUNCTION_LIKE: &[&str] = &[
    "function () { return 1; }",
    "() => { init(); }",
    "(function() { var a = 1; })();",
    "$(document).ready(function () { init(); });",
    "f() { return 1 } and (x) {y}",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)",
    "foo() { echo hi; }",
    "items.forEach(() => { count += 1; })",
    "if (a) { b(); } else { c(); }",
    "smile :() {hug}",
    "auto f = [=]() { return x; };",
    "auto g = [&]() { n++; };",
    "add = ->() { 1 }",
    "new Thread(() -> { run(); }).start();",
    "render={() => { return null; }}",
    "handler=() => { save(); }",
    "x = function () { return 1; };",
    "a=(b) {c}",
    "/api/items/(id)/{name}",
    "list() {:;} is a no-op function in shell tutorials",
];
