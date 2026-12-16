// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Taint-finding rule cards keyed by sink-label slug, split out of `rule_card.rs` to keep each module one table.

use super::{card, RuleCard};

/// Taint-finding cards, keyed by sink label slug (first field of each pair).
pub(super) static TAINT: &[(&str, RuleCard)] = &[
    (
        "sql",
        card(
            "taint.sql-injection",
            "SQL injection",
            &["CWE-89"],
            "Attacker-supplied text becomes part of the query and can change its meaning.",
            "Pass the value as a bound parameter instead of building the query string.",
        ),
    ),
    (
        "nosql",
        card(
            "taint.nosql-injection",
            "NoSQL injection",
            &["CWE-943"],
            "Attacker-supplied objects or operators can alter the query's logic.",
            "Validate the value as a plain string or number and reject operator objects before querying.",
        ),
    ),
    (
        "command",
        card(
            "taint.command-injection",
            "OS command injection",
            &["CWE-78"],
            "Attacker-supplied text reaches a shell or process launcher and can run other commands.",
            "Pass arguments as a list without a shell, and validate the value against an allowlist.",
        ),
    ),
    (
        "execution",
        card(
            "taint.code-injection",
            "Code injection",
            &["CWE-94"],
            "Attacker-supplied text is evaluated as code.",
            "Do not evaluate user input; use a data format and a parser instead.",
        ),
    ),
    (
        "template",
        card(
            "taint.template-injection",
            "Template injection",
            &["CWE-1336", "CWE-94"],
            "A template built from user input can run expressions on the server.",
            "Keep the template constant and pass user input only as data to render.",
        ),
    ),
    (
        "traversal",
        card(
            "taint.path-traversal",
            "Path traversal",
            &["CWE-22"],
            "Attacker-supplied path segments can reach files outside the intended directory.",
            "Resolve the path, then check it stays inside the allowed base directory; prefer fixed names.",
        ),
    ),
    (
        "ssrf",
        card(
            "taint.ssrf",
            "Server-side request forgery",
            &["CWE-918"],
            "The server can be made to request internal or attacker-chosen addresses.",
            "Allowlist the destination host and scheme; do not build the URL from user input.",
        ),
    ),
    (
        "redirect",
        card(
            "taint.open-redirect",
            "Open redirect",
            &["CWE-601"],
            "Users can be sent to an attacker-controlled site from a trusted address.",
            "Redirect only to relative paths or hosts on an allowlist.",
        ),
    ),
    (
        "xss",
        card(
            "taint.xss",
            "Cross-site scripting",
            &["CWE-79"],
            "Attacker-supplied text is written into a page and can run script in the victim's browser.",
            "Escape the value for its output context, or use an API that does not interpret markup.",
        ),
    ),
    (
        "deserialize",
        card(
            "taint.unsafe-deserialization",
            "Unsafe deserialization",
            &["CWE-502"],
            "Deserializing attacker-supplied data can instantiate objects and run code.",
            "Parse untrusted input with a data-only format (JSON) and validate it against a schema.",
        ),
    ),
    (
        "ldap",
        card(
            "taint.ldap-injection",
            "LDAP injection",
            &["CWE-90"],
            "Attacker-supplied text can change the directory query.",
            "Escape filter values with the LDAP escaping routine or use parameterized filters.",
        ),
    ),
    (
        "xpath",
        card(
            "taint.xpath-injection",
            "XPath injection",
            &["CWE-643"],
            "Attacker-supplied text can change the XPath expression.",
            "Use parameterized XPath variables instead of concatenating the value.",
        ),
    ),
    (
        "graphql",
        card(
            "taint.graphql-injection",
            "GraphQL injection",
            &["CWE-943"],
            "Attacker-supplied text can change the GraphQL operation.",
            "Pass user values through query variables, never by string concatenation.",
        ),
    ),
    (
        "xxe",
        card(
            "taint.xxe",
            "XML external entity",
            &["CWE-611"],
            "A parser that resolves external entities can read local files or reach internal hosts.",
            "Disable DTDs and external entity resolution in the XML parser.",
        ),
    ),
    (
        "prototype",
        card(
            "taint.prototype-pollution",
            "Prototype pollution",
            &["CWE-1321"],
            "Attacker-chosen keys can modify Object.prototype and change behaviour across the app.",
            "Reject __proto__, constructor and prototype keys, or use Map / Object.create(null).",
        ),
    ),
    (
        "regex",
        card(
            "taint.regex-dos",
            "Regular-expression denial of service",
            &["CWE-1333"],
            "A pattern built from user input can take exponential time to match.",
            "Use a fixed pattern, escape user text, or a linear-time regex engine.",
        ),
    ),
    (
        "header_injection",
        card(
            "taint.header-injection",
            "HTTP header injection",
            &["CWE-113"],
            "Line breaks in a header value can add headers or split the response.",
            "Reject CR/LF in header values or encode them before setting the header.",
        ),
    ),
    (
        "cookie_poisoning",
        card(
            "taint.cookie-poisoning",
            "Cookie built from user input",
            &["CWE-565"],
            "Attacker-chosen cookie names or values can fix or overwrite a victim's session state.",
            "Set cookies from server-generated values and validate any value read back.",
        ),
    ),
    (
        "content_type",
        card(
            "taint.content-type-injection",
            "Content-Type injection",
            &["CWE-436"],
            "An attacker-chosen content type can make the browser interpret a response as active content.",
            "Set the content type from a fixed allowlist.",
        ),
    ),
    (
        "storage",
        card(
            "taint.untrusted-storage-write",
            "Untrusted data written to storage",
            &["CWE-20"],
            "Unvalidated input is persisted and will be trusted by later readers.",
            "Validate and constrain the value (type, length, allowed set) before storing it.",
        ),
    ),
    (
        "log_leak",
        card(
            "taint.sensitive-data-in-log",
            "Sensitive data in log",
            &["CWE-532"],
            "Sensitive values written to logs are readable by anyone with log access.",
            "Remove the value from the log call or mask it before logging.",
        ),
    ),
    (
        "response",
        card(
            "taint.sensitive-data-in-response",
            "Sensitive data in response",
            &["CWE-200"],
            "Internal or sensitive values are sent to the client.",
            "Return only the fields the client needs and omit secrets and internals.",
        ),
    ),
    (
        "credential_leak",
        card(
            "taint.credential-exposure",
            "Credential exposure",
            &["CWE-522"],
            "A credential flows to a place where it is stored or sent unprotected.",
            "Keep credentials out of logs, URLs and responses; store only hashes or use a secrets manager.",
        ),
    ),
    (
        "toctou",
        card(
            "taint.toctou",
            "Time-of-check to time-of-use race",
            &["CWE-367"],
            "The resource can change between the check and its use.",
            "Open the resource once and operate on the handle, or make the check and use atomic.",
        ),
    ),
    (
        "jwt",
        card(
            "taint.jwt-misuse",
            "JWT verification weakness",
            &["CWE-347"],
            "A token is accepted without verifying its signature or with an attacker-chosen algorithm.",
            "Verify with a fixed algorithm and key; never decode untrusted tokens without verification.",
        ),
    ),
    (
        "buffer_overflow",
        card(
            "taint.buffer-overflow",
            "Buffer overflow",
            &["CWE-120", "CWE-787"],
            "Attacker-controlled length or data can write past the end of a buffer.",
            "Bound the copy by the destination size and validate lengths before use.",
        ),
    ),
    (
        "format_string",
        card(
            "taint.format-string",
            "Format string",
            &["CWE-134"],
            "Attacker-controlled format text can read or write memory.",
            "Use a constant format string and pass user text as an argument.",
        ),
    ),
    (
        "idor",
        card(
            "taint.insecure-direct-object-reference",
            "Insecure direct object reference",
            &["CWE-639"],
            "A user-chosen identifier selects a record without an ownership check.",
            "Authorize the caller against the record's owner before returning or changing it.",
        ),
    ),
    (
        "injection",
        card(
            "taint.injection",
            "Injection",
            &["CWE-74"],
            "Untrusted data reaches an interpreter without neutralization.",
            "Pass untrusted values as parameters or data, never as part of the command text.",
        ),
    ),
    (
        "other",
        card(
            "taint.untrusted-data",
            "Untrusted data reaches a sensitive operation",
            &["CWE-20"],
            "Input is used without validation.",
            "Validate the value (type, range, allowed set) before it reaches this call.",
        ),
    ),
];
