// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub
// Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

//! Authentication-principal and credential-context vocabulary.

/// Substring hints marking a call or principal path as an authentication
/// check (`security.authenticatedUsers.from(req)` -> `if (!user) return`).
/// Matched against the lowercased dotted call path; a hint ending in `()`
/// is also tried with the suffix appended so `auth` matches `auth()` while
/// `author` does not.
pub(crate) static BOOTSTRAP_AUTH_GUARD_HINTS: &[&str] = &[
    "authenticate",
    "isauthorized",
    "isaccounting",
    "req.user",
    "request.user",
    "g.user",
    "currentuser",
    "current_user",
    "loggedinuser",
    "requireauth",
    "checkauth",
    "ensureloggedin",
    "session.user",
    "getserversession",
    "getsession",
    "getuser",
    "getcurrentuser",
    "requireuser",
    "requirelogin",
    "requireadmin",
    "requirepermission",
    "requirerole",
    "checkpermission",
    "checkrole",
    "isadmin",
    "verifytoken",
    "verifysession",
    "authorization",
    "state.user",
    "ctx.user",
    "req.auth",
    "request.auth",
    "auth()",
    "authguard",
    "jwtguard",
    "roleguard",
    "isauthenticated",
    "requireauthentication",
    "requireauthorization",
    "checkauthorization",
    "ensureauthenticated",
    "isloggedin",
    "loggedin",
    "isauth",
    "verifyauth",
    "authmiddleware",
    "checksession",
    "requiresession",
    "req.session",
    "request.session",
    "ctx.session",
    "state.session",
];

/// Substring hints marking an enclosing function or route as credential
/// context: authentication entry points where a missing caller guard is
/// intentional.
pub(crate) static BOOTSTRAP_CREDENTIAL_CONTEXT_HINTS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "credential",
    "token",
    "login",
    "signin",
    "signup",
    "register",
    "forgotpassword",
    "resetpassword",
    "passphrase",
    "privatekey",
    "kdf",
    "apikey",
];
