---
url: https://frensense.friehub.cloud/architecture/checkers.md
---
# Checkers

Checkers are queries over the program graph. The current set:

| Checker | What it reports |
| --- | --- |
| Taint reachability | Source-to-sink flows for XSS, SQLi, command injection, SSRF, path traversal, IDOR. |
| Session-trust / guard bypass | Authentication guards that a flow escapes. |
| Use-after-free / double-free | Dangling use or repeated deallocation, including through wrapper functions (interprocedural allocation summaries). |
| Out-of-bounds | Indexed accesses that escape every bounding guard, judged against the value lattice. |
| Policy | Program-level rules: required calls (e.g. an authorization helper) and forbidden calls, at function or module scope. |
| Cross-runtime route join | Client requests that no served route answers: a URL a browser builds and a path a service registers disagree. |
| Learned checks | Facts learned from the corpus: sources, sinks, sanitisers, policies, merged from `.frc` bundles. |

## Cross-runtime route join

Every other checker reads one program at a time. The HTTP contract is the one
boundary two runtimes share - a browser bundle builds a URL, a service answers
it - and nothing else relates the two, so a route renamed on one side leaves a
dead endpoint on the other with no compile error and no failing test.

The rule is `http_boundary_unmatched_route` (`check.http-boundary-unmatched-route`
in the JSON report), `Hygiene` tier, warning severity. It runs in two phases,
because one program is never the whole project: the CLI scans a tree in
per-language groups, so lowering *collects* evidence per group - the routes that
group serves, the mounts it declares, the requests it makes - and the join runs
once over the merged evidence of every group.

```text
GET /api/v1/items/{id}  (client, TypeScript)   <-->   @router.get("/{id}")  (server, Python)
```

**Server side.** Each handler's registration is recorded as
`"METHOD /pattern"`: `@app.get`, `@router.post`, Express and Fastify methods,
NestJS decorators, Next.js route files (`app/api/users/[id]/route.ts` serves
`/api/users/:id`), gin, echo, chi, fiber and net/http. Static routes count too;
the check needs the served set, not only the parameterized part of it.

**Client side.** A call whose callee is in the language's HTTP-client
vocabulary (`fetch`, `axios.get`, `ky`, `got`, `requests.get`, `httpx.post`,
`urllib.request.urlopen`, `http.Get`, `resty.Get`, `reqwest::get`, ...) names a
request when its path is a same-origin absolute path. Two shapes are joined:

* **a path expression** - `fetch("/api/users")`, `axios.get("/api/users/" + id)`,
  ``fetch(`/api/users/${id}`)``. The value is resolved through the
  intermediate representation, so a concatenated or interpolated path is
  joined as a *pattern*: fixed text stays literal, every interpolated part is a
  wildcard segment. `` `/api/users/${id}` `` and `/api/users/7` are the same
  request for a `:id` route.
* **an options object** - `client.post({ url: "/api/users", responseType: "json" })`,
  the shape every generated OpenAPI SDK uses (hey-api, openapi-typescript-codegen,
  orval, axios config). Here the callee is usually not in the vocabulary at all:
  the explicit `url`/`uri` key with a local absolute path is the evidence.
  `path` is deliberately not read, because client-side routers take `{ path }`
  too and navigation is not a request.

A call matches a route when the segment counts agree, every literal segment
equals the route's, the route's dynamic segments (`:id`, `<int:id>`, `{id}`,
`[id]`, `[...slug]`) accept anything, and the methods agree - `route`-style
registrations accept every method, `@app.get(...)` only GET.

**Mount prefixes.** A router is rarely registered where it is mounted:
`@router.get("/{id}")` on an `APIRouter(prefix="/items")`, that router included
in an `api_router`, which is included under `settings.API_V1_STR`. The prefix is
not part of the registration, and it may sit in another file of the project, so
the join would see a route that names nothing and a request that carries its
full path.

Two rules recover the contract, and both stay bounded by what the project
writes:

* a request also matches a route pattern when the pattern is a *tail* of it,
  for patterns carrying at least one literal segment;
* a route pattern with **no** literal segment of its own (a router root: `/`,
  `/{id}`) is also offered once per mount prefix the project declares
  (`prefix="/items"`, `url_prefix=`, `app.use("/api", r)`, `r.Group("/v1")`),
  after which the tail rule applies.

Neither rule guesses a prefix: a request has to carry the literal the project
itself declares. A path that appears nowhere in the server is still reported.

**Silence is part of the contract.** The join runs only when the scanned
project serves something: a frontend-only tree has nothing to join against, and
reporting every request in it would be noise, not a finding.

## Object-level authorization

A value-flow walk cannot see broken object-level authorization: no dangerous
sink is called and no untrusted value reaches one. The check asks the other
question - *may this principal act on this object?* - for every object finder
the vocabulary knows (`findOne`, `get_object_or_404`, `First`, `find_by_id`)
whose **lookup key is request-derived**:

* **scoped** - the query binds an owner field to a principal
  (`findOne({ _id: id, userId: req.user.id })`);
* **guard** - a dominating branch compares the loaded record's owner with a
  principal and has a reject path. A guard that compares the owner against
  *another request value* is reported as contradicted: the caller controls
  both sides.

Only explicit arguments are lookup keys. The receiver is the table, collection
or query handle the finder runs on, so `handlers.Last()` (a slice accessor) and
`items.iter().find(p)` (an iterator search) are not object loads - matching
them by method name alone reported every Go slice helper and Rust iterator as
an unscoped lookup.

## Request objects

A request parameter is a source **as a whole**, not just its named members:
that is what keeps a value middleware parks on it (`req.customPayload =
req.body.data`) flowing into the next handler, which no member list can name in
advance. The framework also hangs its own objects off the same request, though,
and those are not the caller's:

```js
// Express, for every request:
Object.setPrototypeOf(req, req.app.request)   // req.app is the application
```

The vocabulary lists those member paths as *benign members*
(`req.app`, `req.next`, `req.route`, `res.app`, ...). A read that lands on one
stops carrying the request's taint, while a store into the request from a named
input member still does. A request object whose framework members are missing
from that list is the remaining false-positive surface for this class.

## Known precision limits

Reported findings are review-level claims about code shape. Three shapes
currently cost precision on real repositories:

* **Framework-internal sink wrappers.** A library that implements the sink
  itself - gin's static handler reading `c.Param("filepath")` and calling
  `fs.Open`, its `ExecuteTemplate` wrapper - is reported like application code,
  because the wrapper's data flow is real. Scanning a framework is not scanning
  an app. When the wrapper and the call site are both modelled the same flow
  can be reported at both.
* **Mount prefixes.** A router's prefix may live in another file, or be
  computed at runtime (`prefix=settings.API_V1_STR`). The join uses the
  prefixes the project writes as literals and falls back to tail matching;
  see [Cross-runtime route join](#cross-runtime-route-join).

## Learned facts

Bundles can contribute five kinds of facts: **Source**, **Sink**,
**Sanitizer**, **Policy**, and **Check**. Learned `unless_range_check`
requirements are satisfied by guards the value lattice proves, not by the
mere textual presence of a call.
