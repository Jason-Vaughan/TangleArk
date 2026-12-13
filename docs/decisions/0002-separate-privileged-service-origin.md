# ADR 0002: Isolate privileged services from archive content

- Status: Accepted
- Date: 2026-11-28
- Roadmap: [W1 Archive MVP](../roadmap.md#6-roadmap)

## Context

ZIM archives can contain JavaScript and must be treated as untrusted content. Serving a privileged
`/admin` or `/api` on the archive's origin would let archive JavaScript make same-origin requests
to those controls. The current Caddy routes are inert placeholders that return `503`, so they
expose no service today.

## Options considered

1. **Keep every service on path routes under one origin.** Operationally simple, but it gives
   untrusted archive JavaScript same-origin access to future service endpoints.
2. **Apply CSP or sandbox headers to archive responses.** A useful defense in depth, but liable to
   break legitimate archive content and too fragile to be the primary trust boundary.
3. **Use a separate origin and listener for privileged services.** Preserves archive compatibility
   while giving browsers a clear origin boundary.

## Decision

Keep Kiwix/ZIM article content on its own hostile-content origin. The trusted TangleArk shell,
Libraries drawer, Settings, and manager API use the trusted app origin, with Caddy reaching the
manager through a local Unix socket and no manager TCP listener. Do not attach privileged handlers or mutation CORS access to
the content origin. Reserved paths there remain explicitly unavailable or redirect only to safe,
non-mutating app routes.

Host firewall rules must expose only the listeners intended for the selected operating mode.
Strict Host validation, exact-origin CSRF enforcement, and restrictive CORS remain required on the
trusted app origin. Remote Kiwix/ZIM content must use a distinct origin. Settings itself has no user
credential, login, session, or unlock flow; the origin split and explicit publication gates are its
access boundary.

## Consequences

- JavaScript delivered from a ZIM cannot use same-origin privileges against admin or API services.
- Future deployment work must allocate and document distinct hostnames or ports.
- The Caddy configuration and smoke tests must change before either reserved service is enabled.
- CSP or sandbox headers can still be evaluated as defense in depth without being the sole boundary.
