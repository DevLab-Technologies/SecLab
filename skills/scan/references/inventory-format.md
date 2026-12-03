# Surface inventory format

The surface mapper writes a JSON list. Each element is one testable surface.

```json
[
  {
    "id": "api:GET /api/orders/{id}",
    "kind": "api_endpoint",
    "app": "api",
    "name": "Get order by id",
    "method": "GET",
    "path": "/api/orders/{id}",
    "auth": "user",
    "roles": ["user", "admin"],
    "params": ["id (path)"],
    "source_files": ["backend/app/routes/orders.py", "backend/app/services/orders.py"],
    "tags": ["object-access"]
  },
  {
    "id": "web:/settings/profile",
    "kind": "web_screen",
    "app": "web",
    "name": "Profile settings",
    "path": "/settings/profile",
    "auth": "user",
    "calls": ["api:GET /api/me", "api:PATCH /api/me"],
    "source_files": ["frontend/src/app/settings/profile/page.tsx"],
    "tags": ["accepts-input", "renders-user-content", "state-changing"]
  },
  {
    "id": "mobile:ProfileScreen",
    "kind": "mobile_screen",
    "app": "mobile",
    "name": "Profile",
    "route": "profile",
    "auth": "user",
    "calls": ["api:GET /api/me"],
    "source_files": ["mobile/lib/screens/profile_screen.dart"],
    "tags": ["stores-data", "sensitive"]
  }
]
```

## Rules

- `id` is stable across scans. Use `api:<METHOD> <path template>`, `web:<route>`, `mobile:<ScreenName>`. Do not include volatile data in ids.
- `kind`: `api_endpoint`, `web_screen`, `mobile_screen`. (`codebase:<app>` surfaces are added automatically; you may supply one to narrow its `source_files`.)
- `app` must match an `apps[].name` in `.seclab/config.json`.
- `source_files`: repository-relative paths of the handler/screen **and** the files that implement its security-relevant logic (service, policy, serializer, middleware specific to it). When any of these files change, the surface is re-tested. Do not list shared framework files used by everything (that would re-test every surface on every change); global middleware belongs to the `codebase` surface.
- `auth`: `public`, or the lowest role that should be able to use the surface.
- One surface per route + method for APIs. One surface per screen/route for web and mobile; modals or tabs with their own data flow may be their own surface.

## Tags

Tags decide which checks apply. Be precise; a missing tag means a check is never planned.

| Tag | Set when |
|---|---|
| `auth-flow` | login, signup, logout, password reset/change, MFA, token refresh, OAuth callback |
| `object-access` | the surface reads or changes an object identified by an id/slug the caller supplies |
| `accepts-input` | takes any user-controlled input (query, body, path, form, headers it acts on) |
| `accepts-body` | API that takes a JSON/form body that maps onto a model |
| `state-changing` | creates, updates or deletes anything |
| `renders-user-content` | displays data that another user or the URL could control |
| `file-upload` | accepts files |
| `file-access` | reads/writes server files based on input (download, export, template, path) |
| `fetches-url` | server fetches a URL or host the caller influences (webhooks, image proxy, import from URL) |
| `webhook` | receives callbacks from a third party (payment, auth, messaging, Git hosting) whose payload carries a signature |
| `redirects` | redirects to a target derived from input (`next=`, `returnUrl=`) |
| `stores-data` | mobile: persists tokens or personal data on device |
| `deep-link` | mobile: reachable via deep link / URL scheme / exported component |
| `webview` | mobile: hosts a WebView |
| `sensitive` | shows personal, financial or credential data |
