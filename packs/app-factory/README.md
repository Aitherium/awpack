# AitherOS App Factory (`app-factory` pack)

Composable end-to-end customer app factory pack wired directly to `AitherCommerce` (`/v1/shop/apps/*`), `AitherVeil` (`/build`), `AitherMail`, `SalesCompel CRM`, and `awshare`.

## What It Ships With Every Order
1. **Shared Base Brick (`aw-app-base`)** — Obsidian web shell, GitHub Pages CI workflow (`.github/workflows/pages.yml`), and `awshare` update metadata.
2. **Dedicated Customer Brick (`aw-<app_slug>`)** — typed, reusable brick directory (`brick.yaml`, `tools.py`, `brick.manifest.json`) that extends your reusable brick library on every paid build.
3. **One-to-Many Shared Updates** — publish one new `aw-app-base` release (`appfactory_release_base_update`) and every delivered/subscribed customer pulls the exact same byte-verified `awshare` update.

## Tools
- `appfactory_queue_list`
- `appfactory_scope_brief`
- `appfactory_build_order`
- `appfactory_publish_order`
- `appfactory_reply_customer`
- `appfactory_release_base_update`
