# Live Market & Technical Verification Report — GraphQL Shield Guard

- **Cycle:** 81 (2026-12-08 KST)
- **Domain Slug:** `graphql-api-security-auditor`
- **Status:** Stage 1 Scaffolding & Core Engine Verified

## 1. Live Browser Verification Sources
Verified via built-in browser (`AGENTCLIHUB_BROWSER_CLI`) on 2026-12-08:
1. **OWASP GraphQL Cheat Sheet** (`https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html`)
   - Confirmed OWASP guidelines for pagination, query depth/complexity limiting, authorization directives, and introspection/debug hardening.
2. **GraphQL.org Official Security Guide** (`https://graphql.org/learn/security/`)
   - Confirmed official GraphQL security architecture covering authorization, pagination, schema governance, and DoS mitigation.
3. **Market Validation**
   - Commercial GraphQL security & governance platforms (Escape.tech, Inigo.io, Apollo GraphOS Enterprise) target B2B teams with custom/high-tier SaaS pricing, creating strong demand for a lightweight, zero-dependency CI/CD GraphQL SDL linter.

## 2. Product Positioning & 8 OWASP GraphQL SDL Rules
**GraphQL Shield Guard** is a zero-dependency Python CLI + 100% client-side GraphQL SDL security auditor:
- `GQL-001` (CRITICAL): Unpaginated list fields returning `[Type]` without `first`/`limit`/`take` arguments
- `GQL-002` (CRITICAL): Sensitive `Mutation` fields missing authorization directives (`@auth`/`@hasRole`/`@requireAuth`)
- `GQL-003` (CRITICAL): Secret/PII fields (`passwordHash`, `apiKey`, `ssn`, `privateKey`, etc.) exposed on output types
- `GQL-004` (HIGH): Self-referential/recursive types without pagination or `@cost`/`@complexity` guard (DoS risk)
- `GQL-005` (HIGH): Exposed internal/debug root fields (`debug*`, `rawQuery*`, `exec*`)
- `GQL-006` (HIGH): Unbounded `JSON`/`Any` scalar in `input` or `Mutation` arguments (mass-assignment risk)
- `GQL-007` (MEDIUM): `@deprecated` without a `reason:` migration message
- `GQL-008` (MEDIUM): Missing `@rateLimit` / `@cost` / `@complexity` governance directives

## 3. Zero-Cost Online Distribution & Monetization Path
- **Free Open-Core Distribution (Cycle 82):** GitHub Public Repo (`OnTechnologyCo/graphql-shield-guard`), GitHub Release ZIP, and 100% client-side GitHub Pages GraphQL Schema Auditor.
- **Monetization:** Open-core freemium (GitHub Sponsors / Gumroad Pro Team Pack: GitHub Actions PR schema-diff blocker, SARIF export, Apollo Federation subgraph cross-service cycle detector, and custom RBAC directive policy rules).
