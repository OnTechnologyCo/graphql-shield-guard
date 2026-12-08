# GraphQL Shield Guard

**Zero-Dependency OWASP GraphQL Schema (SDL) Security & DoS-Hardening Auditor.**

- **Live Privacy-Safe Web Auditor (100% Client-Side):** https://ontechnologyco.github.io/graphql-shield-guard/
- **Release ZIP:** https://github.com/OnTechnologyCo/graphql-shield-guard/releases/tag/v1.0.0

## Why GraphQL Shield Guard?
Standard REST rate limits cannot stop GraphQL-specific attacks like unpaginated list dumps, recursive query-depth DoS, unprotected state-changing mutations, or accidental PII/secret field exposure. `graphql-shield-guard` audits `.graphql` / `.gql` SDL schemas in CI/CD or directly in your browser with zero external dependencies.

## 8 OWASP GraphQL Schema Rules
| Rule | Severity | Category | Check |
|---|---|---|---|
| `GQL-001` | CRITICAL | Pagination / DoS | List fields `[Type]` missing `first`/`limit`/`take` pagination args |
| `GQL-002` | CRITICAL | Authorization | Sensitive `Mutation` fields missing `@auth`/`@hasRole`/`@requireAuth` |
| `GQL-003` | CRITICAL | PII & Secrets | `passwordHash`, `apiKey`, `ssn`, `privateKey`, etc. on output types |
| `GQL-004` | HIGH | Query Depth DoS | Self-referential recursive types without pagination or `@cost` |
| `GQL-005` | HIGH | Attack Surface | Exposed internal/debug root fields (`debug*`, `rawQuery*`, `exec*`) |
| `GQL-006` | HIGH | Input Validation | Unbounded `JSON` / `Any` scalar in `input` or `Mutation` arguments |
| `GQL-007` | MEDIUM | Schema Governance | `@deprecated` used without explicit `reason:` message |
| `GQL-008` | MEDIUM | Cost Governance | Missing `@cost` / `@complexity` / `@rateLimit` directives |

## Quickstart (CLI)
```bash
python cli/graphql_shield_guard.py samples/hardened_schema.graphql
python cli/graphql_shield_guard.py samples/vulnerable_schema.graphql --json
```

## Run Tests
```bash
python -m unittest discover -v
```

## License
MIT
