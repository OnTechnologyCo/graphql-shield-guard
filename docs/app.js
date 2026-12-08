(function () {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };
  const PAGINATION_ARGS_RE = /\b(first|last|limit|take|pageSize|after|before|offset)\s*:/i;
  const AUTH_DIRECTIVE_RE = /@(auth|hasRole|requireAuth|authenticated|scope|authorize|protected)\b/i;
  const COST_DIRECTIVE_RE = /@(cost|complexity|rateLimit)\b/i;
  const SENSITIVE_MUTATION_RE = /^(delete|update|create|admin|transfer|reset|grant|revoke|remove|drop)/i;
  const SENSITIVE_FIELD_RE = /^(password|passwordHash|passwd|secret|apiKey|accessToken|refreshToken|ssn|creditCard|privateKey|salt)$/i;
  const DEBUG_FIELD_RE = /^(_?debug|rawSql|rawQuery|exec|eval|internalDump)/i;

  const SAMPLE_VULNERABLE = [
    "scalar JSON",
    "",
    "type User {",
    "  id: ID!",
    "  email: String!",
    "  passwordHash: String!",
    "  friends: [User!]!",
    "  oldHandle: String @deprecated",
    "}",
    "",
    "input PatchUserInput {",
    "  payload: JSON!",
    "}",
    "",
    "type Query {",
    "  users: [User!]!",
    "  debugDump: String",
    "}",
    "",
    "type Mutation {",
    "  deleteUser(id: ID!): Boolean!",
    "  updateUser(input: PatchUserInput!): User",
    "}"
  ].join("\n");

  const SAMPLE_HARDENED = [
    "directive @auth(requires: String!) on FIELD_DEFINITION",
    "directive @cost(weight: Int!) on FIELD_DEFINITION",
    "",
    "type User {",
    "  id: ID!",
    "  displayName: String!",
    "  friends(first: Int = 20, after: String): [User!]! @cost(weight: 5)",
    "}",
    "",
    "input UpdateProfileInput {",
    "  displayName: String!",
    "}",
    "",
    "type Query {",
    '  me: User @auth(requires: "USER")',
    '  users(first: Int = 20, after: String): [User!]! @auth(requires: "ADMIN") @cost(weight: 10)',
    "}",
    "",
    "type Mutation {",
    '  updateProfile(input: UpdateProfileInput!): User! @auth(requires: "USER")',
    '  deleteUser(id: ID!): Boolean! @auth(requires: "ADMIN")',
    "}"
  ].join("\n");

  function stripComments(sdl) {
    return String(sdl || "")
      .replace(/"""[\s\S]*?"""/g, " ")
      .replace(/#[^\r\n]*/g, " ");
  }

  function extractBlocks(cleaned) {
    const blocks = [];
    const re = /\b(type|input|interface)\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{([^}]*)\}/g;
    let m;
    while ((m = re.exec(cleaned)) !== null) {
      blocks.push({ kind: m[1], name: m[2], body: m[3] });
    }
    return blocks;
  }

  function auditSdl(sdl) {
    const cleaned = stripComments(sdl);
    const blocks = extractBlocks(cleaned);
    const findings = [];

    const unpaginated = [];
    const unprotectedMut = [];
    const secretFields = [];
    const recursiveRisks = [];
    const debugFields = [];
    const unboundedJson = [];

    const fieldRe = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*(\[?\s*[A-Za-z_][A-Za-z0-9_!]*\s*\]?!?)(.*)$/;

    blocks.forEach(function (blk) {
      blk.body.split(/\r?\n/).forEach(function (rawLine) {
        const line = rawLine.trim();
        if (!line) return;
        const m = fieldRe.exec(line);
        if (!m) return;
        const fname = m[1];
        const argsStr = m[2] || "";
        const retType = m[3].trim();
        const trailing = m[4] || "";
        const baseRet = retType.replace(/[\[\]!\s]/g, "");
        const isList = retType.startsWith("[");

        if (blk.kind === "type") {
          if (isList && !PAGINATION_ARGS_RE.test(argsStr)) {
            unpaginated.push(blk.name + "." + fname);
          }
          if (blk.name === "Mutation" && SENSITIVE_MUTATION_RE.test(fname) && !AUTH_DIRECTIVE_RE.test(trailing)) {
            unprotectedMut.push("Mutation." + fname);
          }
          if (SENSITIVE_FIELD_RE.test(fname)) {
            secretFields.push(blk.name + "." + fname);
          }
          if (baseRet === blk.name && !(PAGINATION_ARGS_RE.test(argsStr) || COST_DIRECTIVE_RE.test(trailing))) {
            recursiveRisks.push(blk.name + "." + fname + " -> " + retType);
          }
          if ((blk.name === "Query" || blk.name === "Mutation") && DEBUG_FIELD_RE.test(fname)) {
            debugFields.push(blk.name + "." + fname);
          }
          if (blk.name === "Mutation" && /:\s*(JSON|Any)\b/.test(argsStr)) {
            unboundedJson.push("Mutation." + fname);
          }
        } else if (blk.kind === "input") {
          if (baseRet === "JSON" || baseRet === "Any") {
            unboundedJson.push(blk.name + "." + fname);
          }
        }
      });
    });

    if (unpaginated.length > 0) {
      findings.push({
        rule_id: "GQL-001",
        severity: "CRITICAL",
        category: "Pagination / DoS",
        message: unpaginated.length + " unpaginated list field(s): " + unpaginated.slice(0, 5).join(", ") + ".",
        remediation: "Add Relay/limit pagination arguments (first: Int = 20, after: String) to all list fields."
      });
    }
    if (unprotectedMut.length > 0) {
      findings.push({
        rule_id: "GQL-002",
        severity: "CRITICAL",
        category: "Authorization",
        message: unprotectedMut.length + " sensitive mutation(s) lack an auth directive: " + unprotectedMut.slice(0, 5).join(", ") + ".",
        remediation: "Enforce @auth / @hasRole / @requireAuth directives on all state-changing mutations."
      });
    }
    if (secretFields.length > 0) {
      findings.push({
        rule_id: "GQL-003",
        severity: "CRITICAL",
        category: "PII & Secret Exposure",
        message: secretFields.length + " sensitive credential/PII field(s) exposed on output types: " + secretFields.slice(0, 5).join(", ") + ".",
        remediation: "Remove password hashes/secrets from GraphQL output types and gate PII behind RBAC."
      });
    }
    if (recursiveRisks.length > 0) {
      findings.push({
        rule_id: "GQL-004",
        severity: "HIGH",
        category: "Query Depth DoS",
        message: recursiveRisks.length + " recursive self-referential field(s) without pagination/@cost: " + recursiveRisks.slice(0, 5).join(", ") + ".",
        remediation: "Enforce query depth limits, pagination args, and @cost/@complexity directives."
      });
    }
    if (debugFields.length > 0) {
      findings.push({
        rule_id: "GQL-005",
        severity: "HIGH",
        category: "Attack Surface",
        message: debugFields.length + " internal/debug root field(s) exposed: " + debugFields.slice(0, 5).join(", ") + ".",
        remediation: "Remove debug/raw-query fields from production schemas and disable public introspection."
      });
    }
    if (unboundedJson.length > 0) {
      findings.push({
        rule_id: "GQL-006",
        severity: "HIGH",
        category: "Input Validation",
        message: unboundedJson.length + " unbounded JSON/Any input(s) bypass GraphQL type safety: " + unboundedJson.slice(0, 5).join(", ") + ".",
        remediation: "Replace arbitrary JSON/Any scalars with strictly typed GraphQL input objects."
      });
    }
    if (/@deprecated(?!\s*\(\s*reason\s*:)/.test(cleaned)) {
      findings.push({
        rule_id: "GQL-007",
        severity: "MEDIUM",
        category: "Schema Governance",
        message: "Found @deprecated directive without an explicit 'reason:' migration path.",
        remediation: 'Specify @deprecated(reason: "Use newField instead") for safe client migration.'
      });
    }
    if (blocks.length > 0 && !COST_DIRECTIVE_RE.test(cleaned)) {
      findings.push({
        rule_id: "GQL-008",
        severity: "MEDIUM",
        category: "Cost & Rate Governance",
        message: "Schema defines no @cost, @complexity, or @rateLimit directives for query budget enforcement.",
        remediation: "Annotate expensive resolvers with @cost/@complexity or @rateLimit directives."
      });
    }

    const penalty = findings.reduce(function (acc, f) {
      return acc + (SEVERITY_PENALTY[f.severity] || 10);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some(function (f) { return f.severity === "CRITICAL"; });
    const grade = score >= 85 && !hasCritical ? "HARDENED" : score >= 50 ? "NEEDS_HARDENING" : "VULNERABLE";

    return { typeCount: blocks.length, score: score, grade: grade, findings: findings };
  }

  function renderAudit(sdl) {
    const report = auditSdl(sdl);
    const banner = document.getElementById("scoreBanner");
    const list = document.getElementById("findingsList");
    const meta = document.getElementById("metaBadge");

    while (list.firstChild) list.removeChild(list.firstChild);

    meta.textContent = "Types: " + report.typeCount;
    banner.className = "score-banner " + (report.grade === "HARDENED" ? "pass" : report.grade === "NEEDS_HARDENING" ? "warn" : "fail");
    banner.textContent = "GraphQL Security Score: " + report.score + "/100 (" + report.grade + ") · " + report.findings.length + " finding(s)";

    if (report.findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.textContent = "PASS: All 8 OWASP GraphQL Schema security checks satisfied.";
      list.appendChild(li);
      return;
    }

    report.findings.forEach(function (f) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";

      const sev = document.createElement("span");
      sev.className = "sev sev-" + f.severity;
      sev.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = f.rule_id + " · " + f.category;

      head.appendChild(sev);
      head.appendChild(title);

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("p");
      fix.className = "finding-fix";
      fix.textContent = "Fix: " + f.remediation;

      li.appendChild(head);
      li.appendChild(msg);
      li.appendChild(fix);
      list.appendChild(li);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const input = document.getElementById("sdlInput");
    document.getElementById("auditBtn").addEventListener("click", function () {
      renderAudit(input.value);
    });
    document.getElementById("loadVulnerableBtn").addEventListener("click", function () {
      input.value = SAMPLE_VULNERABLE;
      renderAudit(input.value);
    });
    document.getElementById("loadHardenedBtn").addEventListener("click", function () {
      input.value = SAMPLE_HARDENED;
      renderAudit(input.value);
    });
    document.getElementById("fileInput").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = function () {
        input.value = String(reader.result || "");
        renderAudit(input.value);
      };
      reader.readAsText(file);
    });

    input.value = SAMPLE_VULNERABLE;
    renderAudit(input.value);
  });
})();
