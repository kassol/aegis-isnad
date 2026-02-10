# Aegis-Isnad (Molt‑Audit Protocol)
**Technical Specification — v1.1**

> **Purpose:** Aegis‑Isnad defines a portable, verifiable *attestation bundle* that binds an artifact (image, model, dataset, pipeline output, or content pack) to:
> 1) its provenance (hashes, build inputs, signers),
> 2) its *semantic intent* (what it claims to be and do), and
> 3) a runtime‑enforceable policy surface (mount/exec constraints).
>
> **Design goal:** Make “what is this?” and “what is it allowed to do?” mechanically checkable *before* and *during* execution.

---

## 1. Introduction

### 1.1 Terminology
- **Bundle**: The serialized attestation document plus referenced materials (signatures, SBOM, policy).
- **Subject**: The artifact being attested (OCI image, tarball, WASM module, model weights, etc.).
- **Predicate**: The structured claims about the subject (provenance, semantics, policy).
- **Verifier**: Software that validates schema, signatures, and policy constraints.
- **Enforcer**: Runtime component that applies constraints (mount mapping, namespace isolation, deny/allow of paths/capabilities).
- **Semantic Quarantine Layer (SQL)**: A gate that classifies and constrains subjects whose semantics are unknown, inconsistent, or high‑risk.

### 1.2 Threat Model (non‑exhaustive)
Aegis‑Isnad v1.1 is intended to mitigate:
- **Supply‑chain substitution**: artifact hash differs from expected.
- **Provenance forgery**: unsigned or improperly signed claims.
- **Semantic drift**: artifact behavior deviates from stated purpose (e.g., “dataset” contains executable payloads).
- **Runtime escape via filesystem**: subject attempts to read secrets or write outside allowed areas.

### 1.3 Non‑Goals
- Not a replacement for SBOM standards; it references them.
- Not a complete sandbox; it specifies an enforcement interface.
- Not an LLM safety policy; it provides a carrier and enforcement hooks.

---

## 2. Attestation Bundle

### 2.1 Envelope
The bundle is a single JSON document (canonical JSON recommended) or YAML equivalent.

**Content type** (recommended):
- `application/vnd.aegis-isnad.bundle+json;version=1.1`

### 2.2 High‑Level Structure
Top‑level fields:
- `apiVersion` *(string)*: MUST be `aegis-isnad/v1.1`.
- `kind` *(string)*: MUST be `AttestationBundle`.
- `metadata` *(object)*: identity, timestamps, issuer.
- `subject` *(object)*: what is being attested.
- `predicateType` *(string)*: semantic identifier for the predicate schema.
- `predicate` *(object)*: the actual claims.
- `signatures` *(array)*: one or more signatures over the envelope.
- `links` *(object)*: optional references to SBOMs, provenance docs, policy packs.

### 2.3 Canonicalization & Signing
- The signature is computed over a canonical representation of the bundle *excluding* `signatures`.
- Canonical JSON SHOULD follow RFC 8785 (JCS). If YAML is used for transport, it MUST be converted to canonical JSON before signing.
- `signatures[*].keyId` SHOULD identify a public key or certificate chain retrievable by the verifier.

### 2.4 Required Predicate Claims (v1.1)
The `predicate` object MUST include:
- `provenance`: build and source information.
- `semantics`: intended class and declared capabilities.
- `policy`: runtime enforcement directives (mount rules, read/write sets, network).

---

## 3. Bundle Schema (JSON/YAML)

### 3.1 JSON Example
```json
{
  "apiVersion": "aegis-isnad/v1.1",
  "kind": "AttestationBundle",
  "metadata": {
    "bundleId": "urn:uuid:2e3cf9a3-7c8b-4f4c-b95e-3f0e2c8a2b65",
    "issuedAt": "2026-02-10T13:20:00Z",
    "issuer": {
      "name": "Molt-Audit",
      "uri": "https://example.invalid/molt-audit"
    },
    "expiresAt": null
  },
  "subject": {
    "type": "oci.image",
    "name": "registry.example.invalid/acme/agent",
    "digest": { "alg": "sha256", "value": "..." },
    "size": 12345678
  },
  "predicateType": "https://spec.aegis-isnad.dev/predicate/v1.1",
  "predicate": {
    "provenance": {
      "buildType": "docker",
      "builder": { "id": "urn:builder:ci:gha", "version": "1" },
      "sources": [
        {
          "uri": "https://github.com/acme/agent",
          "digest": { "alg": "sha256", "value": "..." }
        }
      ],
      "materials": [
        {
          "name": "base-image",
          "uri": "docker.io/library/debian:bookworm",
          "digest": { "alg": "sha256", "value": "..." }
        }
      ]
    },
    "semantics": {
      "class": "service",
      "declaredPurpose": "HTTP API for internal inference routing.",
      "capabilities": {
        "network": "egress:restricted",
        "exec": true,
        "gpu": false
      },
      "risk": {
        "tier": "medium",
        "notes": "No filesystem write outside /var/lib/agent."
      }
    },
    "policy": {
      "runtime": {
        "engine": "oci",
        "enforcement": "must"
      },
      "mounts": {
        "mode": "allowlist",
        "rules": [
          {
            "source": "/var/lib/aegis/cache",
            "target": "/cache",
            "type": "bind",
            "readonly": false,
            "required": false
          },
          {
            "source": "/etc/ssl/certs",
            "target": "/etc/ssl/certs",
            "type": "bind",
            "readonly": true,
            "required": true
          }
        ]
      },
      "filesystem": {
        "read": ["/etc/ssl/certs", "/cache"],
        "write": ["/cache"],
        "deny": ["/root", "/home", "/run/secrets", "/proc/kcore"]
      },
      "network": {
        "mode": "deny-by-default",
        "egressAllow": ["https://api.example.invalid"],
        "dns": ["1.1.1.1"],
        "ingress": false
      }
    },
    "semanticQuarantine": {
      "state": "clear",
      "classifier": {
        "name": "aegis-sql",
        "version": "1.1"
      },
      "findings": []
    }
  },
  "signatures": [
    {
      "alg": "ed25519",
      "keyId": "did:key:z6Mkp...",
      "sig": "base64..."
    }
  ],
  "links": {
    "sbom": "https://example.invalid/sbom.spdx.json",
    "provenance": "https://example.invalid/slsa.json"
  }
}
```

### 3.2 YAML Example
```yaml
apiVersion: aegis-isnad/v1.1
kind: AttestationBundle
metadata:
  bundleId: urn:uuid:2e3cf9a3-7c8b-4f4c-b95e-3f0e2c8a2b65
  issuedAt: 2026-02-10T13:20:00Z
  issuer:
    name: Molt-Audit
    uri: https://example.invalid/molt-audit
  expiresAt: null
subject:
  type: oci.image
  name: registry.example.invalid/acme/agent
  digest: { alg: sha256, value: "..." }
  size: 12345678
predicateType: https://spec.aegis-isnad.dev/predicate/v1.1
predicate:
  provenance:
    buildType: docker
    builder: { id: urn:builder:ci:gha, version: "1" }
    sources:
      - uri: https://github.com/acme/agent
        digest: { alg: sha256, value: "..." }
  semantics:
    class: service
    declaredPurpose: HTTP API for internal inference routing.
    capabilities: { network: egress:restricted, exec: true, gpu: false }
    risk: { tier: medium, notes: No filesystem write outside /var/lib/agent. }
  policy:
    runtime: { engine: oci, enforcement: must }
    mounts:
      mode: allowlist
      rules:
        - { source: /var/lib/aegis/cache, target: /cache, type: bind, readonly: false, required: false }
        - { source: /etc/ssl/certs, target: /etc/ssl/certs, type: bind, readonly: true, required: true }
    filesystem:
      read: [ /etc/ssl/certs, /cache ]
      write: [ /cache ]
      deny: [ /root, /home, /run/secrets, /proc/kcore ]
    network:
      mode: deny-by-default
      egressAllow: [ https://api.example.invalid ]
      dns: [ 1.1.1.1 ]
      ingress: false
  semanticQuarantine:
    state: clear
    classifier: { name: aegis-sql, version: "1.1" }
    findings: []
signatures:
  - { alg: ed25519, keyId: did:key:z6Mkp..., sig: base64... }
links:
  sbom: https://example.invalid/sbom.spdx.json
  provenance: https://example.invalid/slsa.json
```

---

## 4. Semantic Quarantine Layer (SQL)

### 4.1 Rationale
Traditional attestations bind *bytes* to provenance. Aegis‑Isnad additionally binds a subject to declared *meaning* (semantic class, intent, and allowed interactions). When semantic certainty is insufficient, the subject must enter **Semantic Quarantine**.

### 4.2 Inputs
The SQL consumes:
- `subject` identity (type, digest)
- `predicate.semantics` declarations
- optional extracted signals (SBOM, strings, filetypes, model cards, policy packs)

### 4.3 Outputs
The SQL writes `predicate.semanticQuarantine`:
- `state`: `clear | quarantined | rejected`
- `reason`: short code when not clear
- `findings[]`: structured findings with severity and evidence

#### State semantics
- **clear**: declared semantics consistent with observed signals.
- **quarantined**: insufficient evidence or potential mismatch; runtime enforcement MUST harden constraints.
- **rejected**: malicious, unverifiable, or policy‑forbidden.

### 4.4 Minimum Finding Record
Each `finding` MUST include:
- `id` (stable identifier)
- `severity` (`low|medium|high|critical`)
- `summary`
- `evidence` (URIs or hashes of artifacts supporting the claim)

### 4.5 Policy Coupling
If `state=quarantined`, the enforcer MUST apply *quarantine profile*:
- deny network egress unless explicitly required for verification
- mount mode `allowlist` only
- write paths restricted to ephemeral temp (`/tmp/aegis-q`) unless policy explicitly permits otherwise
- disable privileged syscalls/capabilities (engine‑specific)

If `state=rejected`, execution MUST be blocked.

---

## 5. Runtime Enforcement (Mounting Logic)

### 5.1 Objective
Make the bundle’s policy enforceable by a runtime (OCI, containerd, runc, kata, systemd-nspawn, WASI). v1.1 defines a minimal, deterministic *mount plan*.

### 5.2 Mount Model
`predicate.policy.mounts`:
- `mode`: `allowlist | denylist`
- `rules[]`: ordered rules. Each rule has:
  - `source` (host path or volume identifier)
  - `target` (container/runtime path)
  - `type` (`bind|tmpfs|volume`)
  - `readonly` (bool)
  - `required` (bool)
  - optional `uid`, `gid`, `mode` (for tmpfs)

### 5.3 Deterministic Mount Plan (Algorithm)
The enforcer MUST:
1. **Verify** bundle signatures, schema, and subject digest.
2. **Select profile**: normal vs quarantine based on `semanticQuarantine.state`.
3. **Normalize paths**:
   - Reject non‑absolute `target`.
   - Reject `target` containing `..` segments.
   - Resolve symlinks in `source` on the host (TOCTOU mitigations left to runtime).
4. **Compute allowed writes**:
   - If `mounts.mode=allowlist`, only mount targets present in rules.
   - Writes are permitted only under `policy.filesystem.write` prefixes.
5. **Enforce denies**:
   - Any access to `policy.filesystem.deny` prefixes MUST be blocked.
   - If runtime cannot block reads reliably, it MUST avoid mounting those trees.
6. **Apply mounts** in rule order; later rules MAY override earlier ones for the same `target`.
7. **Validate required mounts**:
   - If a rule is `required=true` and the mount cannot be realized, execution MUST fail.

### 5.4 Minimal OCI Mapping
For an OCI runtime, a conforming mapping is:
- bind mounts → `spec.mounts[]` (or engine equivalent)
- readonly → `ro` mount option
- tmpfs → `tmpfs` mount type with `size=`, `mode=`

### 5.5 Audit Hooks
The enforcer SHOULD emit a runtime event log:
- `bundleId`, `subject.digest`, `policyHash`
- effective mount table
- quarantine state and findings (ids only; evidence referenced)

---

## 6. Implementation Roadmap

### v1.1 (this document)
- Bundle envelope + predicate (provenance/semantics/policy)
- SQL state machine + findings format
- Deterministic mount plan algorithm
- Example JSON schema (`bundle-schema.json`)

### v1.2 (target)
- Rego/CEL policy embedding and evaluation results
- More explicit capability model (syscalls, Linux capabilities, seccomp profiles)
- First‑class SBOM references (SPDX/CycloneDX) with digest pinning

### v1.3 (target)
- Transparency log integration (rekor‑like) and inclusion proofs
- Keyless signing support (OIDC identities)
- Remote attestation binding (TEE reports) for high assurance

---

## 7. Conformance
An implementation is **Aegis‑Isnad v1.1 conformant** if it:
- validates bundles against the schema,
- verifies at least one supported signature algorithm (ed25519 recommended),
- enforces the mount plan algorithm such that denied paths are unreachable and allowed writes are constrained,
- honors Semantic Quarantine outcomes (`clear|quarantined|rejected`).

---

## 8. License
Specify a license before public adoption. If none is provided, treat this repository as *All Rights Reserved* by default.
