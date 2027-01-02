# document-store

The eSignature portal's **Document Service** — the platform's **single source of truth for document bytes and hashes**. It owns ingest, the canonical **SHA-256** digest (FIPS 180-4), envelope-encrypted object storage with a per-object KMS-wrapped data key, a 24-hour retention TTL with a background sweep (and a **durable** class for a document a product keeps until it releases it), ASiC-E container assembly / completion (ETSI EN 319 162-1), and a signed-PDF (PAdES, ETSI EN 319 142-1) store guarded by a one-live-document-per-chain rule.

It is a **pure byte supplier**. It computes and stores the digest once at ingest and hands it out on request; it holds every byte encrypted at rest and returns decrypted bytes only to an authorized caller. It **does not sign** and **does not call the signer** — a separate orchestrating service fetches a digest (confidential hash-only signing) or the container bytes from here and drives the signer itself. It **does not run signature validation**: on assembly it self-checks the container's digest references locally (a pure-Go integrity check, no external validation service), but the cryptographic validation verdict belongs to the orchestrator.

On upload it also **detects an existing signature** — an already-signed PDF or an ASiC-E container — so the caller can decide whether the artifact still needs signing or should go straight to validation. Detection is structural, not a cryptographic verification.

Metadata lives in one PostgreSQL schema reached **only** through `SECURITY DEFINER` procedures under an `EXECUTE`-only database role; the service never touches a table directly, and **no document byte is ever written to the database**. Cross-cutting concerns (structured logging with redaction, OpenTelemetry tracing, correlation) are wired once by the shared platform toolkit — never per-service.

---

## Where it sits

`document-store` is one service in a small signing fleet. It is the only service that holds document bytes; every neighbour that needs bytes or a digest fetches them here over the authenticated API, under an on-behalf delegated token. It shares one PostgreSQL and one object store (any S3-API store, e.g. RustFS or Scality) with its siblings, and wraps per-object data keys through a KMS.

```mermaid
flowchart LR
    subgraph Fleet["signing fleet"]
        direction TB
        PA["portal-api<br/>upload · list · download"]
        SF["signflow<br/>signing orchestrator"]
        PV["previewbyte<br/>render preview"]
        DS["document-store<br/>(this service) — byte + hash owner"]
        PG[(PostgreSQL<br/>document metadata + ACL<br/>— NO bytes)]
    end

    OBJ[("object store<br/>S3-API (e.g. RustFS / Scality)<br/>envelope-encrypted blobs")]
    KMS["KMS<br/>wraps per-object data keys"]
    SIGNER["signer<br/>(byte-free / hash-only)"]

    PA -- "ingest / read (on-behalf)" --> DS
    PV -- "read content (on-behalf)" --> DS
    SF -- "fetch digest / container bytes" --> DS
    SF -- "sign (hash or full PDF)" --> SIGNER
    DS -- "sealed bytes" --> OBJ
    DS -- "wrap / unwrap data key" --> KMS
    DS -- "procedures only" --> PG
    DS -. "document.uploaded / .deleted (broker)" .-> SF
```

Division of labour, drawn at the **byte-ownership boundary**: `document-store` owns the bytes and the canonical hash and nothing else — no signing, no orchestration, no validation verdict. `signflow` orchestrates a signature: it fetches the digest (so the signer stays byte-free on the confidential path) or the completed container bytes, calls the signer, and owns the validation call. `portal-api` and `previewbyte` read bytes on behalf of a person. The signer never sees a whole document on the hash-only path — it sees a digest. The two sides meet only at this service's authenticated HTTP surface and at the domain-event broker.

---

## HTTP surface

Everything below `/api/v1` is behind DPoP service-token authentication (audience `svc:document`) and a `documents:<level>` scope check — `read`, `write`, `grant`, and `durable` for the one act that creates storage no clock removes. Errors are RFC 9457 problem documents (`err:document:<reason>`). Liveness / readiness are unauthenticated and carry no error envelope.

| Method + path | Scope | Purpose |
|---|---|---|
| `POST /api/v1/documents` | `write` (+ `durable`) | **Ingest** (multipart `file`, optional `mime` / `preservation_class` / `retention_class` / `retention_until`): the **document gate** first (filename hygiene, size caps, structural checks on content that claims or appears to be PDF / ASiC-E — typed `422 err:document:malformedUpload` / `413` rejects; other formats stored opaque), an optional malware scan (`CLAMAV_ENDPOINT`), then canonical SHA-256 → envelope-encrypt → object store → persist a row with `retention_until = now + TTL`. An upload already carrying a signature is recorded as signed (`kind=pdf` / container) and reported via `hasSignatures`. Returns `{id, contentHash, mime, size, preservationClass, retentionClass, hasSignatures}`. `retention_class=durable` stores the document under the **product** identity instead of a person, with no TTL — it needs the `documents:durable` scope, an organisation on the token and a client listed in `DOCUMENT_PRODUCT_CLIENTS`, and it refuses `403` without all three. An optional `retention_until` (RFC3339, future, durable only) is the owner's own deadline and **is enforced by the same sweep**. A container that holds two files of one name (`a.pdf` and `./a.pdf` are one) is refused `422 err:document:malformedUpload`, with a `document.integrity_failure` security event; an ordinary ZIP is not looked at. An uploaded container is also refused this way when a file that a signature names no longer fits it or is not there, or when a name in it holds a character that turns the direction of writing. A container over the reading bounds (128 MiB unpacked; 48 MiB or 100,000 elements and attributes of signature and manifest XML) is `413 err:document:fileTooLarge`. One that holds no signature is not reported as signed, and each inner file that not every signature covers is listed with `notSignedByAll: true`; one that is a signed container itself and holds such a file has it too, with `holdsUnsignedFile: true` beside it. This is the only gated route — the internal store-back routes receive platform-produced bytes. |
| `GET /api/v1/documents` | `read` | Caller-scoped listing, keyset-paginated (`?after=`, `?limit=`). `?view=chains` collapses it to **one live-head row per document chain** (the signed artifact where one exists, else the source — never both), ordered by last action, newest first; the next page is `?after=<updatedAt>\|<chainRootId>`, both taken from the last row of this one. Expired chains are omitted unless `?includeExpired=true`. |
| `GET /api/v1/documents/{id}` | `read` | One ACL-authorized metadata row (no bytes). |
| `GET /api/v1/documents/{id}/content` | `read` | **Decrypted bytes** (re-fetch / download). Emits a GDPR personal-data-access audit event per retrieval. While the chain's **result freeze** is set, a non-source row refuses with a typed 409 (`err:document:resultFrozen`) unless the caller declares a platform conduit purpose (`?conduit=signing\|render`) — refusal is the fail-closed default; sources always serve. |
| `GET /api/v1/documents/{id}/digest` | `read` | The canonical digest for signing (no bytes) — what the orchestrator fetches for hash-only signing. |
| `GET /api/v1/documents/{id}/data-objects` | `read` | An ASiC-E container's inner data objects (name + canonical SHA-256), for registering a parallel co-signature; `notSignedByAll` marks a file that not every signature covers, or that is a signed container holding such a file. `422 err:document:changedAfterSigning` (with a security event) when a file a signature names does not fit or is not there. `413 err:document:fileTooLarge` for one over the reading bounds. `422` also if not a container, or if it holds two files of one name (`err:document:packagingFailed`, with a security event). |
| `GET /api/v1/documents/{id}/head` | `read` | A chain's **current live head** by root id — the signed artifact a co-signer must sign next (a signed PDF or a container). An uploaded already-signed document is its own root and head, so it resolves to itself, and so does a bundle once it is signed; an empty id when no signed head exists yet (sign the unsigned source). Server-authoritative: a co-signer signs this, never a stale client-supplied id. |
| `GET /api/v1/documents/{id}/chain` | `read` | **One chain as its live head**, addressed by any id in it (root or head) — the projection a document screen states: signed-ness (`hasSignatures` / `platformSigned`), preservation class, retention, the download freeze, and the head container's inner files. Answers independently of the listing (which filters and pages), so a screen never has to find its document in a list. Distinct from `/head`, which answers what a co-signer must sign next. `404` when the chain has no live row left, or the caller is not on its ACL. |
| `POST /api/v1/documents/{id}/acl` | `grant` | Grant an invited eIDAS serial standing read + co-sign access to a document's chain (held only by the workflow service; no self-grant). The serial is stored in the platform's canonical spelling; one naming no country is refused `422`. Idempotent. |
| `POST /api/v1/documents/{id}/result-freeze` | `grant` | Set/clear the chain-level **download freeze**: the workflow service locks the signed result at send and lifts it at the workflow's terminal transition. Resolved to the chain root from any of its rows. Idempotent. It takes no holder: `frozen: false` opens a held document's result too, and the hold stays. |
| `POST /api/v1/documents/{id}/signing-hold` | `grant` | **Take a document for one signing** (`{"holder": "<1 to 64 characters>", "freeze": true}` → `{"held": true}`), so that it is out in one signing at a time. `freeze` also locks the signed result; `false` leaves the lock as it is (a further round). `409 err:document:inAnotherSigning` when another signing holds it, or the result is frozen with nobody named. The problem body then has the members `holder` and `heldAt` (RFC 3339), both left out when nobody is named. The same holder again succeeds. This refusal is the only answer that names a holder. |
| `POST /api/v1/documents/{id}/signing-release` | `grant` | **Let a document go** (`{"holder": "<id>", "unnamed": false}` → `{"released": true}`; `unnamed` and `heldAt` are optional): held by this holder, or by nobody and unlocked, it ends up unheld and unlocked. With `heldAt`, the instant a refused hold named, only that one hold is ended, not a later one of the same holder. A result locked with nobody named is unlocked only with `unnamed: true`. Otherwise, and when another holds it, nothing changes and the answer is `{"released": false}`. |
| `GET /api/v1/documents/{id}/retention` | `grant` | **How long the chain's bytes stay downloadable** — the latest retention instant across the rows that still hold storage, plus how many there are (`liveRows: 0` means nothing is stored any more). Byte-free and owner-free: it answers a clock, never content or an identity. The workflow service reads it at its terminal transition, because retention rolls forward on every signing act and it cannot derive the instant itself. |
| `POST /api/v1/documents/{id}/complete` | `write` | Fill a **fileless ASiC-E** (multipart `container`) with the stored source bytes → self-check digest references → store + hash. The primary hash-only path. |
| `POST /api/v1/documents/assemble` | `write` | Build a container from uploaded `documents` + detached XAdES `signatures` (file-mode) → self-check references → store + hash. `422 err:document:packagingFailed` for two uploaded documents of one name. |
| `POST /api/v1/documents/bundle` | `write` | Package **one or more of the caller's documents into ONE unsigned ASiC-E** (the bundle — the universal at-rest form of a signing set, `status=received`) in the given order. Each is an unsigned source, a signed PDF, or an ASiC-E container that was uploaded or signed; each goes in as one file, its bytes and any signatures of its own unchanged. A bundle not yet signed is not taken (`rebundle` it). The loose rows are **absorbed** (deleted, blobs destroyed) in the same transaction. The bundle is the chain root; the first signature later merges in like a parallel co-signature. `404` for a document the caller cannot see; `422` for one the caller does not own or that is none of those. `409 err:document:outForSigning` when a source is held by a signing. |
| `POST /api/v1/documents/{id}/rebundle` | `write` | Rebuild an **unsigned** bundle in place (draft edit: add/remove/reorder) from `entries` (existing inner files by `name`, newly staged documents by `sourceId`, of the kinds `bundle` takes) under the keep-latest CAS; refreshes the inner-file manifest, absorbs the new sources. `422` on a signed container. `409 err:document:outForSigning` when the bundle, or a source to be absorbed, is held by a signing. |
| `GET /api/v1/documents/{id}/data-objects/{name}` | `read` | **Extract one inner file** out of a container on demand (the absorbed originals' only home). Streams the bytes; records the GDPR access event like a content download. Returns only an inner original — never a signature or the assembled container — but the **result freeze** applies the same as a content read: while set, an undeclared caller refuses with `err:document:resultFrozen` (409) unless it declares a purpose (`?conduit=review\|render\|signing`); `review` is the user reviewing/re-staging an original. A container that holds two files of one name hands out none of them (`422 err:document:packagingFailed`, with a security event). |
| `POST /api/v1/documents/{id}/add-signature` | `write` | Add a parallel (co-sign) signature to a stored container (multipart `signature`, a detached XAdES signature XML); keep-latest-replace in place; roll the chain's retention forward. |
| `POST /api/v1/documents/{id}/signed` | `write` | Store a finished, opaque signed document (multipart `signed`) — e.g. a PDF signed in place — verbatim against its chain. Not assembled or reference-checked; integrity is the embedded signature. The **form is checked** before storing, because the row is recorded as `kind=pdf` and everything downstream branches on it: bytes that are not PDF content are refused with `422 err:document:signedFormMismatch` (nothing stored, chain unchanged) and a high-severity `document.integrity_failure` security event. Form only — signature validity stays the signing service's answer. One live signed document per chain: when the target is itself a signed PDF (the current head, or an uploaded already-signed PDF acting as its own chain root) the result **keep-latest supersedes** it in place rather than adding a second; a fresh row is created only for the first signature on a plain source. A replacement is held to the two checks below. |
| `POST /api/v1/documents/{id}/archived` | `write` | Replace a signed head's bytes IN PLACE with its archive-timestamped form (multipart `archived`) — the same document id, refreshed (B-LT → B-LTA). Works for both signed forms (container and signed PDF); CAS-guarded, so a concurrent co-sign wins (`409`); `422` for a plain source. The upgrade is recorded on the row (`preservationClass = preservation`) in the same write as the bytes, by whichever party holding the right to sign performed it. A replacement is held to the two checks below. |
| `GET /api/v1/history` | `read` | The caller's TERMINAL chains (every row expired/deleted — storage destroyed, record remaining): one row per chain as its terminal head, owner-scoped by the uploader subject, keyset-paginated. Records are erased by the history sweep after the keep window (`document_history_retention`, default 90 days). |
| `DELETE /api/v1/history/{chainRoot}` | `write` | Erase one owned history record early (hard delete of the terminal chain's metadata). `409` while the chain is live or under legal hold. |
| `DELETE /api/v1/documents/{id}` | `write` | Remove the caller's standing access; reference-counted — the chain's bytes + data keys are destroyed only when the last participant leaves. Refused under legal hold. |
| `GET /healthz` | — | Liveness: `200` whenever the process is up. |
| `GET /readyz` | — | Readiness: `200` when the metadata store and object store are reachable, else `503` naming the failing dependency. |

**Signatures that are not taken.** `complete`, `add-signature` and `assemble` refuse a new signature that names a file by SHA-1 (`422 err:document:packagingFailed`), and a signature or container over the reading bounds (`413 err:document:fileTooLarge`). `archived` holds a container to the same two rules, judging only signatures the stored one did not have. Nothing is stored. No refusal names a file in its detail, event or log line; the request log still writes the path of `data-objects/{name}`, which holds the name. A ZIP without the strict container mark (a first entry `mimetype`, not packed, naming ASiC-E) is still recorded as a container when it has a manifest or a signature file and can be read within the bounds. It is an ordinary unsigned file when its first entry `mimetype` names another type, when it cannot be read within the bounds, or when it holds neither a signature nor a list of files.

**The right to sign.** Storing a signed form (`complete`, `signed`) or replacing one (`add-signature`, `archived`) takes `cosign` on the document's access entry, which an uploader and an invited co-signer hold; a reader, and a product on its own document, are answered `403 err:document:forbidden`.

**Replacing a signed document.** `complete`, `add-signature`, `signed` and `archived` can replace the bytes of a signed head, and two checks guard that:

- **The same document.** A container has to hold the same data objects (name and SHA-256) and every signature that was there, found by its signature value whatever the signature file is called; ZIP order, compression and what is added to a signature do not matter. A PDF has to be a PDF, no shorter than the one it replaces, with every byte that an earlier signature covers unchanged. Otherwise `422 err:document:notTheSameDocument`, a `document.integrity_failure` security event, and the stored document stays.
- **The expected head** (optional form field `expectedHash` on `complete`, `signed` and `archived`): the content hash of the document as the caller read it. When the head has another one, `409 err:document:headMoved` and nothing is stored. A signed PDF that the head already begins with, and a result given to `complete` whose signature the container already holds, are answered as stored, whatever hash was sent: the caller asks again because its first answer was lost.

Scope levels: `read` covers metadata / content / digest / listing; `write` covers ingest / complete / assemble / add-signature / signed / delete; `grant` is the workflow service's chain-invitation right.

### Declaring the levels to a membership register

A deployment that runs a membership register can have the service declare itself there at start: its service key `document-store`, its display name and its four levels (`documents:read`, `documents:write`, `documents:grant`, `documents:durable`, each with a one-sentence description). Set `MEMBERSHIP_URL` and `MEMBERSHIP_AUDIENCE` (see Configuration). The deployment's registry must grant the service's client the scope `declare:document-store` toward the register's audience, and also `declare-group:documents`, because the service's level group `documents` is not named like its service key. Without that grant the token request is refused and the service declares nothing until it is there. The declaration is sent in the background: it never delays or stops the start. A refusal is logged as an error and tried again a minute later; an accepted declaration is sent again every hour. With `MEMBERSHIP_URL` unset the service does nothing of the kind.

---

## Architecture

One application container (`App` in `app.go`) wires every dependency at startup: the metadata store, the encrypted byte store, the KMS, the domain service, inbound DPoP auth, the three audit regimes, the domain-event publisher, the retention sweep task, and, when a membership register is configured, the task that declares the service's levels to it. Each backend has an interface seam with a production implementation and an in-memory development fallback — so the same binary runs against real PostgreSQL + S3 + KMS in the fleet, or fully in-process for tests with no Docker or network.

```mermaid
flowchart TB
    subgraph AppC["App (app.go) — built once by New()"]
        Init["init(): platform setup → store → blob → kms →<br/>documents.Service → auth → audit → retention task"]
    end

    subgraph Routes["routes/ — HTTP handlers"]
        H["ingest · list · get · content · digest ·<br/>data-objects · acl · complete · assemble ·<br/>add-signature · signed · delete · health/ready"]
    end

    subgraph Core["documents/ — domain core (byte + hash owner)"]
        SVC["Service: ingest · content · replace ·<br/>extend-retention · delete · sweep · CanonicalHash"]
    end

    subgraph Deps["storage + crypto packages"]
        ST["store/<br/>document schema procedures"]
        S3P["s3/<br/>encrypted blob store (minio-go)"]
        KMSP["kms/<br/>envelope encryption (AES-256-GCM)"]
        PKG["packaging/<br/>ASiC-E assemble/complete/co-sign"]
        CAV["clamav/<br/>optional malware scan (clamd INSTREAM)"]
    end

    subgraph Aud["audit/ + tasks/"]
        AU["Recorder: GDPR-access · security telemetry ·<br/>domain events"]
        RT["retention sweep (24h TTL)"]
    end

    subgraph State["shared state"]
        PG[(PostgreSQL<br/>metadata + ACL)]
        OBJ[(object store<br/>sealed bytes)]
        KMSX["KMS"]
    end

    Routes --> AppC
    Routes --> SVC
    SVC --> ST & S3P & KMSP
    SVC --> PKG
    Routes --> AU
    RT --> SVC
    ST --> PG
    S3P --> OBJ
    KMSP --> KMSX
```

---

## Document lifecycle, end to end

Ingest of a source, its completion into a signed container by the orchestrator, and its eventual disposal — either by the 24-hour sweep or by an explicit delete. The digest is computed **once** at ingest and never recomputed; bytes are sealed before they leave the process and unsealed only for an authorized read.

```mermaid
sequenceDiagram
    participant C as caller (portal-api)
    participant DS as document-store
    participant KMS as KMS
    participant OBJ as object store
    participant PG as PostgreSQL
    participant SF as signflow

    C->>DS: POST /documents (multipart file)
    DS->>DS: SHA-256(bytes) → canonical digest
    DS->>DS: detect ASiC-E / PDF signature
    DS->>KMS: GenerateDataKey → (plainKey, wrappedKey)
    DS->>DS: AES-256-GCM seal bytes under plainKey
    DS->>OBJ: PUT sealed object (key = ULID)
    DS->>PG: document.insert (storage_ref, wrapped key,<br/>digest, retention_until = now+24h)
    DS-->>C: 201 {id, contentHash, size, hasSignatures}

    Note over SF: signing (hash-only / confidential)
    SF->>DS: GET /documents/{id}/digest
    DS-->>SF: {contentHash, algorithm: SHA-256}
    SF->>SF: obtain fileless ASiC-E from signer
    SF->>DS: POST /documents/{id}/complete (fileless container)
    DS->>DS: fill fileless with source bytes
    DS->>DS: CheckReferences (count + name + SHA-256) — fail closed
    DS->>KMS: wrap fresh data key · seal container
    DS->>OBJ: PUT sealed container
    DS->>PG: document.insert (kind=container, status=signed)
    DS-->>SF: 201 {containerId, contentHash, size}

    Note over DS: disposal — whichever comes first
    alt 24h TTL elapses
        DS->>PG: document.sweep_retention (non-hold, expired)
        PG-->>DS: refs to purge
        DS->>OBJ: DELETE sealed objects + data keys
    else explicit DELETE (last participant)
        C->>DS: DELETE /documents/{id}
        DS->>PG: document.remove_access (ref-counted)
        DS->>OBJ: DELETE sealed objects + data keys
    end
```

---

## Containers and signing chains

Two signing shapes converge here, both leaving the service byte-authoritative:

- **XAdES / ASiC-E (hash-only, confidential).** The signer only ever sees a digest. It returns a *fileless* ASiC-E container (signatures + manifest, no data bytes). `complete` fills that container with the stored source bytes, and `assemble` builds one from uploaded documents + detached signatures. Either way the service self-checks the container's digest references — the signatures must reference exactly the supplied documents by count, filename, and SHA-256 — and stores the result. This check is pure-Go and does not call any validation service.
- **PAdES (signed PDF).** The signer returns a complete signed PDF; there is no container to assemble. `signed` stores it verbatim against its chain — its integrity is the embedded signature, checked later by the orchestrator's validation call, not here. What *is* checked here is the **form**: the stored row claims `kind=pdf`, so bytes that are not PDF content are refused rather than recorded under a form nothing verified.

A **chain** is a source document plus the signed artifacts derived from it. Concurrency is resolved with keep-latest semantics:

- **One container per chain.** If two parties begin from the same source and both try to create the chain's container, only one creation wins; the loser re-resolves the winner's container and co-signs into it, producing one shared multi-signature container rather than two divergent ones.
- **One live signed PDF per chain tree.** The uniqueness is keyed on the chain root, so an uploaded already-signed PDF (a signed root) and a signed child can never both be live. A second concurrent PDF creation surfaces as `409 chain-advanced`; the caller re-resolves the current signed PDF and signs on top of it (an embedded PDF signature cannot be merged after the fact).
- **Keep-latest replace** swaps a container's bytes in place under an optimistic compare-and-set on its current hash; a chain that advanced first yields `409`, for the caller to reload and retry.

---

## Byte storage and encryption

Document bytes never live in the database and are never stored in the clear. The service uses **envelope encryption**:

1. On each write it asks the KMS for a fresh **per-object data key** (32-byte AES-256) and its **KMS-wrapped** form.
2. It seals the bytes with the plaintext data key using **AES-256-GCM** (`nonce‖ciphertext`) and writes the sealed blob to the object store under an opaque **ULID** key (`storage_ref`).
3. It persists only the wrapped data key (`encryption_key_ref`) and the `storage_ref` on the metadata row. The plaintext data key never leaves memory and is discarded after use.

On read it fetches the sealed blob, unwraps the data key through the KMS, and opens the AES-GCM envelope. The blob store is content-agnostic — it stores ciphertext and never sees a plaintext byte or a key.

The KMS is an interface seam. The development provider is a **local** AES-256 master key (from `DOCUMENT_KMS_MASTER_KEY`, base64 of 32 bytes; an ephemeral key is generated if unset — dev only, since bytes become undecryptable after a restart). Production swaps in a managed KMS (e.g. Vault transit or a cloud KMS) behind the same interface, with no change to the storage layer.

Every stored object carries a **`retention_class`** saying who decides when it goes. Under `ttl` — the default, and what every document stored before this existed carries — the service sets `retention_until` to `now + TTL` (24 hours by default). A background sweep destroys the sealed object and its data key once that instant passes (unless the row is under legal hold) and flips the row to `expired`.

Under `durable` the date is the **owner's**: it may leave it unset, and then nothing removes the document until the owner releases it, or set a deadline of its own — an organisation's data-protection policy is exactly that case — which the same sweep then enforces. So **what protects a document from the sweep is having no date, never which class it carries**: reading the class instead would turn an owner's own deadline into a suggestion. Bytes stay minimised by default; durable is a deliberate, separately granted opt-in, not the norm.

Retention is **not** the preservation class, which says how well a *signature* is preserved. A document can be signature-preserved and short-lived, or unsigned and kept for years.

---

## State and data model

**No document byte is ever persisted to PostgreSQL.** The database holds only metadata: the document rows, the per-chain access-control entries, and each container's inner-file manifest (name / media type / size — never the inner bytes).

Access is exclusively through the schema's `SECURITY DEFINER` procedures, called with a uniform JSONB request/response envelope; the service's database role has `EXECUTE`-only grants and cannot touch a table. A procedure that fails after a write re-raises a structured error the service maps back to a typed sentinel (`not_found` → 404, `legal_hold` → 409, `chain_advanced` → 409). Absence and no-access are deliberately indistinguishable (`not_found` for both) so a caller cannot probe for documents it may not see.

| Procedure | Role |
|---|---|
| `document.insert` | Persist a metadata row (source or container) and return its ULID id |
| `document.get` · `document.list` | ACL-authorized read of one row / a keyset page |
| `document.list_chains` · `document.get_chain` · `document.list_history` | The chain projection — a keyset page of live chains, ONE chain by any id in it, and the terminal-chain history. All three read the same derivation of a chain's facts, so they cannot disagree about whether a document is signed |
| `document.get_container_by_parent` · `document.get_latest_signed_pdf_by_chain` | Re-resolve a chain's current container / signed PDF (race recovery) |
| `document.replace_container_blob` | Keep-latest in-place byte swap under an optimistic CAS; on an archive-timestamp refresh the preservation class lands in the same write |
| `document.grant_acl` · `document.remove_access` | Grant / reference-counted revoke of chain access |
| `document.extend_retention` · `document.set_status` | Roll retention forward / set status |
| `document.sweep_retention` | Flip expired non-hold rows to `expired` and return the byte refs to purge |

A document row records `owner`, `kind` (`source` / `container` / `pdf`), the chain `parent_id`, the canonical `content_hash`, `mime`, `size`, `status`, `preservation_class`, `retention_class`, `retention_until` (null when nothing is scheduled to remove it), `tenant_id`, `legal_hold`, and the internal `storage_ref` / `encryption_key_ref` (both nulled once bytes are purged). The two byte-location refs are never exposed on the API projection.

An access entry binds a **chain** to a principal — the owner by token subject, or an invited co-signer by their **eIDAS serial** (identity code) in the platform's one canonical spelling, which is carried through on-behalf delegation so a co-signer matches their invited slot whichever way each side writes the code. This is how a person invited to co-sign gains read + co-sign access without being the document's owner.

---

## Configuration

Standard fleet env (`SERVER_URLS`, `SERVICE_NAME`, `ENVIRONMENT`, `LOG_*`, `METRICS_ENABLED`, `OTEL_*`, `BROKER_URL`) comes from the shared base configuration, plus:

| Env var | Default | Meaning |
|---|---|---|
| `AUTH_ISSUER_URL` / `AUTH_JWKS_URL` | — | Inbound DPoP token validation (issuer + JWKS) |
| `SERVICE_AUDIENCE` | — | Expected token audience (`svc:document`) |
| `DOCUMENT_STORE_DSN` | — | PostgreSQL DSN for the `EXECUTE`-only role. Unset ⇒ in-memory metadata store (development only). Supports the `_FILE` secret convention. Pool size comes from the DSN itself — `pool_max_conns` (pgx reads it and strips it before Postgres sees it; its default is the host's CPU count): set it explicitly to the deployment's connection budget, e.g. `?sslmode=…&pool_max_conns=4&pool_min_conns=1`. |
| `MAX_FILE_BYTES` | `26214400` (25 MiB) | Per-file upload cap (checked before read) |
| `MAX_ASSEMBLE_BYTES` | `33554432` (32 MiB) | Whole-body cap of the assemble route (several files in one request, framing included); not smaller than `MAX_FILE_BYTES` |
| `MAX_RESULT_BYTES` | `67108864` (64 MiB) | Per-file cap of what a signing service stores back (`/complete`, `/add-signature`, `/signed`, `/archived`): a signed form is larger than the upload it was made from. Not smaller than `MAX_FILE_BYTES` |
| `FILE_WRITE_TIMEOUT` | `10m` | The ceiling of the whole write of a stored file's bytes, from the moment the answer is ready, on the two routes that answer them (a document's content and an inner file of a container). Those routes do not use the server's write timeout (`SERVER_WRITE_TIMEOUT`, 10 seconds), which would cut a large file read by a caller at its own speed; they use this and `FILE_WRITE_STALL`. Must be above `0`; every other route keeps `SERVER_WRITE_TIMEOUT` |
| `FILE_WRITE_STALL` | `30s` | The window of a write of a file's bytes. The write has a deadline at the end of its window; when at least `FILE_WRITE_MIN_RATE` times the window's length in bytes have been handed to the connection since the window began, a new window begins and the deadline moves to its end, never past `FILE_WRITE_TIMEOUT`. A caller that stops reading, or reads slower than the minimum rate, is cut at the end of its window. Must be above `0` |
| `FILE_WRITE_MIN_RATE` | `16384` | The rate, in bytes per second, a reader of a file must keep up for its write to go on (see `FILE_WRITE_STALL`): a reader at or above it is served to the end or to `FILE_WRITE_TIMEOUT`, one below it is cut at the end of its window, so a handful of very slow readers cannot hold every slot for the whole ceiling. From 1 to 10485760 (10 MiB). The count is of bytes handed to the connection, so a reader is credited the socket's own buffering ahead of what it has actually read |
| `FILE_WRITES_MAX` | `16` | How many writes of file bytes may run at once, from 1 to 256. Each holds a whole decrypted file in memory (up to `MAX_FILE_BYTES`; `MAX_RESULT_BYTES` for a signed or timestamped one, `MAX_ASSEMBLE_BYTES` for a container with its inner files) until it ends, so this bounds the memory the two byte routes can be made to hold. A byte request over it is refused before the file is loaded: `503` with `Retry-After: 5` and the code `err:document:unavailable`. The slot is released when the write ends, is cut, or the request fails |
| `FILE_WRITES_PER_PERSON` | `4` | How many writes of file bytes one person may run at once, from 1 to 64, beside `FILE_WRITES_MAX`. It applies only to a token whose subject is a person, counted per subject within its tenant; a service subject (one starting with `svc:`) is counted only against `FILE_WRITES_MAX`, and an edge that reads on people's behalf presents each person's own subject. A request over it is refused as above (`503`, `Retry-After: 5`, `err:document:unavailable`) before the file is loaded, and its slot is released in the same cases |
| `DOCUMENT_RETENTION_TTL` | `24h` | Retention window applied at ingest under the default `ttl` class |
| `DOCUMENT_PRODUCT_CLIENTS` | — | Which service clients may own documents, as `client=product` pairs (`svc:example-documents=example`, comma-separated). The **product** is recorded as the owner, not the client id, so rotating or renaming that credential leaves every document it stored still owned and still releasable. A client that is not listed cannot store a product-owned document, whatever scopes it holds. Unset ⇒ the durable class is unreachable |
| `DOCUMENT_RETENTION_SWEEP_INTERVAL` | `15m` | Retention sweep cadence |
| `DOCUMENT_RETENTION_SWEEP_BATCH` | `500` | Rows purged per sweep batch |
| `DOCUMENT_HISTORY_RETENTION` | `2160h` (90 days) | How long a terminal chain's metadata record stays readable as history after its bytes are destroyed; the sweep erases older records (data minimisation). **`0` disables the erasure**, so history is kept indefinitely — a deliberate choice, not a safe default |
| `S3_ENDPOINT` / `S3_ACCESS_KEY` / `S3_SECRET_KEY` / `S3_USE_SSL` / `S3_BUCKET` / `S3_PREFIX` | — | S3-API blob store. `S3_ENDPOINT` + `S3_BUCKET` unset ⇒ in-memory blob store (development only). `S3_ACCESS_KEY` and `S3_SECRET_KEY` support the `_FILE` convention |
| `DOCUMENT_KMS_MASTER_KEY` | — | base64 32-byte AES-256 master key (dev local KMS). Unset ⇒ ephemeral dev key. Supports the `_FILE` convention |
| `SERVICE_CLIENT_ID` / `SERVICE_CLIENT_SECRET` | `svc:document` / — | Outbound DPoP service-client identity (the audit poster and the declaration to the membership register). `SERVICE_CLIENT_SECRET` supports the `_FILE` convention |
| `AUDIT_ISSUER_URL` | — | The address the service asks its own tokens at, for either outbound use (the access audit or the membership register); unset ⇒ `AUTH_ISSUER_URL`. The `iss` stays `AUTH_ISSUER_URL` |
| `ACCESS_AUDIT_URL` / `ACCESS_AUDIT_AUDIENCE` / `ACCESS_AUDIT_SCOPE` | — / `svc:access-audit` / `access-audit:write` | GDPR personal-data-access audit sink; off until the URL is set |
| `ACCESS_AUDIT_OUTBOX_DIR` | — | Optional durable outbox directory for audit records |
| `MEMBERSHIP_URL` / `MEMBERSHIP_AUDIENCE` | — / — | A membership register to declare the service's key and levels to at start; off until the URL is set. The service refuses to start when the URL is set and `MEMBERSHIP_AUDIENCE` is empty (the audience the register's tokens are asked for), or when it is set and `SERVICE_CLIENT_SECRET` is empty |
| `CLAMAV_ENDPOINT` | — | Optional clamd `host:port` for a malware scan on user-facing uploads (INSTREAM, after the document gate; `422 err:document:infectedUpload` on FOUND). Unset ⇒ the scan is skipped entirely; an unreachable scanner fails open with a warning |
| `DOCUMENT_EVENTS_TOPIC` | `document.events` | Broker topic for `document.uploaded` / `document.deleted` domain events |

Secrets follow the `_FILE` convention: a `<NAME>_FILE` (or mounted secret) is loaded as a default that an explicit env value still overrides.

`SECRET_FILE_WAIT` (default `30s`, `0` turns it off) is how long the start waits for a file named by a `<NAME>_FILE` variable that is missing or empty.

---

## Audit and events

The service participates in three regimes and produces none of the signing chain itself:

- **GDPR personal-data access** — one record per decrypted-bytes retrieval (`/content`, and an inner file through `data-objects/{name}`), with the authenticated caller as actor and the document owner (a pseudonymous internal subject, never a national id) as data subject. Optional; wired only when the access-audit sink is configured. Fail-open — an audit back-pressure never breaks a read.
- **Security telemetry** — authorization denials, cap-exceeded, integrity failures, ingest / delete outcomes, and retention sweeps.
- **Document domain events** — `document.uploaded` / `document.deleted` published to the broker (or a dev log transport when no broker is set). These are lifecycle signals; the orchestrator is the component that lands material events on the durable signing-audit chain — this service never writes it directly. The event payload carries a digest, never content.

---

## Directory layout

```
document-store/
├── app.go / config.go        — App container + configuration (backends, TTL, auth, audit)
├── auditposter.go            — outbound DPoP service token → access-audit poster
├── logtransport.go           — dev log broker transport (no BROKER_URL)
├── testing.go                — in-process test harness
├── cmd/server/               — CLI entrypoint (web default + health subcommand)
├── routes/                   — HTTP handlers + request/response DTOs
├── documents/                — domain core: ingest · content · digest · replace · delete · sweep · CanonicalHash
├── store/                    — document-schema procedure calls (postgres.go) + in-memory backend (memory.go)
├── s3/                       — encrypted-byte object store (minio-go) + in-memory backend
├── kms/                      — envelope encryption (AES-256-GCM; local dev provider)
├── packaging/                — ASiC-E assemble / complete / co-sign + reference self-check
├── clamav/                   — optional malware scan (clamd INSTREAM)
├── audit/                    — GDPR-access · security telemetry · domain events + audit drain task
└── tasks/                    — 24h-TTL retention sweep
```

---

## Development

Standard Go module (`github.com/signbyte/document-store`, Go 1.27). Every dependency, including the `gmb-lib/*` modules, is public and fetched from the network at its pinned tag — no local `replace`, no vendoring, and nothing that needs credentials or a `GOPRIVATE` setting.

```bash
go mod tidy
go build ./...
go vet ./...
go test ./...
gofmt -l .
```

The unit suite runs entirely against in-process fakes — an in-memory metadata store, an in-memory blob store, and the local KMS — so no Docker, database, or object store is needed. Point `DOCUMENT_STORE_DSN` + the `S3_*` env at real backends to exercise the production paths.

One test is heavier: `documents/integration_test.go` drives the domain core against a **live** PostgreSQL and object store with real envelope encryption. It sits behind the `integration` build tag so `go test ./...` stays hermetic, and it is run by hand once the backends are up (the file header lists the exact env):

```bash
go test -tags integration -run TestPhaseB ./documents/...
```

Continuous integration does not run it (there is no live infrastructure there) but does **compile and lint** it — `go vet -tags integration ./...` — so it cannot rot unnoticed behind the tag.

The container image is a two-stage build (`CGO_ENABLED=0`) onto a minimal rootless scratch base (`ghcr.io/wntrtech/scratch`, non-root `app` user, CA certs + tzdata), listening on port `8080`, with a `HEALTHCHECK` that runs the binary's `health` subcommand:

```bash
docker build -t document-store .
```

Apply the `document` schema migrations against PostgreSQL before running with a `DOCUMENT_STORE_DSN`.

---

## Security invariants

- **Bytes never in the database, never in the clear at rest.** Document bytes live only in the object store, sealed with AES-256-GCM under a per-object, KMS-wrapped data key; the plaintext data key never persists.
- **Bytes never in a log, trace, metric, or error message.** Domain events and audit records carry a digest and metadata, never content; unmapped errors are logged server-side and returned as a fixed problem code.
- **On-behalf access only.** Every content read is an authenticated, scope-checked, ACL-authorized call, audited as a personal-data access; access is bound by token subject, invited eIDAS serial, or the owning product-under-organisation, DB-enforced (no-IDOR — absence and no-access are indistinguishable, including for another organisation's identity reading a product-owned id).
- **Least-privilege data plane.** The database role is `EXECUTE`-only on `SECURITY DEFINER` procedures and cannot read or write a table.
- **Unavailable is not damaged.** Every route answers `503 err:document:unavailable` with `Retry-After` while the database does not answer, a route that reads a document's bytes also when the object store cannot be read, and a route that writes them also when the object store refuses the write or does not answer it in time (30 seconds and one more for every MiB). A fault in the service or its SQL stays `500`. Bytes that cannot be opened or verified are answered `500 err:document:internal` and recorded as `document.integrity_failure`.
- **A file is removed only when no record can point at it.** After a failed write the new object is removed if the database refused the call, rolled it back or was never reached. If the answer to a new write was lost, the object stays and an error line names its `object_key`. When the answer to a delete, to the retention sweep or to a replacement is lost, or the service dies between the two writes, an object stays with no line. Nothing removes such objects by itself.
- **Fail closed on integrity.** Container assembly self-checks digest references (count + filename + SHA-256) before storing; a mismatch is rejected, not stored.
- **Downloads can never run as a script.** A document can be any file type a user wants signed, so every raw-bytes download (`content`, `data-objects/{name}`) sets `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` and coerces browser-active content types (HTML/XHTML/SVG/XML) to `application/octet-stream` — the stored bytes are untouched, only the outbound header/type changes.
- **Minimised by default.** Every object carries a 24-hour TTL and is destroyed by the sweep (bytes + data key) unless explicitly held; durable retention is an opt-in preservation class.
- **The dev concessions are loud and off in production** — the in-memory backends, the ephemeral KMS key, and the user-token acceptance each warn at startup and are never the production configuration.

---

## Known limitations

- **After-TTL / confidential re-validation needs the full container.** Validation of a stored container is the orchestrator's call and requires the container bytes; once the 24-hour TTL has purged them, re-validation is unavailable until a byte-free validation path exists.
- **eIDAS serial matching is on one canonical spelling.** A grant and a co-signer's own identity code are each reduced to the identity type, the country, a hyphen and the national code with its separators removed, so ACL matching is plain equality however each side writes the code — and the country stays part of the key, so the same digits in another country are another person. A grant naming a code with no country is refused (`422 err:document:invalidSerial`): the workflow service that calls this has already resolved one from the person it invited, so a bare code here is a fault to name, not a nationality to invent.
- **Whole files are buffered in memory.** Ingest, completion, and reads read the full artifact into memory (bounded by `MAX_FILE_BYTES`, or `MAX_RESULT_BYTES` for a signed file); there is no streaming path yet, so the file-size cap is also the effective per-request memory bound.
- **Signature detection is structural, not cryptographic.** On upload the service reports that a signature *exists* (a PDF signature dictionary, or an ASiC-E manifest / signature), never that it is *valid* — validity is the orchestrator's verdict.
---

## Contributing

Bug reports and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) names the gate a
change has to pass, the invariants a change must not weaken, and the sign-off every commit carries.

Suspected vulnerabilities go through the private route in [SECURITY.md](SECURITY.md) — never a
public issue. This service holds every document byte in the platform, so that file also says which
failures we treat as most serious.

## Licence

**GNU Affero General Public License, version 3 only** — see [LICENSE](LICENSE).

This is a network service, so the clause worth knowing is the one MIT and GPL do not have: if you
run a modified version and let others interact with it over a network, you must offer those users
the corresponding source of your modified version. Running it unmodified, or modifying it for
internal use with no network users, does not trigger that.
