# Changelog

Notable changes to this service, newest first, per release. This file is written for whoever
runs the service or integrates against it.

## v0.4.3

### Which files of a container its signatures cover

- **An uploaded container says which of its files not every signature covers.** `innerFiles[].notSignedByAll` in every
  answer that lists inner files, and `dataObjects[].notSignedByAll` on `GET /api/v1/documents/{id}/data-objects`; left
  out when false. Without a signature in the container nothing is marked. **What to do:** show the mark, and ask the
  person before they sign such a file.
- **A signed container put into another container is looked into.** When a file in it is not covered by every one of
  its signatures, the container is listed with `notSignedByAll` and, beside it, `innerFiles[].holdsUnsignedFile`: in an
  uploaded container, and in a set of documents put together here, which has no signature of its own yet. The second
  field is left out when the outer signatures do not cover the inner container itself.
  - One level is looked at: a container in a container in a container is not.
  - An inner container that was changed after it was signed, or that cannot be read, is marked the same way.
  - All inner containers together are unpacked up to 512 MiB, and their signature files and file lists up to 32 MiB of
    that. One that is over it is marked.
  - A set put together before this release has no marks in what is kept until it is changed.
- **A container uploaded before this release has no marks in what is kept** (`data-objects` works them out from the
  file each time), so one with a file that not every signature covers is refused at signing and has to be uploaded
  again. **What to do:** before the deployment, look whether such a signing waits.
- **A container signed only in the CAdES form (`.p7s`) is kept as an ordinary file** (`hasSignatures: false`), with or
  without a `manifest.xml`: a signature made here covers it whole and leaves the signatures inside it as they are.
- **A container that holds both XAdES and CAdES signatures is refused:** the upload answers
  `422 err:document:malformedUpload`, `data-objects` of one stored earlier `422 err:document:changedAfterSigning`,
  and both record a `document.integrity_failure` security event.
- **What counts as a signature file is what the European validator takes for one:** under `META-INF/` at any depth,
  `signature` in the name, no `Manifest`, ending `.xml` or `.p7s`; the case of the letters counts.
- **A container that was changed after it was signed is refused.** A file that a signature names and that no longer
  fits it, or is not there: the upload answers `422 err:document:malformedUpload` and nothing is stored;
  `data-objects` of such a container stored earlier answers `422 err:document:changedAfterSigning`. Both record a
  `document.integrity_failure` security event. A container that holds signatures and none of the files they name is
  refused the same way.
- **An uploaded container without a signature is no longer shown as signed** (`hasSignatures: false`). It stays
  unchangeable, and takes its first signature as before; `/head` gives no signed head until then.
- **What to do:** upgrade the database first, so that `document.insert` takes `has_signatures`.

### Security

- **A container that holds two files of one name is refused.** A ZIP may hold `contract.pdf` twice: one of the two was
  compared with the signature, and the other could be handed out by that name. `contract.pdf`, `./contract.pdf` and
  `.\contract.pdf` are one name; letter case is kept. An ordinary ZIP that is no container is stored as before.
  - An upload of such a container answers `422 err:document:malformedUpload` and nothing is stored.
  - Assembling from two uploaded documents of one name answers `422 err:document:packagingFailed`.
  - A new form of a stored document that holds one name twice answers `422 err:document:notTheSameDocument`.
  - Each of these records a `document.integrity_failure` security event.
- **Such a container stored earlier:** no inner file is handed out, nor listed with its hash, and it cannot be
  completed, co-signed or rebundled (`422 err:document:packagingFailed`, with the same security event). Its record still
  names its files, and the whole file can still be downloaded.
  **What to do:** nothing before the upgrade. When one of these events names a stored document, do not rely on any
  reading of its inner files made before: get the document signed again from the original files.
- **Other archives that two programs could read differently** are refused as far as go-asice v1.8.0 refuses them, with
  the same security event; this release is built with it.

### Fixed

- **A source file called `mimetype`, or one whose name cannot stand in a container, is refused when it is bundled** with
  `422 err:document:notBundleable`; it was `500 err:document:internal`.
- **An OpenDocument file (`.odt`, `.ods`, `.odp`) is stored as the ordinary file it is.** It was recorded as a signed
  container (`kind` `container`, `status` `signed`) with its inner parts listed as files, because it carries a manifest
  as a container does, and a signature would have gone inside it. The type the file names of itself decides now.
  **What to do:** such a file uploaded before keeps its old record; upload it again to sign it.

### Outages, limits and names

- **Every route answers `503 err:document:unavailable` with `Retry-After` while the database does not answer**: listing,
  upload, replacing, deleting and the rest, where only the reading of a file's content did. It was
  `500 err:document:internal`. A refusal by the database stays what it was, and a fault in the service or its SQL stays
  `500`. An alert that counted `500` for a database outage sees `503`.
- **A write whose answer from the database is lost keeps its file.** Upload, replacing, bundling and the signature
  routes removed the new file after any database error, also when the database had saved the record and only the
  answer was lost: the record then pointed at a file that was gone. The new file is now removed only when it is certain
  that nothing was saved.
- **Watch for a file left without a record.** Nothing clears such files by itself, and they hold people's documents.
  An error line names one in `object_key` (the object in the store is `S3_PREFIX` followed by that key) where it is
  known: a new file whose record may or may not have been saved, a file that could not be removed, a write the file
  store never answered, and what is left while the service stops. **Not every such file has a line:** when the
  database's answer to a delete, to the retention sweep or to a replacement is lost, or the service dies between
  writing a file and saving its record, the old or new file stays unnamed. Nobody can open it through the service, as
  its key stood only in the record. **What to do:** alert on error lines that carry `object_key`, and remove an object
  no record holds as its storage reference; comparing the store's objects with the records finds the unnamed ones.
- **While the file store refuses a write, or does not answer it in time, the upload, replacing, bundling and signature
  routes answer `503 err:document:unavailable` with `Retry-After`** and save nothing. It was
  `500 err:document:internal`, or no answer at all. A write may take 30 seconds and one more for every MiB of the file.
- **A stop of the service no longer waits for removals from a file store that does not answer.** The keys that are left
  are written to the log, and the retention sweep takes no further batch.
- **No refusal writes a file's name into a security event, a log line or the answer's detail**, as a name may hold a
  person's name and number. **The exception is the request log for `data-objects/{name}`**, which writes the path, and the name is in it. A refused name with a turning character is told by the character (`U+202E`). A reader of
  those events and details gets the reason without the name.
- **The upload's answer says `hasSignatures: true` for every container stored as signed**, also one without the strict
  mark, for which it said `false`.
- **A container stored before the bounds, and over them, still takes its archive timestamp.** A new signature by SHA-1
  is refused there too.
- **The route for a timestamped form (`archived`) holds a container to the rules of the other signature routes:** over
  the reading bounds it is `413 err:document:fileTooLarge`, and a signature that was not in the stored container and
  names a file by SHA-1 is `422 err:document:packagingFailed`. Signatures that stood before are not judged. A PDF is as
  before.
- **A container with a signature file between 32 and 48 MiB can be signed again**: it was taken at the upload, and the
  new signature was then refused as `notTheSameDocument` with a high-severity event.
- **An uploaded container that holds a name with a character that turns the direction of writing is refused**
  (`422 err:document:malformedUpload`, with a `document.integrity_failure` security event): such a name can show a false
  ending. The same holds for a container assembled here and for a new form of a stored one that brings such a name in. A
  container stored before is read and signed as before.
- **A new signature that names a file by SHA-1 is refused** with `422 err:document:packagingFailed` by `complete`,
  `add-signature` and `assemble`, and nothing is stored; before, it was stored. A container already signed that way is
  still taken. **What to do:** a signer that makes such signatures has to move to SHA-256.
- **A container with too much in it is refused with `413 err:document:fileTooLarge`**: one that unpacks to more than
  128 MiB, or whose signature files and manifest hold more than 48 MiB or 100,000 XML elements and attributes. This
  holds for uploads and new signatures, and for reading the files of a container stored before (`data-objects`, which
  answered `422`). It records no integrity event. A ZIP without the strict container mark (a first entry `mimetype`, not packed, naming ASiC-E) is still recorded as a container when it has a manifest or a signature file and can be read within the bounds. It is an ordinary unsigned file when its first entry `mimetype` names another type, when it cannot be read within the bounds, or when it holds neither a signature nor a list of files.
- **A PDF form with an empty place to sign is no longer taken as signed**, and a PDF is no longer parsed at the upload.
- **go-asice v1.8.0** (was v1.7.0), **go-docgate v1.0.9** (was v1.0.8), **go-authbyte v0.58.0** (was v0.54.0),
  **go-gdpr-audit v1.6.0** (was v1.5.0), **go-sec-events v1.6.0** (was v1.5.0) and **pgx v5.14.1** (was v5.13.0).

## v0.4.2

### Fixed

- **A database or file store that cannot be read is no longer answered as a damaged document.** Every route that reads a
  document's bytes now answers `503 err:document:unavailable` with `Retry-After` (it was `500 err:document:internal`)
  and logs the cause. The content route no longer records a `document.integrity_failure` security event for an outage.
  A client that treats `503` as "try again" needs no change; an alert that counted `500` on these routes sees `503`.
- **Damaged content raises `document.integrity_failure` on every route that reads it**, not on the content route alone:
  the inner-file reads, completing and co-signing, adding a signature, storing a signed or archive-timestamped form,
  bundling and rebundling. The answer is `500 err:document:internal`. Posting an archive timestamp to a damaged source
  document answers that, where it answered `422 err:document:notSigned`.

### Security

- **A refused request is no longer written into the log.** A request the server refuses before it is routed (a space in
  its target, a header without a colon, a bad `Content-Length` and the like) was logged with its raw bytes: query,
  referrer, `Cookie` and `Authorization` included. That text now reads `[REDACTED]`.
  **What to do:** logs already written still hold it. Look for `error when reading request headers` and `contents:`,
  remove those lines or restrict who reads them, and treat tokens and cookies found there as exposed.

### Changed

- **go-platform-kit v1.20.0** (was v1.18.0).
- **The query of a request is no longer in the request log:** the access line and `url.full` carry the path alone, there
  is no `url.query`, and the referrer keeps its origin and path only. A dashboard or a search that reads a query from the
  request log finds nothing. Requests are handled as before, and traces are unchanged.
- **The start waits for secret files that are not there yet.** Every file named by a `<NAME>_FILE` variable has to exist
  and hold something before the configuration is read, for 30 seconds at most; `SECRET_FILE_WAIT` changes it and `0`
  turns it off. The variables waited for are named on standard error. A file that never comes is read as not set, as
  before, only half a minute later, so a deployment that only looks whether the container runs learns of a missing
  secret later. The `health` command never waits.

## v0.4.1

### Added

- **A document is out in one signing at a time.** `POST /api/v1/documents/{id}/signing-hold`
  (`{"holder": "<id>", "freeze": true}`) takes a document for one signing and locks its signed result when `freeze` is
  true; when another signing holds it, or its result is frozen with nobody named, the answer is
  `409 err:document:inAnotherSigning`, with the members `holder` and `heldAt` when a holder is named.
  `POST /api/v1/documents/{id}/signing-release` (`{"holder": "<id>"}`, optionally `"unnamed": true` and `"heldAt"`,
  the instant a refused hold named, to end that one hold) lets it go. It
  answers `{"released": false}`, changing nothing, when another signing holds it, or when the result is frozen with
  nobody named and `unnamed` is not set. Both take the `grant` level and a holder of 1 to 64 characters. No other
  answer and no log line names the holder. Run this release together with the platform database release v0.36.0.
- **`POST /api/v1/documents/{id}/result-freeze` stays as it was,** for a workflow service that does not take the hold.
  A body without `frozen` is now answered `422`; before, the request failed inside the service.
- **A document that is out for signing cannot be changed.** `POST /api/v1/documents/bundle` and
  `/{id}/rebundle` answer `409 err:document:outForSigning` when the bundle, or a source they would absorb, is held by
  a signing; before, the document that had been sent was changed or deleted. Needs the platform database release
  v0.36.0.
- **`expectedHash` on the routes that replace a signed document** (`POST /api/v1/documents/{id}/archived`,
  `/signed` and `/complete`, an optional form field): the content hash of the document as the caller read it. When the
  document has another one by the time it would be replaced, the answer is `409 err:document:headMoved` and nothing is
  stored. Without the field the routes answer as before.

### Changed

- **Storing a signature, or replacing a signed file, takes the right to sign** (`cosign`) on the document, not only the
  right to read it: `complete`, `add-signature`, `signed` and `archived` answer `403 err:document:forbidden` without it,
  store nothing and record an `authz.denied` security event. A product holds its own documents to read and release them,
  so it cannot store a signed file on one; before, the file was stored and the answer was `404`. The rule is enforced in
  the database procedures too: run this release together with the platform database release that has it.
- **A file that a signing service stores back has a size limit of its own**, `MAX_RESULT_BYTES` (64 MiB unless set; not
  smaller than `MAX_FILE_BYTES`, or the service refuses to start), on `complete`, `add-signature`, `signed` and
  `archived`. Until now the upload limit applied, so a large upload could be taken and its signed form refused. A
  deployment that has raised `MAX_FILE_BYTES` above 64 MiB has to set it.
- **go-gdpr-audit v1.5.0.** A record of access to personal data is no longer given up while the access audit is away: it
  is sent again after a wait that grows to 5 minutes, without a maximum. One that the access audit refuses as invalid is
  set aside and logged once.
- **go-platform-kit v1.18.0.** In a logged address the values of `state`, `code`, `nonce`, `ticket`, tokens and other
  sign-in parameters read `[REDACTED]`; their names stay.
  A request's trace no longer carries the caller's address; the request log keeps it (`source.ip`).
- **A signed document is only replaced by the same document.** Before the old bytes go, a container has to hold the
  same data objects (name and SHA-256) and every signature that was there (by its signature value), and a PDF has to be a
  PDF, no shorter than the one it replaces, with every byte that an earlier signature covers unchanged; otherwise `422 err:document:notTheSameDocument`, a `document.integrity_failure` security event, and the
  stored document stays. It applies to co-signing, adding a signature and storing an archive timestamp. Because the
  stored bytes are now read for the comparison, storing an archive timestamp on a document whose bytes were already
  removed answers `410 err:document:gone`.

### Fixed

- **A request that is being served when the service stops ends well.** The store was closed before the server, so those
  requests failed at every deployment.
- **A finished container sent again to `complete` is answered as stored** and nothing is written. Before, the same
  signature was merged into the container a second time.
- **A signed PDF that is sent again is answered as stored** (`201`, the chain's signed document) and nothing is written: a
  caller whose first answer was lost learns that the signature is in. It stays so after something was added to the
  document, such as an archive timestamp.
- **A chain whose first document is a signed container now has that container as its head**
  (`GET /api/v1/documents/{id}/head`): a bundle signed in place and an uploaded container were answered as not signed.
  The rule lives in the database procedures, so it needs the platform database release v0.36.0; this release brings
  only the development in-memory store in line with it.
- **A client that is listed as a product now reads, lists and deletes what it uploaded in its own name.** A client in
  `DOCUMENT_PRODUCT_CLIENTS` whose token names an organisation could upload without `retention_class=durable` and was
  then told the document does not exist. The rule lives in the database procedures, so the fix needs the platform
  database release v0.36.0; this release brings only the development in-memory store in line with it.

## v0.4.0

### Changed

- **go-authbyte v0.50.0** (was v0.47.1): the proof check honours `X-Forwarded-Proto` and `X-Forwarded-Host` only from a proxy the service trusts (`REVERSE_PROXY_TRUSTED_IPS`, judged on the connection's own peer). A deployment behind a TLS-ending proxy must list that proxy there, or bound calls are refused with `invalid_dpop_proof`. golang.org/x/net v0.65.0 and golang.org/x/crypto v0.62.0. Built with Go 1.27.5.
- **Azugo v0.53.2** (was v0.50.2), with go-platform-kit v1.16.0 and go-authbyte v0.54.0. Behind a proxy, forwarded
  values (`X-Forwarded-For`, `-Host`, `-Proto`) are taken from the nearest `REVERSE_PROXY_LIMIT` proxies only
  (default 1): a deployment with more than one proxy in front must set it, and `0` now means none (it meant no limit).
  A proxy listed by address in `REVERSE_PROXY_TRUSTED_IPS` stays trusted after the client's address is read.
- **The trace span of an outgoing call is named by its method alone** (`GET`, was `HTTP GET`): a filter or dashboard
  that names the old form needs the new one.
- A request line that carries a fragment (`/path#part`) is refused with `400` before any handler runs.

## v0.3.0

### Fixed

- **A large file read slowly is no longer cut.** The two routes that answer a stored file's bytes, a document's
  content (`GET /api/v1/documents/{id}/content`) and an inner file of a container
  (`GET /api/v1/documents/{id}/data-objects/{name}`), were written under the server's own write timeout
  (`SERVER_WRITE_TIMEOUT`, 10 seconds by default). A caller that copies the file onward as it reads it, as the
  platform's edges now do, reads at the speed of its own reader, so the download of a large file was cut at 10
  seconds. These two routes now answer the file as a stream of pieces of at most 64 KiB, with the file's length as
  `Content-Length`, and give the write a deadline of their own that moves only while the reader keeps up a minimum
  rate; no other route changes. **Deploy this version before the services that read files from it are moved to streaming**: on an older
  store a slow download is still cut after about 10 seconds.

### Added

- **`FILE_WRITE_STALL`** (default `30s`, must be above `0`): the window of a write of a file's bytes. The write has a
  deadline at the end of its window; when at least `FILE_WRITE_MIN_RATE` times the window's length in bytes have been
  handed to the connection since the window began, a new window begins and the deadline moves to its end. A caller
  that stops reading, or reads slower than the minimum rate, is cut at the end of its window.
- **`FILE_WRITE_MIN_RATE`** (default `16384` bytes per second, from 1 to 10 MiB): the rate a reader must keep up. A
  reader at or above it is served to the end or to `FILE_WRITE_TIMEOUT`; one below it is cut at the end of its window,
  so a few very slow readers cannot hold every slot for the whole ceiling. Bytes are counted when handed to the
  connection, so a reader is credited the socket's own buffering ahead of what it has read.
- **`FILE_WRITES_PER_PERSON`** (default `4`, from 1 to 64): how many writes of file bytes one person may run at once,
  beside the whole's cap. It applies only to a token whose subject is a person, counted per subject within its
  tenant; a service subject (`svc:...`) is counted only against `FILE_WRITES_MAX`, and an edge that reads on people's
  behalf presents each person's own subject. A request over it is refused like one over the whole's cap, before the
  file is loaded, and the count is released in the same cases.
- **`FILE_WRITE_TIMEOUT`** (default `10m`, must be above `0`): the ceiling of the whole write, which the deadline
  never moves past. It never changes `SERVER_WRITE_TIMEOUT`, which stays the limit of every other route. Raise it if
  files are read over a slower link than the default allows for.
- **`FILE_WRITES_MAX`** (default `16`, from 1 to 256): how many writes of file bytes may run at once. Each holds a
  whole decrypted file in memory until it ends (up to 25 MiB, or a container of up to 32 MiB with its inner files), so
  without a cap one caller could hold the store's memory by opening many slow reads. A byte request over the cap is
  refused before the file is loaded, `503` with `Retry-After: 5` and the problem code `err:document:unavailable`; the
  caller asks again shortly. A slot is released when the write ends, is cut, or the request fails.

## v0.2.1

### Fixed

- **A large upload is no longer lost when the service asks its caller for a fresh nonce.** When a caller's proof
  carried no nonce or a stale one, the service answered with the nonce challenge before reading the file, and for a
  body above 256 KiB the connection was then closed, so the caller could lose the answer and report an unreachable
  store instead of repeating the upload. The service now reads the body first, and the caller repeats the upload
  with the nonce. This comes with go-authbyte v0.47.1, which the service now runs on.

### Added

- **`DPOP_CHALLENGE_DRAIN_LIMIT`** (bytes, default 64 MiB): the most of a request body that is read before a nonce
  challenge is answered; `0` turns the reading off. The default is above this service's own limits (`MAX_FILE_BYTES`
  25 MiB, `MAX_ASSEMBLE_BYTES` 32 MiB); raise it if those are raised above it.

### Changed

- **A caller that holds a token without its key is refused, no longer challenged.** A proof without a nonce is asked
  for one only after the proof's key has been matched to the token.

## v0.2.0

### Added

- **The service can declare its levels to a membership register.** A deployment that runs one sets
  `MEMBERSHIP_URL` (the register's root address) and `MEMBERSHIP_AUDIENCE` (the audience its tokens are asked for);
  at start the service then sends the register its service key `document-store`, its display name and its four levels
  (`documents:read`, `write`, `grant` and `durable`), as itself, so the levels no longer have to be written into the
  register by hand. The service runs on go-authbyte v0.43.0, which asks the declaration's token for one more scope
  per level group not named like the service key. Before running this release against a membership register, the
  deployment's registry must grant the service's client the scopes `declare:document-store` and
  `declare-group:documents` toward the register's audience; without the second, the token request is refused and
  nothing is declared. The declaration is sent in the background and never delays or stops the start; a
  refusal is logged as an error and tried again a minute later, and an accepted declaration is sent again every hour.
  The service refuses to start when `MEMBERSHIP_URL` is set and `MEMBERSHIP_AUDIENCE` or `SERVICE_CLIENT_SECRET` is
  empty. With `MEMBERSHIP_URL` unset nothing changes.
- **`AUDIT_ISSUER_URL` serves both outbound uses.** It is the address the service asks its own tokens at, for the
  access audit and for the membership register alike; unset, it is the issuer address as before. One outbound client
  serves both uses and exists only when either is configured.

### Changed

- **Libraries updated:** go-authbyte v0.42.0. Which scope level a route requires does not change.
- **Built with Go 1.27.4.** Runs on azugo v0.50.2 and the newest releases of its libraries.
- **Request bodies are held to the framework's limit.** A body over the limit answers 413 as `application/problem+json`;
  the default limit is 4 MiB. The upload routes ingest, complete, add-signature, signed and archived take a body up to
  `MAX_FILE_BYTES` (25 MiB unless set) plus 64 KiB for the multipart framing. The assemble route, which takes several
  files at once, holds the whole body to the new setting `MAX_ASSEMBLE_BYTES` (32 MiB unless set; it may not be smaller
  than `MAX_FILE_BYTES`, or the service refuses to start). No separate server body-size setting is needed for uploads.
  A malformed multipart body answers 400.

## v0.1.5

### Security

- **Access records and correlation ids keep their own request's values** (`go-gdpr-audit` v1.1.8, `go-platform-kit`
  v1.11.6). An access record queued while the access audit was unreachable, and the correlation id carried on
  traces, audit records and background calls, could name another request's document, person or id. Both libraries
  now keep copies of their own.

### Fixed

- **`DOCUMENT_STORE_DSN_FILE` now works.** The README said the connection string supported the `_FILE`
  convention, but the service read only the plain setting. It now reads the file when `DOCUMENT_STORE_DSN` is not
  set; a set `DOCUMENT_STORE_DSN` still wins. If the file is named but missing or empty, the service refuses to start
  instead of falling back to the non-durable in-memory store.

### Added

- **`S3_ACCESS_KEY_FILE`.** The blob store's access key, half of its credential, can be read from a file as the secret
  key already could.

### Changed

- **Libraries updated, and the service now builds with Go 1.27.3:** azugo v0.40.2, go-authbyte v0.32.0,
  go-gdpr-audit v1.1.8, go-platform-kit v1.11.6 and go-sec-events v1.2.3, with the other dependencies at their
  current releases. Nothing about the API, the configuration or the database changes.

## v0.1.4

A security release. **The service now builds with Go 1.27.2**, and its libraries move to their Go
1.27.2 releases. Nothing about the API, the configuration or the database changes.

### Changed

- **Go 1.27.2** (was 1.27.0), both in `go.mod` and as the image's default build toolchain
  (`ARG GO_VERSION` in the `Dockerfile`). Go 1.27.2 and `golang.org/x/net` v0.60.0 fix
  vulnerabilities that this service's code reaches under 1.27.0: `govulncheck` found nine it calls,
  GO-2026-6603, -6605, -6607, -6608, -6610, -6611, -6612, -6613 and -6617, in `net/http`,
  `crypto/tls`, `net/textproto` and `golang.org/x/net`. Under the new set it finds none. **Rebuild
  the image to pick the fixes up**; an image built before this change still carries them.
- **Libraries:** `go-authbyte` → v0.29.1 (from v0.23.1), `go-platform-kit` → v1.11.4,
  `go-sec-events` → v1.2.2, `go-gdpr-audit` → v1.1.6, `go-docgate` → v1.0.5, `go-asice` → v1.6.3,
  azugo → v0.40.0, `fasthttp` → v1.75.0, plus 46 indirect modules with them. The go-authbyte
  releases in between add features this service does not use, with one visible change: when the
  authorization server refuses a token request, the error no longer repeats the server's answer, so
  a log line built from that error stops carrying it (the message is now
  `the token call responded <status>`). None of azugo v0.40.0's behaviour changes reaches this
  service: it sets no cookies, issues no redirects after a non-GET request, makes no outbound calls
  through azugo's HTTP client and implements no azugo cache.

### Notes

- The image build now caches Go modules and compiled packages between builds. The binary is built by
  the same command with the same flags; only the build's layer order and caches changed.
- CI's linter moved to golangci-lint v2.14.0. The earlier release cannot read Go 1.27.2's compiled
  standard library and stops before linting anything.
- The gate is green on Go 1.27.2, with the `integration` build tag for vet and the linter as CI uses
  it: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`, golangci-lint v2.14.0,
  `go test -race` with **0 races**; `govulncheck` reports **no vulnerabilities found**.

## v0.1.3

### Added — a document can be stored until its owner releases it, owned by a product

`POST /api/v1/documents` accepts **`retention_class`**: `ttl` (the default, and byte for byte what this
route did before) or `durable`. A durable document is owned by the **product** that stored it, acting for
one organisation, and nothing removes it until that product deletes it.

```http
POST /api/v1/documents
Content-Type: multipart/form-data; boundary=--b

----b
Content-Disposition: form-data; name="file"; filename="drawing-rev-c.pdf"
Content-Type: application/pdf

%PDF-1.7…
----b
Content-Disposition: form-data; name="retention_class"

durable
----b--
```

```json
{
  "id": "01K5C8Q7YQ4ZB0W5M2TJ7H9N3R",
  "contentHash": "n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=",
  "mime": "application/pdf",
  "size": 184320,
  "preservationClass": "none",
  "retentionClass": "durable",
  "hasSignatures": false
}
```

Reading it back now carries both fields, and `retentionUntil` is **`null`** when nothing is scheduled to
remove the document:

```json
{
  "id": "01K5C8Q7YQ4ZB0W5M2TJ7H9N3R",
  "owner": "product:example:01K3YB8N7QW4T2MJ6RX5D0C9AF",
  "tenantId": "01K3YB8N7QW4T2MJ6RX5D0C9AF",
  "retentionClass": "durable",
  "retentionUntil": null,
  "legalHold": false
}
```

**Three things have to be true to store one**, and each has its own refusal:

| | |
|---|---|
| the token holds the new **`documents:durable`** scope | else `403 err:document:forbidden` |
| the token names an **organisation** (the `tenant` claim) | else `403 err:document:forbidden` |
| the client is listed in **`DOCUMENT_PRODUCT_CLIENTS`** | else `403 err:document:forbidden` |

`documents:write` keeps its present meaning, so nothing that exists today moves. The separate scope
exists because storing a document no clock removes should be a grant somebody makes deliberately, not
something every uploader silently holds.

### Added — an owner may bound how long it keeps a document

`durable` does **not** mean *no date ever* — it means *the owner decides the date*. An organisation whose
own data-protection policy says "one year" passes `retention_until` (RFC3339) alongside
`retention_class=durable`, and **that date is enforced**: the same sweep that removes an expiring
document removes a durable one once its own date passes. A retention limit that depended on the caller
coming back to act on it would be a promise, not a control.

A date that is already in the past is refused (`400 err:document:invalidRetentionUntil`) rather than
stored — under an enforced date it would mean *delete at the next sweep*. A date sent without
`retention_class=durable` is refused the same way, instead of being silently ignored. An unknown class is
`400 err:document:invalidRetentionClass`.

### Added — `DOCUMENT_PRODUCT_CLIENTS`

Which service clients may own documents, as `client=product` pairs:

```
DOCUMENT_PRODUCT_CLIENTS=svc:example-documents=example
```

The **product** is what is recorded as the owner, not the client id, so rotating or renaming that
credential leaves every document it stored still owned and still releasable. A client that is not listed
cannot store a product-owned document, whatever scopes it holds. Unset, nothing changes for anyone.

### Changed — a product-owned document is invisible outside its own organisation

A read, a byte fetch or a delete of a product-owned document answers **`404 err:document:notFound`** to
another organisation's identity, to a person's token, and to any client that is not its owner — with the
same body a document that was never stored gets, down to the field. A `403` there would confirm the id
exists.

Release is the owning product's own `DELETE /api/v1/documents/{id}`: bytes destroyed, row terminal, and
`409 err:document:legalHold` still refuses under hold. **Who among an organisation's people may delete an
attachment is the calling product's decision, not this service's** — this service authorizes the product
and knows nothing about a product's own roles.

### Changed — `retentionUntil` can be null in every document response

`GET /api/v1/documents/{id}` and the listing render `"retentionUntil": null` for a document with no date
scheduled. The field is present and null rather than omitted, because "no date" is a fact about the
document and a missing field reads as "not told". An integrator that parses it as a required instant
needs to accept null.

## v0.1.2

### Changed — a chain grant is stored in one canonical spelling of the identity code

`POST /api/v1/documents/{id}/acl` now rewrites the `serial` it is given to one spelling before
storing it: the identity type, the country, a hyphen, and the national code with its separators
removed. A co-signer's own identity code is reduced the same way before it is matched. So a grant
written `PNOLV-XXXXXX-XXXXX` is matched by a co-signer whose token carries `PNOLV-XXXXXXXXXXX`, and
the other way round — which they previously were not.

```http
POST /api/v1/documents/{id}/acl
Content-Type: application/json

{ "serial": "PNOLV-XXXXXX-XXXXX", "rights": ["read", "cosign"] }
```

The entry is stored against `PNOLV-XXXXXXXXXXX`. The country stays part of the key, so the same
eleven digits in another country belong to another person and match nothing.

**A `serial` that names no country is now refused** — `422 err:document:invalidSerial`, repeating no
identity code back. The workflow service that calls this route has already resolved a country from
the person it invited, so a bare code arriving here means that resolution did not happen: it is a
fault to name, not a nationality to invent.

### Changed — the metrics endpoint no longer offers OpenMetrics

A scraper that asked for the OpenMetrics format by sending `Accept: application/openmetrics-text`
used to be answered in it, with the `# EOF` terminator that format requires. This service now
answers in the Prometheus text format whatever the scraper asks for, and writes no `# EOF`:

```http
GET /metrics
Accept: application/openmetrics-text

200 OK
Content-Type: text/plain; version=0.0.4; charset=utf-8
```

**The metric names, labels and values are unchanged**, so Prometheus — and anything else that
accepts the plain-text exposition format — needs nothing done. Two setups need a look: a scrape
configuration that *requires* the OpenMetrics content type, and a check that reads a missing
`# EOF` as a truncated scrape. Both need their expectation relaxed.

The endpoint itself is unchanged otherwise: still `/metrics` (or `METRICS_PATH`), still enabled by
default, and still answered only for trusted addresses (`METRICS_TRUSTED_IPS`, `127.0.0.1` by
default) — so if nothing scrapes this service, there is nothing to do. The change arrives from the
web framework this service is built on rather than from a change of its own, carried in with the
shared libraries below.

### Notes

- The shared libraries moved to their current releases — the auth client at v0.21.0 and the
  platform kit at v1.11.2 — which carried the web framework, the HTTP stack and the JOSE library up
  with them. No endpoint, field, error or setting of this service changed, and no configuration
  needs touching. The move also clears two published advisories in the cryptography library this
  service depends on; a third has no fix available yet and was already present before the move, and
  the vulnerability scanner reports nothing this service's own code can reach.

### Changed — the shared libraries move to their current releases

`go-platform-kit` v1.11.3, `go-authbyte` v0.23.1, `go-docgate` v1.0.4, `go-asice` v1.6.2,
`go-gdpr-audit` v1.1.5 and `go-sec-events` v1.2.1. No endpoint, field, error or setting changes with
them, nothing in your configuration needs touching, and this service's own behaviour is unchanged —
the upload gate admits and refuses exactly what it did before, and containers are read exactly as
before. `go-authbyte` crosses v0.23.0 on the way, which adds a way to tell a natural person's
identity code from an organisation's. The Postgres driver `pgx/v5` moves to v5.11.0 in the same
pass.

## v0.1.1

### Fixed — an archive timestamp added by a co-signer is recorded, and answers 200

`POST /api/v1/documents/{id}/archived` now records the document's upgrade to long-term
preservation (`preservationClass = "preservation"`) in the same database write as the replaced
bytes. Before, the fact was written in a second step that only the uploader could pass: any other
party on the document's access list — a co-signer adding an archive timestamp to the document they signed — had the bytes
replaced and then received `404 err:document:notFound`, so the screen asked them to try again and
every retry stamped the container once more, while the row never showed the document as preserved.
Now every party the access list lets read the document gets the same answer, and a refused fact
leaves the bytes untouched. The response shape is unchanged.

**Deployment note:** the change rides on the platform database — `document.replace_container_blob`
accepts the class and `document.set_preservation_class` is dropped. Apply that migration before or
together with this version: an older service against the new database fails its archive-timestamp route
loudly (the dropped procedure), while this version against an older database swaps the bytes without
recording the fact.

## v0.1.0

Initial code.

The Document Service as first released: the platform's single source of truth for document
bytes and hashes — ingest, the canonical SHA-256 digest, envelope-encrypted object storage
with per-object KMS-wrapped data keys, retention TTL with a background sweep, ASiC-E container
assembly and completion, and a signed-PDF store guarded by a one-live-document-per-chain rule.
AGPL-3.0-only.
