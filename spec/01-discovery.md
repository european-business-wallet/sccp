# SCC Discovery: Digital addresses and the European Digital Directory

**Element:** Discovery · **Schemas:** [`schemas/discovery.cddl`](schemas/discovery.cddl), [`schemas/edd.openapi.yaml`](schemas/edd.openapi.yaml)

## 1. Introduction

Each EBW owner has at least one **digital address**, such as
`ebw:fkmfpgtms22itk5dq3wdpkcn`. The part after `ebw:` is derived from a
hash of the operation that created it. The European Digital Directory
(EDD) stores, for each digital address, a log of signed operations. The latest
valid operation sets the address's **registry document**, which holds:

- the **update keys** that may sign later operations;
- the **credential keys** that may sign endpoint credentials (doc 2);
- the owner's **home RDS**, through which it is reachable: its metadata
  names the RDS's relay interface;
- the owner's **existing identifiers**, such as an EUID or VAT number;
- the address's **purpose**, such as `general` or `invoices`;
- the owner's **acceptance policies**;
- the owner's **status**: active, suspended, retired, merged or closed.

The EDD also signs:

- a **head statement**, which names the current head of a digital address's log
  and points to a status list;
- **status lists**, which show whether each head statement is still
  current.

Operations are signed by the owner's update keys, except that the
owner's RDS can suspend, reinstate or retire the owner with a
**status operation**, which it seals. The RDS submits every operation to
the EDD on the owner's behalf, and seals each one when it submits it
(§3.6). Its seal also vouches for the owner's existing identifiers (§4).

The scheme is based on the Public Ledger of Credentials (PLC) used by the
AT Protocol. The main differences are CBOR/COSE encoding, the EDD in
place of the PLC directory, RDS seals on submissions, identifiers
vouched for by the RDS, and status operations.

### 1.1 Trust in the EDD

The EDD cannot forge or corrupt a registry document, because every
operation is signed by an update key or sealed by the owner's RDS.
Relying parties can check a registry document without trusting the EDD. The EDD is trusted only:

1. not to refuse valid operations;
2. not to serve stale registry documents, or withhold operations when
   serving a log;
3. to mark head statements as replaced in its status list (§5.3).

Points 1 and 2 can be checked by auditing the log (§6.4), but not
prevented. The status list limits how stale a registry document can be
(§5.3). Point 3 rests on the EDD's role under Article 10 of the draft EBW
Regulation.

## 2. Digital addresses

A digital address uses the `ebw` scheme. Its path is 24 lowercase base32
characters:

```
digital-address = "ebw:" 24( %x61-7A / %x32-37 )   ; lowercase base32
```

The path is derived from the signed create operation (§3):

```
address = "ebw:" || base32lower(SHA-256(create_operation))[0..24]
```

where `create_operation` is the encoded COSE_Sign1 of the create
operation, and `base32lower` is RFC 4648 base32 with lowercase letters and
no padding. The 24 characters carry 120 bits. The EDD MUST reject a create
operation whose digital address is already registered.

## 3. Operations

An operation is a COSE_Sign1. Its payload is an `op-body`:

```cddl
op-body = create-op / update-op / status-op

create-op = {
  "type": "create",
  "prev": null,
  registry-document,
}

update-op = {
  "type": "update",
  "prev": op-hash,
  registry-document,
}

status-op = {
  "type": "status",
  "prev": op-hash,
  registry-document,
}

registry-document = (
  "update_keys": [1*5 COSE_Key],
  "credential_keys": [1*5 COSE_Key],
  "rds": rds-url,
  "identifiers": [* identifier],
  "purpose": tstr .size (1..64),               ; what the digital address is used for
  "acceptance_policies": acceptance-policies,
  "status": owner-status,
  ? "successor": digital-address,     ; present if status is "merged"
  "signed_at": time,
)
```

Every operation carries the **complete** registry document, not a
change. This keeps each registry document readable
without replaying the log.

`op-hash` is SHA-256 over the encoded COSE_Sign1 of an operation. It is the
operation's identifier.

### 3.1 Signing

The protected header of the COSE_Sign1 MUST contain:

| Label | Value |
|---|---|
| `alg` (1) | `-8` (EdDSA) or `-7` (ES256) |
| `kid` (4) | COSE Key Thumbprint of the signing key |

The signing key MUST be one of:

- for a create operation: the operation's own `update_keys`;
- for an update operation: the `update_keys` of the registry document
  set by the operation named in `prev`.

A status operation is instead sealed by the owner's current RDS: the
RDS that sealed the submission (§3.6) of the latest create or update
operation. The signing key is the RDS's seal key, and the protected
header also carries `x5chain` (label 33) with its qualified certificate
for electronic seals. The certificate MUST identify the same legal
person as the one on that submission.

### 3.2 Fields

**`update_keys`** — keys that may sign operations, in order of priority.
Index 0 has the highest priority. Priority matters only for recovery
(§3.4).

**`credential_keys`** — keys that may sign endpoint credentials. They
SHOULD NOT also be update keys.

**`rds`** — the owner's home RDS, identified by the URL of its metadata
(doc 4 §3). The metadata names the RDS's relay interface (its
`federation` endpoint) for each protocol version it supports (doc 4
§3.1), so the digital address is reachable there without naming one
version in the registry document:

```cddl
rds-url = tstr .regexp "https://.+"
```

**`identifiers`** — existing identifiers by which the owner is known,
vouched for by the RDS that submits the operation (§4).

```cddl
identifier = {
  "type": identifier-type,
  "value": tstr,
}
identifier-type = "euid" / "lei" / "vat" / "eori" / "iso6523"
```

| Type | Value | Example |
|---|---|---|
| `euid` | European Unique Identifier (BRIS) | `DEHRB.HRB123456` |
| `lei` | Legal Entity Identifier (ISO 17442) | `5299000J2N45DDNE4Y28` |
| `vat` | EU VAT number with country prefix | `DE123456789` |
| `eori` | EORI number | `DE1234567890123` |
| `iso6523` | ISO 6523 ICD and identifier, separated by `:` | `0007:5567164818` |

**`purpose`** — what the digital address is used for, as a short label
chosen by the owner, such as `general`, `invoices` or `legal`. An owner
may hold several digital addresses with the same identifiers, for
example one per department (§4). Lookup returns all of them, and the
sender chooses one by its purpose. An owner with one digital address
SHOULD use `general`.

**`acceptance_policies`** — how many holders of a role must accept a
message sent in `consented` mode (doc 4 §7.4):

```cddl
acceptance-policies = {
  "default": acceptance-policy,
  * tstr => acceptance-policy,   ; key: a role
}
acceptance-policy = "any" / "all" / quorum
quorum = [ "quorum", uint .ge 1 ]
```

| Policy | Meaning |
|---|---|
| `"any"` | One holder of the role accepts. |
| `"all"` | Every holder of the role, as of relay acceptance, accepts. |
| `["quorum", n]` | `n` distinct holders of the role accept. |

The `default` entry applies to any role without its own entry. Holders
are counted, not endpoints (doc 2 §2).

**`status`** — the owner's lifecycle status (§5.1). A create operation
sets `active`. After that, the status changes only as follows:

| Change | Made by |
|---|---|
| `active` to `suspended`, and `suspended` to `active` | Status operation (RDS) |
| `active` or `suspended` to `retired` | Status operation (RDS) |
| `active` to `merged`, with `successor` | Update operation (owner) |
| `active` to `closed` | Update operation (owner) |

Any other update operation keeps the status of the registry document
before it. A status operation changes only `status` and `signed_at`.
`retired`, `merged` and `closed` are final: the EDD MUST NOT accept later
operations.

**`successor`** — for `merged`, the digital address of the entity the owner
merged into.

**`signed_at`** — the time the operation was signed. It is
informational. The EDD records its own receipt time (§6.4).

### 3.3 Validity

The EDD MUST accept an operation only if all of these hold:

1. It is a valid COSE_Sign1, with a deterministically encoded payload
   matching `op-body`, in a valid submission (§3.6).
2. The signature verifies with a key allowed by §3.1. For a status
   operation, the certificate is valid and qualified, using the EU
   Trusted Lists.
3. The registry document follows the rules for `status` in §3.2.
4. `prev` names the current head, or the recovery rule (§3.4) applies.
5. The current status is not `retired`, `merged` or `closed`.
6. `rds` is an `https` URL.

A create operation is accepted only through registration (§6.2).

### 3.4 Recovery

An update key can override recent operations signed by lower-priority
keys. This lets an owner undo changes made by a compromised or misbehaving
key, such as one held by its RDS.

An update operation MAY name in `prev` an operation `P` that is not the
current head, if:

1. it is signed by the update key at index `i` in the registry
   document set by `P`;
2. every operation after `P` was signed by an update key with an index
   greater than `i` in the registry document that operation was checked
   against (so a status operation cannot be overridden); and
3. the EDD received the first operation after `P` less than its
   recovery window ago. The EDD publishes the window in its metadata
   (§6.6).

The operations after `P` are then **overridden**. They stay in the log,
marked as overridden, and the new operation becomes the head.

```mermaid
flowchart LR
    C[create] --> U1[update 1<br/>signed by update key 1]
    U1 --> U2[update 2<br/>signed by update key 1]
    C -. recovery .-> R[update R<br/>signed by update key 0]
    U1:::overridden
    U2:::overridden
    classDef overridden stroke-dasharray: 5 5
```

### 3.5 Closing

An owner closes its digital address with an update operation that sets `status`
to `closed`. The EDD MUST NOT accept later operations.

### 3.6 Submission

The owner's RDS submits each operation to the EDD on the owner's
behalf. It is the RDS named in the operation's `rds`, so when an owner
moves to another RDS, the new RDS submits the update. It seals the
operation in a **submission**, a COSE_Sign1:

```cddl
submission-body = {
  "type": "submission",
  "operation": bstr .cbor operation,
  "submitted_at": time,
}
```

The protected header carries `x5chain` (label 33) with the RDS's
qualified certificate for electronic seals, one of the evidence seal
certificates in its metadata (doc 4 §3). The EDD MUST check that the
seal verifies, that the certificate was valid and qualified when the EDD
received the submission, using the EU Trusted Lists, and that the
metadata at `rds` lists it.

The seal records which RDS submitted the operation, and vouches
for the identifiers in its registry document (§4). Except for a status
operation, it does not authorize the operation: only the update key's
signature does (§3.1). The EDD keeps the submission in the log (§6.4),
so an auditor can see which RDS submitted each operation.

## 4. Identifiers

The owner's RDS identifies the owner, using the owner identification
data issued under Article 8 of the draft EBW Regulation, and keeps that
information correct. (The draft regulation gives this duty to the
wallet's provider, in Article 7(6)(g). In SCC it falls to the RDS.) By
sealing a submission whose registry document lists an identifier, the
RDS vouches that the owner is the entity known by that identifier. Senders
rely on that qualified seal, not on the EDD.

An identifier is **bound** to a digital address while the address's
current registry document lists it and its status is not final (§3.2).
One identifier may be bound to several digital addresses, each with its
own `purpose`: an owner may, for example, keep one for each department.
An identifier is released from a digital address when the owner removes
it from the registry document, or when the address's status becomes
final.

Lookup (§6.3) returns, for each digital address to which an identifier
is bound, its current head operation, in the submission that carried it,
with its head statement. For each, the client checks that:

1. the head statement verifies and its entry in a currently valid status
   list token is VALID (§5.3);
2. the head statement names the operation in the submission;
3. the submission's seal verifies with a qualified certificate for
   electronic seals, valid at the submission's `submitted_at`, using the
   EU Trusted Lists (§3.6); and
4. the operation's registry document lists the identifier.

The digital address is the `owner` in the head statement. A client
that cannot choose among several digital addresses by their `purpose`
SHOULD use the one whose `purpose` is `general`, and otherwise ask its
user.

## 5. Status and head statements

### 5.1 Status

The owner's lifecycle status is in its registry document (§3.2).

| Status | Meaning | Effect on SCC |
|---|---|---|
| `active` | Normal operation | Messages can be sent and delivered. |
| `suspended` | The owner has temporarily ceased its activity | RDSes hold in-flight messages and reject new ones. Held messages expire normally. |
| `retired` | The owner has permanently ceased its activity | Messages fail with reason `recipient-retired`. |
| `merged` | The owner merged into another entity | Messages fail with reason `recipient-merged`. The registry document names the successor digital address. |
| `closed` | The owner closed the digital address | As `retired`. |

The owner sets `merged` and `closed` itself. Suspension, reinstatement
and retirement are made by the owner's RDS with status operations
(§3.1, §3.2). The draft EBW Regulation makes the wallet's provider
responsible for revoking the wallet's validity when the owner
temporarily or permanently ceases its activity (Article 6(2)(f)), and
for reporting changes to the EDD (Article 10(5)). In SCC these duties
fall to the RDS. These are the cases in
which the owner cannot be relied on to sign, so the owner's update keys
are not needed for them.

### 5.2 Head statement

A head statement is a COSE_Sign1 signed by the EDD. It names the current
head of a digital address's log, and so its registry document:

```cddl
head-statement-body = {
  "type": "head-statement",
  "owner": digital-address,
  "head": op-hash,
  "seq": uint,                ; number of non-overridden operations
  "status_list": {
    "uri": tstr,              ; the EDD status list (§5.3)
    "idx": uint,              ; this statement's entry in it
  },
  "issued_at": time,
}
owner-status = "active" / "suspended" / "retired" / "merged" / "closed"
```

The EDD issues one head statement for each operation that becomes the
head, and returns the same statement until a later operation replaces
it. A head statement does not expire. Whether it is still current is
shown by its entry in the status list.

### 5.3 Status list

The EDD publishes a status list in the format of doc 2 §5.3, with these
differences:

- It is signed by the EDD (§5.5), with `x5chain`. `iss` is
  the EDD's base URL.
- Each entry belongs to one head statement. VALID (0) means the statement
  names the current head. INVALID (1) means a later operation has
  replaced it.

When an operation becomes the head, the EDD sets the entry of the
previous head statement to INVALID, as well as those of any operations it
overrides (§3.4).

Each token states its own validity period, which the EDD chooses. A
longer one lets delivery continue through a longer EDD outage. A shorter
one makes changes take effect sooner. Changes reach the EDD only as fast
as RDSes report them (one working day under Article 10(5) of the
draft EBW Regulation), so a validity much shorter than that gains little.

### 5.4 Use by RDSes

An RDS MUST hold, for both owners, a head statement whose entry is VALID
in a currently valid status list token, and whose registry document has
status `active`, before it issues evidence that a message was submitted,
relayed, accepted or handed over (doc 5). The evidence includes the head
statements and status list tokens it relied on. This lets a verifier see
which registry document was in force, and therefore which credential
keys and acceptance policy applied.

If the EDD is unreachable, an RDS MAY rely on a status list token until
it expires. After that it MUST stop issuing such evidence. In-flight
messages are held until they expire.

### 5.5 EDD keys

The EDD signs with keys certified by qualified certificates for electronic
seals (QSealC). Its current and past keys are published at
`/.well-known/edd` (§6.6). Each signature's protected header carries
`x5chain` (label 33) with the certificate chain.

## 6. EDD API

The EDD offers an HTTPS API. Request and response bodies are CBOR
(`application/cbor`), except the EDD metadata (§6.6), which is JSON.
Errors use Concise Problem Details (RFC 9290,
`application/concise-problem-details+cbor`). The full contract is in
[`schemas/edd.openapi.yaml`](schemas/edd.openapi.yaml).

| Operation | Method and path | Returns |
|---|---|---|
| Resolution | `GET /{address}` | Registry document and head statement |
| Head | `GET /{address}/head` | Head statement |
| Status list | `GET /status-list` | Status list token for head statements |
| Auditing | `GET /{address}/log` | Log entries |
| Lookup | `GET /lookup/{type}/{value}` | Head operation in its submission, and head statement |
| Registration | `POST /register` | Digital address and head statement |
| Update | `POST /{address}` | Head statement |
| EDD metadata | `GET /.well-known/edd` | EDD keys and limits (JSON) |

Resolution, head and auditing are also open to the owner itself, with
an owner read token (§6.7).

`{address}` is the whole digital address, for example
`GET /ebw:fkmfpgtms22itk5dq3wdpkcn`. Signed objects state their own
validity, and MUST NOT be relied on outside it. For other responses,
clients follow the HTTP caching headers the EDD sends.

**Access.** The draft EBW Regulation makes the EDD accessible only to EBW
owners, their authorised representatives and the providers of their
wallets (Article 10(4)). The EDD serves only RDSes, authenticated with
mutual TLS using their qualified certificates as qualified registered
delivery services (EU Trusted Lists). An RDS submits its owners'
operations, reads what it needs to deliver messages and issue evidence,
and reads on behalf of its owners and their endpoints, in effect as
their authorised representative. Owners and endpoints reach the EDD
through an RDS: their own, or another that reads on their behalf.

There is one exception. To detect misuse by its own RDS (§9), an owner
MUST be able to audit its own digital address without relying on that
RDS. It can do so through another RDS, or by reading its own records at
the EDD directly (§6.7).

The EDD MUST refuse every other request, except for the EDD metadata
(§6.6), which is public. What the EDD returns is signed by the EDD or
sealed by an RDS, so an RDS that relays it cannot change it undetected.

### 6.1 Resolution

`GET /{address}` returns the current registry document, in the operation
that set it, with its head statement:

```cddl
resolution-response = {
  "operation": bstr .cbor operation,  ; the head operation
  "head": bstr .cbor head-statement,
}
```

The client checks that the head statement verifies, names the address, and
names the operation as its head, and that its entry in a currently
valid status list token (§5.3) is VALID. It then has the registry document
without trusting the EDD for its content. A client that needs to know
how the registry document came about fetches the log (§6.4).

### 6.2 Registration

`POST /register` creates a digital address. The body is:

```cddl
registration-request = {
  "submission": bstr .cbor submission,  ; of a create operation
}
```

The EDD checks the submission and the operation (§3.3), and stores the
submission. It returns the digital address and the first head statement.

```mermaid
sequenceDiagram
    participant O as EBW owner
    participant P as RDS
    participant EDD
    O->>O: generate update and credential keys
    O->>O: build and sign create operation
    O->>P: create operation, identification data
    P->>P: identify owner, seal submission
    P->>EDD: POST /register {submission}
    EDD->>EDD: verify seal, check operation (§3.3)
    EDD->>EDD: check identifiers are unbound (§4), derive digital address
    EDD-->>P: 201 {owner, head statement}
    P-->>O: Digital address
```

### 6.3 Lookup

`GET /lookup/{type}/{value}` returns, for each digital address to which
an existing identifier is bound (§4), its head operation in the
submission that carried it and its head statement, in order of
registration; or 404 if there is none. The `value` is percent-encoded.

```cddl
lookup-response = [+ lookup-entry]      ; one per digital address

lookup-entry = {
  "submission": bstr .cbor submission,  ; of the head operation
  "head": bstr .cbor head-statement,
}
```

### 6.4 Auditing

`GET /{address}/log` returns every operation for the digital address in order,
including overridden ones, in the submissions that carried them:

```cddl
log = [+ log-entry]
log-entry = {
  "submission": bstr .cbor submission,
  "received_at": time,        ; EDD receipt time
  "overridden": bool,
}
```

The optional query parameter `after` (a hex `op-hash`) returns only later
entries.

An auditor checks that:

1. the first entry is a create operation whose hash gives the digital address;
2. each entry is valid under §3.3 against the registry document before
   it, or is a valid recovery (§3.4), and its submission seal verifies
   (§3.6);
3. the head in a recent head statement is the last non-overridden entry.

Auditors, who are RDSes (§6), SHOULD compare logs
fetched at different times and from different vantage points. A log that shrinks, or two logs that disagree
on an operation's successor, shows the EDD misbehaving.

### 6.5 Update

`POST /{address}` submits an update or status operation, in an encoded
submission (§3.6). The EDD checks it (§3.3) and returns the new head
statement.

| Error | Status | Problem type |
|---|---|---|
| Malformed submission or operation | 400 | `malformed-operation` |
| Seal does not verify, or certificate not qualified | 403 | `invalid-seal` |
| Bad signature or key not allowed | 403 | `unauthorized-key` |
| Seal certificate not listed by the RDS named in `rds`, or status operation not sealed by the owner's current RDS | 403 | `unauthorized-rds` |
| Registry document breaks the rules for `status` (§3.2) | 422 | `invalid-status-change` |
| `prev` is not the head and recovery does not apply | 409 | `stale-prev` |
| Digital address retired, merged or closed | 410 | `ended` |

### 6.6 EDD metadata

`GET /.well-known/edd` returns JSON:

```json
{
  "edd": "https://edd.europa.eu",
  "seal_certificates": [
    {"x5c": ["MIIC...", "MIID..."], "not_before": "2026-01-01T00:00:00Z", "not_after": "2028-01-01T00:00:00Z"}
  ],
  "identifier_types": ["euid", "lei", "vat", "eori", "iso6523"],
  "recovery_window": 604800
}
```

### 6.7 Owner access

An owner reads its own records at the EDD, without any RDS, with an
**owner read token** in the `Authorization` header:

```
Authorization: SCC-Owner <base64url of the token>
```

The token is a COSE_Sign1, with `alg` and `kid` in the protected header,
signed by one of the owner's update keys:

```cddl
owner-read = [cose-protected, cose-unprotected, payload: bstr .cbor owner-read-body, cose-signature]

owner-read-body = {
  "type": "owner-read",
  "owner": digital-address,
  "path": tstr,            ; the request path, e.g. "/ebw:.../log"
  "iat": time,
}
```

With a token, the EDD serves only `GET /{address}`, `GET
/{address}/head` and `GET /{address}/log`, and only for the `owner` in
the token. It MUST check that:

1. `path` is the path of the request, and `{address}` is `owner`;
2. `iat` is no more than 5 minutes in the past, and no more than one
   minute in the future;
3. the signature verifies with the key named by `kid`, which is an
   update key in any registry document in the owner's log, including
   keys that later operations removed.

Point 3 lets an owner whose current update keys were replaced by a
misbehaving RDS still read the log that shows it. An owner audits its
log as in §6.4, and checks that a head statement fetched directly names
the last live entry. If the log shows an operation the owner did not
authorize, the owner recovers with a higher-priority key (§3.4).

The TLS connection is server-authenticated only. The EDD SHOULD limit
the rate of these requests.

## 7. Caching and freshness

No time is fixed by this specification. Each object says how long it
may be used:

| Item | Usable until |
|---|---|
| Status list token | Its `exp` |
| Head statement | As long as a usable status list token shows it VALID |
| Registry document | As long as its head statement is usable |
| Log | As the HTTP caching headers say |

An endpoint MAY keep using a cached registry document to build a session
while the EDD is unreachable. RDSes enforce freshness for evidence
(§5.4).

## 8. Example

A create operation, in CBOR diagnostic notation (payload shown decoded):

```
/ COSE_Sign1 / [
  / protected / << { 1: -8, 4: h'90f8...88f1' } >>,
  / unprotected / {},
  / payload / << {
    "type": "create",
    "prev": null,
    "update_keys": [
      { 1: 1, -1: 6, -2: h'b0a8...406f' },
      { 1: 1, -1: 6, -2: h'5943...581d' }
    ],
    "credential_keys": [ { 1: 1, -1: 6, -2: h'3c01...c387' } ],
    "rds": "https://rds.example-provider.eu/scc-rds",
    "identifiers": [ { "type": "vat", "value": "DE123456789" } ],
    "purpose": "general",
    "acceptance_policies": { "default": "any" },
    "status": "active",
    "signed_at": 1792224000
  } >>,
  / signature / h'c3e3...490b'
]
```

Complete examples are in [`examples/`](examples/): `create-op.diag`,
`update-op.diag`, `status-op.diag`, `submission.diag`,
`head-statement.diag`, `edd-status-list.diag`, `lookup-response.diag`
and `owner-read.diag`.

## 9. Security considerations

- **Update key custody.** An owner SHOULD hold its highest-priority
  update key offline. A lower-priority key MAY be held by the RDS for
  routine updates. The owner can then undo the RDS's changes within the
  recovery window.
- **Withholding.** The EDD could serve different logs to different
  parties. Head statements are signed, so two conflicting statements for
  the same `seq` are proof of misbehaviour.
- **Status timing.** A status change takes effect for RDSes when the
  last status list token showing the old head statement as VALID
  expires. The EDD controls this delay through the validity it gives its
  tokens.
- **Status operations.** The owner's RDS can suspend, reinstate or
  retire the owner without the owner's keys, as the draft EBW Regulation
  requires. It cannot make any other change. Its seal on each status
  operation makes it accountable for the change, and the operation stays
  in the log.
- **Several digital addresses.** Because one identifier may be bound to
  several digital addresses, an RDS that wrongly vouches for an
  identifier adds a digital address beside the owner's own rather than
  displacing it. Each binding carries the seal of the RDS that vouched
  for it, so a false binding is attributable to a qualified provider.
  An owner SHOULD look up its own identifiers from time to time (§6.3)
  and report digital addresses that are not its own.
- **Privacy.** The registry document is visible to every RDS (§6), not
  to the public. It names the RDS, the identifiers and role
  names used in policies. It does not list
  endpoints or holders. Endpoint revocation is not recorded here but in
  status lists (doc 2 §5.3).
