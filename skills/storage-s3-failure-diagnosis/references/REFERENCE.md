# S3 Failure Diagnosis - Decision Trees

Four control-plane, read-only decision trees, plus four cross-family modules:
false-signal suppression (e), the service-event pre-check (f), hard-stop
referrals (g), and the escalation-readiness packet (h), and two lookup sections:
read permissions for the Step 2 calls (i) and severity definitions (j). Each tree
walks from the reported symptom to a root cause and a recommend-only fix. No
data-plane call appears anywhere.

---

## (a) Access-Denied (403) Decision Tree

S3 authorization is a layered evaluation. The mental model:

- **Any explicit `Deny` anywhere wins immediately.**
- **Absent an explicit deny, the principal needs an explicit `Allow`** from an
  applicable policy; if none applies, the result is an **implicit deny**.

This tree is written for general purpose buckets; for a directory bucket, (c.2)
says which of its rules do not hold.

### (a.0) Read the error message FIRST: enhanced context strings

Since August 2024 S3 emits an enhanced 403 message that names the policy type
that produced the denial. This is stronger evidence than any control-plane read
in this skill, because it comes from the authorization decision itself. Full
message shape:

```
User <user-arn> is not authorized to perform <action> on "<resource-arn>"
because <context>
```

Match the `<context>` clause against this table and branch straight to that
layer instead of walking all thirteen layers:

| Context clause in the customer's error | Layer, and deny type |
|---|---|
| `no service control policy allows the <action> action` | Organizations SCP, implicit |
| `with an explicit deny in a service control policy` | Organizations SCP, explicit |
| `with an explicit deny in a resource control policy, with policy ARN: ...` | Organizations RCP, explicit. No implicit RCP clause is documented. |
| `no VPC endpoint policy allows the <action> action` | VPC endpoint policy, implicit |
| `with an explicit deny in a VPC endpoint policy` | VPC endpoint policy, explicit |
| `no permissions boundary allows the <action> action` | Permissions boundary, implicit |
| `with an explicit deny in a permissions boundary` | Permissions boundary, explicit |
| `no session policy allows the <action> action` | Session policy, implicit |
| `with an explicit deny in a session policy` | Session policy, explicit |
| `no resource-based policy allows the <action> action` | Bucket or access point policy, implicit |
| `with an explicit deny in a resource-based policy` | Bucket or access point policy, explicit |
| `no identity-based policy allows the <action> action` | IAM identity policy, implicit |
| `with an explicit deny in an identity-based policy` | IAM identity policy, explicit |

Two clauses are their own shape rather than a policy type: a `BlockedEncryptionTypes`
SSE-C block, and the Block Public Access settings. `BlockPublicAcls` and
`BlockPublicPolicy` print their own text; `IgnorePublicAcls` prints `no
resource-based policy allows ...` and `RestrictPublicBuckets` prints `with an
explicit deny in a resource-based policy`, so a resource-based-policy clause does
not prove the bucket policy is at fault.

Behaviors to encode:

- These messages are emitted for **same-account and same-organization requests
  only**. For a cross-account or cross-organization caller, the message is
  absent by design and the full tree walk below is still required.
- **Absence of the message is not absence of a layer.** Never conclude "no SCP
  involved" from a message that does not mention one.
- Two cases where the message is absent even for a same-account or
  same-organization request: a denial by a **VPC endpoint policy** on a
  same-organization request, and a request to a **directory bucket**. For the
  first, walk the full tree; for a directory bucket, walk it with the
  differences in (c.2).

Record in Step 1 whether the enhanced message was present, and state in the
Step 5 report which layer it named.

### (a.1) Evaluation order, and the pre-check that runs ahead of the chain

S3 does not evaluate the layers in the order they are convenient to read. The
actual order:

0. **Block Public Access (BPA) settings override policies and ACLs that would
   grant public access.** Check BPA settings first. Settings live on the access
   point, the bucket and the account, and S3 applies the **most restrictive
   combination** of the three. Two of the four settings surface as policy clauses
   rather than as their own: `IgnorePublicAcls` denies implicitly and reports `no
   resource-based policy allows ...`, and `RestrictPublicBuckets` denies explicitly
   and reports `with an explicit deny in a resource-based policy`. So do not
   conclude from a resource-based-policy clause that the bucket policy is at fault.
1. **VPC endpoint policy** - if the request traverses a Gateway or Interface VPC
   endpoint, the endpoint policy is evaluated before the caller's own policies.
2. **The caller's account policies, evaluated together in one step** - identity
   policy, permissions boundary, session policy, and Organizations SCP.
3. **The bucket owner's policies, for an explicit deny.**
4. **The resource owner's policies for the allow** - bucket policy and object
   ACLs.

### (a.2) Same-account is not a plain OR

The complete same-account rule on a general purpose bucket (for a directory
bucket, see (c.2)) is:

```
(identity policy OR bucket policy)
  AND permissions boundary (if attached)
  AND session policy (if present)
  AND NOT explicitly denied anywhere
```

A permissions boundary and a session policy each add an **AND** constraint
inside the caller's own evaluation. A same-account 403 whose identity policy
looks correct is very often one of those two, so check both before concluding
the bucket policy is at fault. A session policy applies whenever the caller is
using credentials from `AssumeRole` with a passed policy, or federation.

### (a.3) The layer walk

On a general purpose bucket (for a directory bucket, see (c.2)), use
`GetBucketPolicy`, `GetBucketAcl`, `GetBucketOwnershipControls`,
`GetPublicAccessBlock`, `GetBucketEncryption`, `GetAccessPoint` /
`GetAccessPointPolicy`, and CloudTrail `LookupEvents` (errorCode=AccessDenied)
to source each check. Two optional reads also source checks: on an
access-denied diagnosis, `GetBucketRequestPayment` when Requester Pays could
explain the denial (layer 11), and `ListAccessPoints` when access points matter
and none is named (layer 10). If either call is refused, use the fallback in
section (i). Walk in the order of (a.1):

1. **Block Public Access (pre-check)** - `GetPublicAccessBlock`.
   `IgnorePublicAcls` causes public ACL grants to be ignored (breaks flows that
   relied on a public ACL). `RestrictPublicBuckets` limits a public bucket
   policy to AWS service principals and to users in the bucket owner's and
   access point owner's accounts, and rejects anonymous calls. S3 applies the
   most restrictive combination of the access point, bucket and account
   settings; the account setting is not readable under the default role (see
   the read-or-ask block at the end of this section).
2. **VPC endpoint policy** - the endpoint policy must allow the action and the
   resource. A restrictive endpoint policy denies even when bucket and IAM
   allow. Not readable by this skill from the S3 side; take it from the enhanced
   message or ask the user for the endpoint policy.
3. **Caller-account policies together** - identity policy allow for the action
   on the resource ARN (on a general purpose bucket, an object action needs the
   `/*` object ARN, not the bucket ARN; directory bucket: c.2), no
   identity-side deny, permissions boundary allows, session
   policy allows, no SCP deny. An SCP deny cannot be overridden by any resource
   or identity policy.
4. **Resource control policy (RCP)** - an Organizations RCP attached above the
   bucket's own account can deny the request no matter what the bucket policy
   says. Not readable by this skill; the enhanced message names it as `with an
   explicit deny in a resource control policy, with policy ARN: ...`, and only an
   explicit RCP clause is documented. Otherwise ask the Organizations
   administrator.
5. **Bucket owner explicit deny** - common shapes: deny when
   `aws:SecureTransport=false`, deny when an SSE header is missing, deny by
   `aws:PrincipalOrgID`, deny by source VPC or source IP.
6. **Resource owner allow** (directory bucket: c.2) - a bucket policy `Allow`
   covering this principal, action, and resource ARN. On a general purpose
   bucket, cross-account requires an allow on BOTH sides: the caller's identity
   policy AND the bucket policy.
7. **ACL / Object Ownership** - `GetBucketOwnershipControls`. If
   `BucketOwnerEnforced`, ACLs are disabled and access is policy-only, so an
   ACL-based grant the caller expected will not apply. If ownership is
   `ObjectWriter`, a cross-account uploaded object may be owned by the writer
   and the bucket owner can be denied without an object ACL grant.
8. **Encryption (KMS)** - `GetBucketEncryption`. Split the requirement by
   operation, because granting the wrong one looks correct and still denies:
   - **Read** needs `kms:Decrypt`.
   - **Write** needs `kms:Encrypt` AND `kms:GenerateDataKey`.
   - **Cross-account** requires the caller's IAM policy AND the KMS key policy
     to both allow.
   - **Cross-account policies must reference the full KMS key ARN, not an
     alias.** An alias resolves in the caller's account, not the key owner's, so
     an alias-based grant silently matches nothing.
   A valid `s3:GetObject` allow still returns 403 when KMS decrypt is denied.
9. **Object Lock** - a retention period or legal hold denies delete and
   overwrite operations even for otherwise-authorized principals
   (`GetObjectLockConfiguration`).
10. **Access point policy - all three conditions must hold** (see a.4;
    directory bucket: c.2).
11. **Requester Pays** - see (a.5).
12. **S3 Access Grants** - see (a.6). Check this BEFORE auditing `s3:GetObject`,
    because on an Access Grants path `s3:GetObject` is the wrong action to look
    for.
13. **Object missing / cross-account ownership** (directory bucket: c.2) - on a
    general purpose bucket, a 403 (not 404) is returned to principals lacking
    `s3:ListBucket` when the key does not exist, masking a missing object as
    access-denied. Cross-account object ownership (step 7) can also present as
    a bucket-owner 403.

**Which layers this skill reads, and which it must ask for.** On a general
purpose bucket, read with an API: the bucket policy, bucket ACL, Object
Ownership, the **bucket's** Block Public Access, encryption configuration, versioning, replication configuration,
lifecycle configuration, Object Lock, location, and a named standard access
point and its policy when the access point owner rule (a.4) says to read them.
Also read, on an access-denied diagnosis: the Requester Pays setting
(`GetBucketRequestPayment`) when Requester Pays could explain the denial, and
the account's access points (`ListAccessPoints`) when access points matter and
none is named; if either call is refused, use the fallback in section (i). Ask
the user for, and mark **not performed** if not supplied: the account-level
Block Public Access settings, the KMS key policy, the caller's identity policy,
permissions boundary and session policy, any SCP or RCP, the replication and
Batch Operations role policies, the VPC endpoint policy, Batch Replication job
status, Access Grants grants and locations, the configuration and policy of a
standard access point that is not in an account the agent can read (the access
point owner rule, a.4), the configuration and policy of a
Multi-Region or Object Lambda Access Point (a.4), and any directory-bucket
configuration (c.2). This skill does not read a cross-account caller's identity
policy: say so, and, on a general purpose bucket, name both sides of the
cross-account requirement as candidates.

### (a.4) Access points: three requirements and three ARN shapes

Access point access requires all three of these, and allowing only two still
denies:

1. The requester's **identity policy** allows the action against the **access
   point ARN** (object actions need the `/object/<key>` suffix). The underlying
   bucket's permission comes from the bucket policy, requirement 3, not from a
   second identity-policy grant on the bucket ARN.
2. The **access point policy** allows the principal.
3. The **bucket policy** allows the access point, typically through an
   `s3:DataAccessPointAccount` condition (or an access-point-ARN condition).

The three access point types are **different ARN services**, and a policy
written against the wrong shape matches nothing silently (an access point of a
directory bucket has its own shape; see (c.2)):

| Type | Resource ARN shape |
|---|---|
| Access point (standard) | `arn:aws:s3:<region>:<account>:accesspoint/<name>` |
| Multi-Region Access Point | `arn:aws:s3::<account>:accesspoint/<alias>` (no region) |
| Object Lambda Access Point | `arn:aws:s3-object-lambda:<region>:<account>:accesspoint/<name>` |

Object actions append `/object/<key-or-prefix>` to the access point ARN.

**Access point owner rule.** An access point can belong to a different account
than its bucket (a cross-account access point), and an access point is in the
account that owns it. `GetAccessPoint` and `GetAccessPointPolicy` take the ID
of the account that owns the access point, so read a named standard access
point and its policy in its owner's account when it is in an account the agent
can read. When it is not, ask the user for its configuration and policy and
mark the check **not performed** if they are not supplied. For an access point
of a directory bucket, see (c.2).

**ListAccessPoints reading.** `ListAccessPoints`
takes "The AWS account ID for the account that owns the specified access
points"
([ListAccessPoints](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_ListAccessPoints.html)),
so an access point owned by any other account does not appear in its result. It
also "Returns only access points attached to S3 buckets by default"
([ListAccessPoints](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_ListAccessPoints.html)),
and Multi-Region and Object Lambda Access Points have list calls of their own:
ListMultiRegionAccessPoints "Returns a list of the Multi-Region Access Points
currently associated with the specified AWS account"
([ListMultiRegionAccessPoints](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_ListMultiRegionAccessPoints.html)),
and ListAccessPointsForObjectLambda returns an `ObjectLambdaAccessPointList`
([ListAccessPointsForObjectLambda](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_ListAccessPointsForObjectLambda.html)).
So a result, empty or not, lists only access points of the account named in the
call and, by default, attached to buckets, and can miss the access point that
applies.
An access point the result lacks is not ruled out: a named standard access
point goes by the access point owner rule, a named Multi-Region or Object
Lambda Access Point goes by the next paragraph, and when none is named and no
listed access point explains the denial, ask the user for the access point
name, as when the call is refused.

Multi-Region and Object Lambda Access Points have their own reads. The Service
Authorization Reference lists `s3:GetMultiRegionAccessPoint` ("Grants
permission to return configuration information about the specified
Multi-Region Access Point") and `s3:GetMultiRegionAccessPointPolicy` ("Grants
permission to return the access point policy associated with the specified
Multi-Region Access Point") on the resource type `multiregionaccesspoint*`, and
on the resource type `objectlambdaaccesspoint*`,
`s3:GetAccessPointForObjectLambda` and `s3:GetAccessPointPolicyForObjectLambda`,
the second described as "Grants permission to return the access point policy
associated with the specified object lambda enabled access point"
([list_amazons3](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html)).
The default agent role's managed policy, [AIDevOpsAgentAccessPolicy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AIDevOpsAgentAccessPolicy.html)
(checked against versions 17 and 19; version 19 has been the default version
since 2026-12-17), grants all four, but this skill does not call them, so ask the user for
the configuration and policy of a Multi-Region or
Object Lambda Access Point and mark the check **not performed** if they are not
supplied. For a Multi-Region Access Point, ask for its name: the ARN carries
the alias, and "The name of the Multi-Region Access Point is different from the
alias"
([GetMultiRegionAccessPoint](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_GetMultiRegionAccessPoint.html)).

### (a.5) Requester Pays: more than the header

- **Header rule.** An authenticated request from a requester other than the
  bucket owner must carry `x-amz-request-payer` in one of two forms: "To access
  objects in Requester Pays buckets, requests must include one of the following"
  ([ObjectsinRequesterPaysBuckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ObjectsinRequesterPaysBuckets.html)).
  Either form meets the rule: "For DELETE, GET, HEAD, POST, and PUT requests",
  `x-amz-request-payer: requester` in the header (CLI:
  `--request-payer requester`), or "For signed URLs, include
  x-amz-request-payer=requester in the request" (same page).
  "If x-amz-request-payer is not in the request, Amazon S3 returns a 403 error"
  (same page).
  - **Header rule scope.** The rule applies only to an authenticated request
    from a requester other than the bucket owner.
    - The bucket owner is exempt: "Bucket owners do not need to add
      x-amz-request-payer to their requests" (same page).
    - A request made with a presigned URL is a request from the principal who
      signed the URL: "The credentials used by the presigned URL are those of
      the AWS Identity and Access Management (IAM) principal who generated the
      URL"
      ([using-presigned-url](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html)).
      So a URL the bucket owner presigned is a bucket owner request, which the
      exemption covers: "The bucket owner is charged each time the requester
      uses a presigned URL that uses the bucket owner's credentials"
      ([RequesterPaysExamples](https://docs.aws.amazon.com/AmazonS3/latest/userguide/RequesterPaysExamples.html)).
      A URL another principal presigned is that principal's request and must
      meet the rule.
    - An anonymous (unsigned) request cannot meet the rule: no header value
      rescues it (next bullet).
  - **Header rule fix.** For an authenticated request that breaks the rule,
    send `x-amz-request-payer: requester` in the header of a DELETE, GET,
    HEAD, POST or PUT request, or `x-amz-request-payer=requester` in a signed
    URL. For an anonymous request,
    send an authenticated request instead, which must then meet the rule unless
    it is from the bucket owner: "You must authenticate all requests involving
    Requester Pays buckets"
    ([RequesterPaysBuckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/RequesterPaysBuckets.html)).
- **Anonymous requests are not supported at all** on a Requester Pays bucket:
  "If you enable Requester Pays on a general purpose bucket, anonymous access to
  that bucket is not allowed" (RequesterPaysBuckets). No header value rescues an
  unsigned request; the header rule fix (first bullet) is an authenticated
  request.
- A Requester Pays bucket **cannot be a server access logging target**, in
  either direction.
- For cost questions, quote the three pages. The 403 troubleshooting page: "For
  access denied (HTTP 403 Forbidden) errors, Amazon S3 doesn't charge the bucket
  owner when the request is initiated outside of the bucket owner's individual
  AWS account or the bucket owner's AWS organization", and, in its Requester
  Pays section, "When Requester Pays is enabled for a bucket, the bucket owner
  is not charged for requests made by other AWS accounts"
  ([troubleshoot-403-errors](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-403-errors.html)).
  The Requester Pays page: "the bucket owner is charged for the request" when
  "The request returns an AccessDenied (HTTP 403 Forbidden) error and the
  request is initiated inside the bucket owner's individual AWS account or AWS
  organization"
  ([RequesterPaysBuckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/RequesterPaysBuckets.html)).
  The page on downloading objects from Requester Pays buckets: "If
  x-amz-request-payer is not in the request, Amazon S3 returns a 403 error and
  charges the bucket owner for the request"
  ([ObjectsinRequesterPaysBuckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ObjectsinRequesterPaysBuckets.html)).
  That page names no account or organization condition. Where the pages differ
  for the request at hand, say so and do not state who is charged. They differ,
  for example, for a 403 on a request without `x-amz-request-payer` from outside
  the bucket owner's account or organization, and for a 403 from another AWS
  account inside the bucket owner's organization.
- **Payer reading.** `GetBucketRequestPayment` returns `Payer`, either
  `Requester` or `BucketOwner`. `Payer: Requester` with a failing request that
  broke the header rule (first bullet), or with an anonymous failing request
  (second bullet), confirms Requester Pays as the cause; name the header rule
  fix. A request from the bucket owner, which the header rule exempts, is not
  explained by it.
  `Payer: BucketOwner` is the default, a bucket that is not Requester Pays, and
  rules Requester Pays out.
  Both readings hold only for a failing request made after the setting that was
  read took effect: "You can configure a bucket to be BucketOwner or Requester
  at any time. However, there might be a few minutes before the new
  configuration value takes effect"
  ([RequesterPaysExamples](https://docs.aws.amazon.com/AmazonS3/latest/userguide/RequesterPaysExamples.html)).
  When the setting changed within a few minutes of the failing request, the
  read may not show the setting that request met: treat Requester Pays as a
  candidate, as when the call is refused.

Note the permission boundary of this skill: `s3:GetBucketRequestPayment` is not
granted under the default agent role (section (i)). It is also a call only the
bucket owner can make: "To use this version of the operation, you must be the
bucket owner"
([GetBucketRequestPayment](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketRequestPayment.html)).
For a bucket owned by an account other than the one making the call, treat the
call as refused and use the fallback in section (i). When the call is refused,
Requester Pays is a **candidate**, not a confirmed finding, unless the user
supplies the setting.

### (a.6) S3 Access Grants is a separate access layer

Access Grants maps identities to bucket or prefix locations and returns scoped
temporary credentials. The grantee needs **`s3:GetDataAccess`**, NOT
`s3:GetObject`. An agent auditing for `s3:GetObject` on an Access Grants path
will report a correct policy as broken.

Ask in Step 1 whether access is via Access Grants. Then split the failure:

**Credentials never issued** (the `GetDataAccess` call itself fails):
- the grantee identity is missing `s3:GetDataAccess`, or
- no grant covers that identity and that location, or
- a grant exists but its **prefix scope does not cover the requested key**.

**Credentials issued but S3 rejects the request:**
- the IAM role registered with the Access Grants **location** lacks the
  underlying S3 permissions on the bucket, or
- that role's **trust policy** does not allow the Access Grants service to
  assume it, or
- a **READ** grant is being used for a write.

### (a.7) Not every failure in this family is a 403

A request that tries to set a **public ACL** while Block Public Access is
rejecting public ACLs returns **400**, not 403. Route a 400 accompanied by a
public-ACL header (`x-amz-acl: public-read`, `public-read-write`, or an
equivalent grant header) into this tree rather than treating it as a malformed
request.

**Fix output:** name the exact layer and statement that denied, and the minimal
allow to add (or explicit deny to scope down), presented as review-only
guidance. When the enhanced message named a layer, say so and say that it
outranks the control-plane reads.

---

## (b) Replication Decision Tree

Sources on a general purpose bucket: `GetBucketReplication`,
`GetBucketVersioning`, `GetBucketEncryption`, and CloudWatch
`ReplicationLatency`, `BytesPendingReplication`, `OperationsPendingReplication`.
For a directory bucket, see (c.2).

### (b.1) Record the configuration schema version first

The configuration returned by `GetBucketReplication` tells you which schema the
rule uses, and the schema changes the delete-marker default. A rule with a
top-level `Prefix` is V1; a rule with a `Filter` is V2. This is deterministic,
not a judgement call:

| Signal in the rule | Version | Delete-marker behavior | Other capabilities |
|---|---|---|---|
| Top-level `Prefix` element | **V1** | Replicates delete markers from user DELETE actions **by default**; never replicates lifecycle-generated delete markers | No tag filters, one destination per rule, no priority |
| `Filter` element | **V2** | Does **NOT** replicate delete markers unless `DeleteMarkerReplication` is explicitly `Enabled` | Prefix and tag filters, multiple destinations, rule priority, RTC, replication metrics |

**The console always writes V2.** So "deletes stopped propagating after we
recreated the rule in the console" is a V1 to V2 migration, not a defect. The
fix is to set `DeleteMarkerReplication: Enabled` on the V2 rule.

### (b.2) What replicates and what does not

**Replicated with the object data:** ACLs (when ownership translation is
configured), object tags, Object Lock retention, and legal hold.

**NOT replicated:**
- Objects that **predate the rule**. These require S3 Batch Replication (b.5).
- **Lifecycle actions.** Lifecycle is not replicated and must be configured
  independently on the destination bucket. A destination whose objects never
  transition or expire is a missing destination lifecycle configuration, not a
  replication fault.
- Objects in **Glacier Flexible Retrieval, Deep Archive or the
  Intelligent-Tiering archive tiers**. [What does Amazon S3
  replicate?](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html):
  "You cannot replicate these objects until you restore them and copy them to a
  different storage class." For Batch Replication, [Replicating existing
  objects with Batch
  Replication](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-batch-replication-batch.html):
  "Batch Replication isn't supported for objects that are stored in the S3
  Glacier Flexible Retrieval and S3 Glacier Deep Archive storage classes."
- An object that **is itself a replica** does not replicate onward by default.

**Misconception check - SSE-C objects DO replicate.** SSE-C replication is
automatic, needs no additional permissions and no special configuration. If
SSE-C objects are not replicating, the encryption type is **not** the cause;
apply the standard branches (filter match, versioning, rule status, role, KMS).

**Object Lock replication** requires a token in the replication configuration
plus `s3:GetObjectRetention` and `s3:GetObjectLegalHold` on the source. The
console does not support it, so it must be configured through the CLI with
`--token`.

### (b.3) The branch walk

1. **Versioning** - replication requires versioning enabled on source and
   destination. If off, no replication occurs.
2. **Rule status and filter** - is the matching rule `Enabled` (not
   `Disabled`)? Does its filter (prefix or tag) actually match the objects in
   question?
3. **Replication IAM role** - the role in the configuration must be assumable by
   S3 and grant read on source plus replicate on destination. A broken role
   stalls everything.
4. **Destination ownership and KMS** - for a cross-account destination, check the
   destination bucket policy and owner override. If either side uses SSE-KMS,
   the configuration needs `SourceSelectionCriteria` (`SseKmsEncryptedObjects`)
   and a `ReplicaKmsKeyID`, and the replication role needs decrypt on the source
   key and encrypt on the destination key.
   **The KMS encryption context depends on Bucket Keys:** with S3 Bucket Keys
   enabled the encryption context is the **bucket** ARN; with Bucket Keys
   disabled it is the **object** ARN. A `kms:EncryptionContext` condition
   written for one and evaluated under the other denies.
5. **Existing objects** - rules act only on objects written AFTER the rule was created;
   existing objects require S3 Batch Replication. "Existing objects did not
   replicate" is almost always this; the fix is Batch Replication (b.5).
6. **Delete markers** - resolve with the V1/V2 table in (b.1) rather than
   guessing at a default.
7. **RTC, metrics, and whether "slow" is a defect** - Replication Time Control
   commits to **99.9% of objects within 15 minutes** (design target 99.99%).
   That commitment does **not** apply when the source request rate exceeds the
   S3 performance guidelines, or when the replication transfer rate exceeds the
   default **1 Gbps** quota (adjustable through Service Quotas). Destinations
   per source bucket and rules per bucket also have documented ceilings. Use
   `ReplicationLatency` and `BytesPendingReplication` /
   `OperationsPendingReplication` to tell **stalled** (flat-high pending,
   latency climbing, likely role/KMS/permission break) from **behind** (pending
   draining, latency within norms, likely a burst or a quota ceiling).

### (b.4) Cross-family consequence: a replication backlog blocks lifecycle

An object whose replication status is `PENDING` or `FAILED` is **not acted on by
lifecycle** (see c.1). So a replication backlog has a **cost** side effect: the
blocked objects keep accruing storage charges past their lifecycle eligibility
date. Any stalled-replication finding must state that consequence, and size it
if the volume is known.

### (b.5) Batch Replication

Batch Replication is the answer for pre-existing objects, and its own failures
are in scope for this tree.

**Two IAM roles are involved, not one.** A missing permission on either fails
the job, so check both:

| Role | Needs |
|---|---|
| Batch Operations role | `s3:PutObject` on the report bucket, read on the manifest, and `s3:InitiateReplication` |
| Replication role | The same source-read, destination-write, and KMS permissions as live replication |

**The status filter is the design of the job.** Choose deliberately:

| `ObjectReplicationStatuses` value | Replicates |
|---|---|
| `NONE` | Objects never replicated (the pre-rule backfill case) |
| `FAILED` | Objects that failed, after the underlying cause is fixed |
| `COMPLETED` | Backfill of a newly added destination |
| `REPLICA` | Pushes replicas onward |

Without the filter, the page quoted in (b.2) says: "Batch Operations attempts
to replicate all objects (no matter their ObjectReplicationStatus) in your
manifest that match the rules in your replication configuration, except for
certain objects that aren't replicated by default."

**The four job errors worth naming, each with a distinct fix:**

| Symptom | Cause and fix |
|---|---|
| Manifest generation found no keys matching the filter | Candidates: the rule filter, since the page quoted in (b.2) says "The generated manifest doesn't list objects that your rules exclude.", or archived objects (see Archived objects, below) |
| The job report could not be written | `s3:PutObject` missing on the report bucket for the Batch Operations role |
| Completed with failures | The per-object completion report carries the real code; look it up in the replication failure-reason reference |
| Destination object count does not match | Manifest and rule-filter mismatch |

**Archived objects.** The page quoted in (b.2): "Batch Replication isn't
supported for objects that are stored in the S3 Glacier Flexible Retrieval and
S3 Glacier Deep Archive storage classes." and "To batch replicate S3
Intelligent-Tiering objects that are stored in the Archive Access or Deep
Archive Access storage tiers, you must first initiate a restore request and
wait until the objects are moved to the Frequent Access tier."

**Two operational constraints:** the manifest must live in the **same region as
the source bucket**, and **pause lifecycle for the duration** of the job, because
lifecycle acting concurrently can remove a delete marker before all versions
replicate and leave the two buckets divergent.

**Fix output:** the specific rule plus the missing permission, key, or
criterion; or a Batch Replication job specification (status filter, manifest
location, both roles) for the pre-existing backlog.

---

## (c) Lifecycle Decision Tree

Sources on a general purpose bucket: `GetBucketLifecycleConfiguration`,
`GetBucketVersioning`, `GetBucketReplication`. For a directory bucket, see
(c.2).

### (c.1) Replication status gates lifecycle - check this FIRST

On a directory bucket, go to (c.2) instead: it lists the features directory
buckets do not support.

**S3 Lifecycle takes no action on current or non-current versions of an object
whose replication status is `PENDING` or `FAILED`.** When the bucket has a
replication configuration, check replication health before walking any lifecycle
branch, because the reported symptom and the root cause are then in different
families.

- **`FAILED` does not release the block.** The object stays blocked until it
  reaches `COMPLETED`, and failed objects do not retry automatically.
- The blocked objects keep **accruing storage cost past their eligibility
  date**. A large blocked backlog is Medium or High by volume, not Low.
- **The unblock path is to fix the replication cause and then run Batch
  Replication** for the stuck objects (or delete them deliberately). Changing
  the lifecycle rule does nothing. [How S3 Lifecycle interacts with other
  bucket configurations](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-and-other-bucket-config.html):
  "Once you fix the underlying replication configuration or IAM permissions,
  new objects will replicate automatically."
- Identify affected objects from the failed-replication metric, an S3 Inventory
  report, or per-object metadata (customer-run, data-plane).

**Object Lock is the second blocker, and it is asymmetric.** Lifecycle can
expire a **current** version (creating a delete marker) but cannot expire a
**non-current** version while it is under an active retention period or legal
hold. A non-current-version expiration at 30 days on a bucket with 90-day
retention does nothing until day 90.

### (c.2) Bucket type check

On **S3 Express One Zone directory buckets**, lifecycle works differently, and
so do authorization, request rates and replication. Quotes in this section
are from [Working with S3 Lifecycle for directory
buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-objects-lifecycle.html)
unless another page is named.

- **Actions:** "For objects in directory buckets, you can create lifecycle rules
  to expire objects and delete incomplete multipart uploads. However, S3
  Lifecycle for directory buckets doesn't support transition actions between
  storage classes." [Differences for directory
  buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-differences.html)
  lists "S3 Object Lock", "Requester Pays", "S3 Access Grants", "S3
  Multi-Region Access Points", "S3 Object Lambda Access Points", "S3
  Versioning", "S3 Replication", "Object tags", "S3 Event Notifications" and
  "Server access logs" among the features directory buckets do not support.
- **Reads:** [Authorizing Regional endpoint API operations with
  IAM](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-security-iam.html):
  "With directory buckets, you must use the S3 Express One Zone namespace to
  grant permissions, called s3express." The default agent role's managed
  policy, `AIDevOpsAgentAccessPolicy` (checked against versions 17 and 19;
  version 19 has been the default version since 2026-12-17), grants no
  `s3express:` action. So make no S3 read of a directory bucket or its access
  points, in Step 1 or Step 2, optional reads included: ask the user for the
  configuration the family's checks use (on the lifecycle path, its bucket
  policy and lifecycle configuration), and mark each check **not performed** if
  it is not supplied. The same page gives the directory bucket ARN format,
  `arn:aws:s3express:region:account-id:bucket/base-bucket-name--zone-id--x-s3`,
  so a bucket name that ends in `--x-s3` matches the directory bucket name
  format.
- **Permission:** "You must grant the s3express:CreateSession permission with
  ReadWrite session mode to the S3 Lifecycle service principal
  (lifecycle.s3.amazonaws.com). If you don't grant this permission, or if an
  active policy explicitly denies delete permissions to the S3 Lifecycle service
  principal, S3 Lifecycle cannot expire objects in your directory bucket." The
  page's example grants it in a bucket policy, so check the grant in the bucket
  policy the user supplies (**Reads**, above).
- **Evidence:** "For objects stored in directory buckets, S3 Lifecycle generates
  AWS CloudTrail management and data event logs." [Troubleshooting S3 Lifecycle
  issues for directory
  buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-lifecycle-troubleshooting.html):
  "You can check your AWS CloudTrail logs for AccessDenied Trails for
  CreateSession API invocations in CloudTrail to verify if access has been
  denied." [Logging with AWS CloudTrail for directory
  buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-one-zone-logging.html):
  "By default, CloudTrail trails don't log data events", and it lists
  `CreateSession`, `DeleteObject`, `DeleteObjects` and `AbortMultipartUpload`
  among the data events. `LookupEvents` ([API
  reference](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html)):
  "Looks up management events or CloudTrail Insights events that are captured by
  CloudTrail." So without a trail that logs those data events, an empty
  CloudTrail result is not evidence of no lifecycle activity, or of no denial,
  on a directory bucket either; ask for that trail.
- **Access-denied:** [Authenticating and authorizing
  requests](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-authenticating-authorizing.html):
  "The access control boundary for directory buckets is set only at the bucket
  level." and "Access to bucket-level actions can be granted only in IAM
  identity-based policies (user or role), not bucket policies." [Authorizing
  Zonal endpoint API operations with
  CreateSession](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-create-session.html):
  "To retrieve and use a session token, you must allow the
  s3express:CreateSession action for your directory bucket in an
  identity-based policy or a bucket policy." and "In your bucket policy, you can
  specify the s3express:SessionMode condition key to explicitly control who can
  create a ReadWrite or ReadOnly session." The **Reads** page: "CreateSession
  enables access for all object level operations." [High performance
  workloads](https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-high-performance.html):
  "Unlike object-management actions, bucket management actions cannot be
  cross-account. Only the bucket owner can perform those actions." and "You can
  grant same-account or cross-account access to Zonal API operations."
  [Configuring IAM policies for using access points for directory
  buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-directory-buckets-policies.html):
  "Access point policies require bucket ARNs or access point ARNs." Its example
  ARN is `arn:aws:s3express:region:account-id:accesspoint/myaccesspoint--zoneID--xa-s3`,
  and its condition keys are `s3express:DataAccessPointArn` and
  `s3express:DataAccessPointAccount`. [Working with directory
  buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-overview.html):
  "Directory buckets have all S3 Block Public Access settings enabled by
  default. S3 Object Ownership is set to bucket owner enforced and access
  control lists (ACLs) are disabled. You can't modify these settings." So on a
  directory bucket these rules do not hold: the bucket policy arm of (a.2) for a
  bucket-level action, the object ARN of layer 3, the bucket policy allow of
  layer 6 for a bucket-level action, the `s3:ListBucket` reading of layer 13,
  and the standard row, the `/object/<key>` suffix and the
  `s3:DataAccessPointAccount` key of (a.4). Recommend no policy change for a
  bucket-level action from another account. For object-level access from
  another account, the pages quoted here do not say whether both sides must
  allow, so name the caller's identity policy and the bucket policy as
  candidates, as (a.3) does for an unread caller policy. Layers 9, 11 and 12,
  and the Multi-Region and Object Lambda rows of (a.4), name features the
  **Actions** list says directory buckets do not support, and layers 1 and 7
  take the bucket's settings from the last quote. Name the bucket type and these differences,
  judge the `s3express:` action, any `s3express:SessionMode` condition and any
  access point policy from what the user supplies (**Reads**), mark each unread
  layer **not performed**, and give no verdict from the rules that do not
  hold, a masked 404 included.
- **Request rate:** [Optimizing S3 Express One Zone
  performance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-optimizing-performance.html):
  "Individual directories automatically scale to higher request rates without
  requiring you to gradually increase traffic or distribute requests across
  randomized prefixes." and "Directory buckets distribute load automatically,
  so you don't need to add entropy to object key prefixes." Working with
  directory buckets (above) gives the quotas "Each directory bucket: up to
  200,000 read TPS" and "Each directory bucket: up to 100,000 write TPS", each
  with "To request a quota increase, contact Support.", and says: "Directory
  buckets in Availability Zones that receive no requests for at least 90 days
  transition to an inactive state." "When you make a request to an inactive
  bucket, it typically returns to an active state within a few minutes. During
  this transition, reads and writes return an HTTP 503 (Service Unavailable)
  error code." So cause 1 of (d.2) and the scaling rule of (d.3) do not hold on
  a directory bucket, and the skill gives no per-prefix figure there: compare
  the observed rate with those quotas (ask whether Support raised them), and ask
  whether the bucket had gone 90 days without requests. The other causes of
  (d.2) are written for general purpose buckets; name any of them there only as
  a candidate.
- **Replication:** the **Actions** list includes "S3 Replication", so do not
  walk (b) on a directory bucket: state the bucket type and that directory
  buckets do not support S3 Replication, and give no replication verdict for it.

The CloudTrail and `Deny` rules of (c.8) are for general purpose buckets. Do not
apply the general-purpose lifecycle tree to a directory bucket.

### (c.3) Rule and filter match

Confirm the rule filter (prefix, tag, size) matches the target objects. A
too-narrow filter is one cause of a rule that does nothing.

### (c.4) Conflict resolution precedence

When several rules match the same objects, S3 follows these rules. Source:
[How Amazon S3 handles conflicts in lifecycle
configurations](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-conflicts.html).
Rules 1, 2 and 3 are its three general bullets; rule 4 is its shorter-expiration
sentence; rules 5 and 6 are its Intelligent-Tiering exception paragraph.

1. **Permanent deletion beats transition** when both are eligible at the same
   time.
2. **Transition beats delete-marker creation.**
3. **Glacier Flexible Retrieval beats Standard-IA or One Zone-IA** when an
   object is eligible for both on the same day.
4. **When two expiration policies overlap, the shorter expiration policy is
   honored.**
5. **Glacier Flexible Retrieval and Deep Archive beat Intelligent-Tiering.**
6. **Intelligent-Tiering beats every other transition destination.** A bucket
   with one rule to Standard-IA at 30 days and another to Intelligent-Tiering at
   30 days transitions to **Intelligent-Tiering**, which reliably surprises
   customers who expect the cheapest destination to win.

Outside these six rules, S3 picks the **least expensive** destination, which
is the page's stated criterion ("S3 Lifecycle transitions your objects to the
lower-cost storage class"). The docs publish no ordered list of destinations,
so do not assert one; name the two candidate destinations and the cost
comparison instead.

### (c.5) The 128 KB minimum, its override, and the regression trigger

- **Since September 2024, objects smaller than 128 KB do not transition to ANY
  storage class by default**, not only the infrequent-access classes. The
  Glacier branches inherit this.
- **Override:** add an explicit `ObjectSizeGreaterThan` or `ObjectSizeLessThan`
  filter to the rule, or set the transition-size-minimum default header on the
  configuration request. This is the recommendation to hand back. [Transitioning
  objects using Amazon S3
  Lifecycle](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-transition-general-considerations.html)
  scopes the header: "If your use case requires, you can change the default
  transition behavior so that objects smaller than 128KB will transition to S3
  Glacier Flexible Retrieval and S3 Glacier Deep Archive. To do this, use the
  optional x-amz-transition-default-minimum-object-size header in a
  PutBucketLifecycleConfiguration request."
- **The regression trigger.** The same page: "Configurations created before
  September 2024 retain the previous transition behavior unless you modify
  them. That is, if you create, edit, or delete rules, the default transition
  behavior for your configuration changes to the updated behavior." So "my old
  rule stopped transitioning small objects and I never touched it" fits an edit
  to a different rule in the same configuration. This presents as a service
  defect and is not one.
- **Cost warning before recommending a bulk transition:** [Setting an S3
  Lifecycle configuration on a
  bucket](https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-to-set-lifecycle-configuration-intro.html):
  "For transitions to S3 Glacier Flexible Retrieval and S3 Glacier Deep
  Archive, the per-object storage overhead (40 KB per object) and minimum
  storage duration charges (90 days for S3 Glacier Flexible Retrieval, 180 days
  for S3 Glacier Deep Archive) also begin when the lifecycle rule is satisfied,
  regardless of when the physical transition occurs." So a bucket of millions of
  small objects can see costs **rise** on transition.

### (c.6) The transition waterfall is not linear

- **Intelligent-Tiering onward transitions depend on the object's current access
  tier:** Frequent or Infrequent can go to One Zone-IA, Glacier Instant
  Retrieval, Glacier Flexible Retrieval, or Deep Archive; Archive Instant Access
  can go to the three Glacier classes; Archive Access can go to Glacier Flexible
  Retrieval or Deep Archive; Deep Archive Access can only go to Deep Archive.
- **One Zone-IA cannot transition to Glacier Instant Retrieval.** For One
  Zone-IA, the supported transitions on [Transitioning objects using Amazon S3
  Lifecycle](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-transition-general-considerations.html)
  list only "The S3 One Zone-IA storage class to the S3 Glacier Flexible
  Retrieval or S3 Glacier Deep Archive storage classes." The page gives no
  reason, and does not say what S3 does with a rule that asks for it.
- **Glacier Instant Retrieval cannot go back to Standard-IA or One Zone-IA.**
  For Glacier Instant Retrieval, the same list gives only "The S3 Glacier Instant
  Retrieval storage class to the S3 Glacier Flexible Retrieval or S3 Glacier
  Deep Archive storage classes."

**Minimum storage durations** (early deletion or early transition out incurs a
pro-rated charge for the remainder):

| Storage class | Minimum duration |
|---|---|
| Standard, Intelligent-Tiering | none |
| Standard-IA, One Zone-IA | 30 days |
| Glacier Instant Retrieval, Glacier Flexible Retrieval | 90 days |
| Glacier Deep Archive | 180 days |

The table follows the Min storage duration column of [Understanding and
managing Amazon S3 storage
classes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-class-intro.html).

**Intelligent-Tiering caveats that change whether recommending it is correct:**
the **Archive Access** tier requires an explicit restore call before the object
can be read (unlike **Archive Instant Access**, which is immediate), and
Intelligent-Tiering does not tier objects below 128 KB at all, so a small-object
workload sees no benefit.

### (c.7) Versioning interplay

On a versioned bucket, distinguish current-version actions from
**non-current-version** transitions and expirations (`NoncurrentDays`). A rule
that only targets current versions leaves old versions in place, and vice versa.
See also (e) for the object-count spike this produces.

### (c.8) Where the evidence lives on a general purpose bucket: NOT CloudTrail

This section is for general purpose buckets; for a directory bucket, see (c.2).

**Lifecycle actions do not appear in CloudTrail.** They are performed by using
internal Amazon S3 endpoints and do not use the S3 DeleteObject operation, so an
empty CloudTrail result is **not** evidence of "no lifecycle activity" and must
never be reported as such. Sources: [How S3 Lifecycle interacts with other bucket
configurations](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-and-other-bucket-config.html)
("Amazon S3 Lifecycle actions aren't captured by AWS CloudTrail object level
logging.") and [Troubleshooting Amazon S3 Lifecycle
issues](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-lifecycle.html)
("Deny statements in a bucket policy don't prevent the expiration of the objects
defined in a lifecycle rule. Lifecycle actions (such as transitions or
expirations) don't use the S3 DeleteObject operation.").

Customer-visible sources:

- **S3 event notifications** (preferred): lifecycle expiration (both the delete
  and the delete-marker-created variants), lifecycle transition, and
  Intelligent-Tiering tier movement.
- **S3 server access logs.**

Security-relevant corollary: **a bucket policy `Deny` on the delete action does
not block lifecycle expiration** on a general purpose bucket, because lifecycle
does not call that action. State this in the report when a deny statement is
present. On a directory bucket, see the explicit-deny sentence in (c.2).

**Fix output:** the specific rule plus the constraint hit (clear the replication
block, add the object-size filter override,
deconflict the rules, add the non-current-version action, or configure lifecycle
on the destination bucket).

---

## (d) Request-Rate, 503 SlowDown, and 500 InternalError

Sources: CloudWatch `5xxErrors`, `4xxErrors`, request metrics per prefix.

### (d.1) Separate 503 SlowDown from 500 InternalError first

They are different outcomes with different answers.

**500 InternalError** is judged against the published S3 SLA, evaluated per
request type and per storage class in **five-minute intervals**:

| Storage classes | Monthly Uptime Percentage commitment | Monthly average 5-minute error rate that breaches it |
|---|---|---|
| S3 Standard, S3 Express One Zone, Glacier Flexible Retrieval, Glacier Deep Archive | 99.9% | above 0.1% |
| S3 Intelligent-Tiering, Standard-IA, One Zone-IA, Glacier Instant Retrieval | 99.0% | above 1% |

The SLA's Error Rate counts `InternalError` **and** `ServiceUnavailable` per
request type per storage class in each 5-minute interval; the commitment is on
the **average** of those intervals across the billing cycle. A single interval
above the threshold is not a breach. Judge a sustained rate, or a trend that
would break the monthly average.

Plus an orthogonal rule: a **reproducible** 500 (the same object returning 500
consistently) is worth raising **regardless of rate**.

Severity mapping:

- Sustained rate above the applicable threshold, **or** a reproducible 500:
  High or Critical, and a support case is warranted.
- Below threshold and non-reproducible: **Low** - retry with backoff, this is
  expected. Say so plainly: there is nothing to fix and no case to open.

**503 SlowDown** ("Please reduce your request rate") with rising `5xxErrors`
routes to (d.2).

**A 503 on an Expedited restore is not SlowDown.** A 503 with the code
`GlacierExpeditedRetrievalNotAvailable` on a `RestoreObject` request with the
Expedited tier is a retrieval capacity error. [RestoreObject API
reference](https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html):
"Returned if there is insufficient capacity to process the Expedited request.
This error applies only to Expedited retrievals and not to S3 Standard or Bulk
retrievals." [How do I troubleshoot an HTTP 500 or 503 error from Amazon
S3?](https://repost.aws/knowledge-center/http-5xx-errors-s3) gives the
remedies: "Use provisioned capacity units to make sure that there's Expedited
retrieval capacity available on demand.", "You can also use Standard or Bulk
retrieval options." and "You can retry the retrieval." Do not route it to
(d.2).

### (d.2) Six causes and candidates of 503 SlowDown and related throttling, with their remedies

Do not stop at hot prefix. Prefix sharding is not the fix for causes 2, 3, 5
and 6.

1. **Index or partition throttle** (general purpose bucket; directory bucket:
   c.2). [Optimizing
   performance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance.html):
   "Amazon S3 supports at least 3,500 PUT/COPY/POST/DELETE or 11,000 GET/HEAD
   requests per second per partitioned prefix and automatically scales to higher
   request rates as your traffic grows." Exceeding this on one prefix causes SlowDown even when the
   bucket overall is lightly loaded. Fix: distribute keys across more prefixes.
2. **Concurrent requests to the same key.** [How do I troubleshoot an HTTP 500
   or 503 error from Amazon
   S3?](https://repost.aws/knowledge-center/http-5xx-errors-s3): "In some
   scenarios, rapid concurrent requests to the same key can result in a 503
   response. In these scenarios, it's a best practice to retry failed
   requests." The requests go to one key, so spreading keys across prefixes does
   not change them. Fix: retry the failed requests.
3. **DNS and a single IP address.** [Performance design patterns for Amazon
   S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance-design-patterns.html):
   "DNS queries for Amazon S3 cycle through a large list of IP endpoints. But
   caching resolvers or application code that reuses a single IP address do not
   benefit from address diversity and the load balancing that follows from it."
   The page does not name 503 for this, so give it as a candidate when the
   clients sit behind a caching resolver or reuse one address. The page names
   netstat as a way to see the addresses in use, and: "When you retry a request,
   we recommend using a new connection to Amazon S3 and performing a fresh DNS
   lookup."
4. **Cross-Region copy bandwidth.** The article named in cause 2 says S3 might
   send a "503 Slow Down" response "if your requests exceed the bandwidth that's
   available to you to copy across AWS Regions." Relevant when
   a migration or backfill copies across Regions. The article lists four
   general actions for 5xx errors (a retry mechanism, a gradual increase in
   request rates, distributing objects across multiple prefixes, and monitoring
   5xx responses), and none is specific to cross-Region bandwidth.
5. **AWS KMS request quota.** [Request quotas (AWS KMS Developer
   Guide)](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html):
   "These requests count toward your quota, so AWS KMS throttles the requests if
   you exceed a combined total of 5,500 (or 10,000 or 50,000 depending upon your
   AWS Region) uploads or downloads per second of S3 objects encrypted with
   SSE-KMS." For Cross-Region Replication, [Replicating encrypted objects
   (SSE-S3, SSE-KMS, DSSE-KMS,
   SSE-C)](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-config-for-kms-objects.html)
   says: "you might experience throttling (HTTP 503 Service Unavailable errors).
   Throttling occurs when the number of AWS KMS transactions per second exceeds
   the current quota." Outside replication, these pages do not name the error S3
   returns, so give KMS as a candidate when the objects use SSE-KMS. Recommend
   **S3 Bucket Keys** first: [Reducing the cost of SSE-KMS with Amazon S3 Bucket
   Keys](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-key.html)
   says a bucket-level key works "by decreasing the request traffic from Amazon
   S3 to AWS KMS". Then a KMS quota increase: the quotas page says "All AWS KMS
   request quotas are adjustable, except for the AWS CloudHSM key store request
   quota."
6. **Hot object.** [Performance design patterns for Amazon
   S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance-design-patterns.html):
   "If an application generates high request rates (typically sustained rates
   of over 5,000 requests per second to a small number of objects), it might
   receive HTTP 503 slowdown responses." Prefix sharding does not spread
   requests for one object. Fix: the page's next sentence, "If these errors
   occur, each AWS SDK implements automatic retry logic using exponential
   backoff."; and for repeated reads, a cache, from the same page: "If a
   workload is sending repeated GET requests for a common set of objects, you
   can use a cache such as Amazon CloudFront or Amazon ElastiCache to optimize
   performance."

**`DeleteObjects`:** the pages above do not say how a `DeleteObjects` request
counts against the per-prefix request rate, so state no per-object figure for
it. [DeleteObjects API
reference](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html):
"The request can contain a list of up to 1,000 keys that you want to delete."

### (d.3) Scaling behavior that changes the recommendation

On a general purpose bucket (directory bucket: c.2), [Performance design
patterns for Amazon
S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance-design-patterns.html)
says: "Amazon S3 automatically scales in response to sustained new request
rates, dynamically optimizing performance. While Amazon S3 is internally
optimizing for a new request rate, you will receive HTTP 503 request responses
temporarily until the optimization completes." For a workload that jumps to its
peak, the same page advises to "gradually increase your traffic over time
rather than immediately jumping to peak rates" and, on a 503, to "implement
retry logic with exponential backoff". The SDK [Retry
behavior](https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html)
page says its standard mode "retries failed requests using exponential backoff
with jitter", for behavior that, the page says, "requires opting in until it
becomes the default behavior".
Always confirm backoff with jitter is implemented before recommending a
key-scheme change.

**Fix output:** name which of the six causes the evidence supports, give that
cause's own remedy (not prefix sharding by default), and confirm
backoff-with-jitter.

---

## (e) False-signal suppression rules (do NOT flag these)

Signals that look like findings but are expected behavior. Suppressing one is as
valuable as raising a real finding, because each suppression prevents an
unnecessary case. Record a suppression as an INFO observation with its reason.

**Lifecycle:**

- **Lifecycle latency is normal.** Published guidance says lifecycle actions may
  take **days or even weeks** depending on object count. Do not commit to a
  tighter window, and treat "eligible but not yet processed" as expected. Only
  investigate after several days have passed with a confirmed-correct
  configuration.
- **The lifecycle clock is `LastModified`, not the original creation date.**
  Re-uploading, copying an object onto itself, or updating metadata by copy
  resets eligibility. A customer who "refreshed" objects has reset every timer
  and nothing about the rule is wrong.
- **Object count goes UP, not down, after enabling expiration on a versioned
  bucket.** Expiring a current version deletes nothing: it makes the existing
  version non-current and adds a delete marker, so one object becomes two. The
  remedy is a companion rule with expired-object delete-marker cleanup plus
  non-current-version expiration. Presented as "lifecycle made it worse", this
  is expected behavior with a concrete fix.
- **Billing changes when the rule is satisfied, not when the physical action
  lands** (except for Intelligent-Tiering). "My bill shows the new class but the
  object still shows the old one" is expected, and minimum-duration charges
  still apply.
- **Restore a version by copying it, not by deleting the delete marker.**
  Deleting the marker races a non-current-version expiration rule that may
  remove the very version being recovered.
- **On a general purpose bucket, an empty CloudTrail result is not evidence of
  no lifecycle activity** (c.8). For a directory bucket, see (c.2).

**Replication:**

- **SSE-C objects replicate** (b.2). Do not report encryption type as the cause.
- **Objects predating the rule not replicating** is expected, not a fault (b.2).
- **A destination whose objects never transition or expire** is a missing
  destination lifecycle configuration, not a replication defect (b.2).
- **RTC "misses" while the source exceeds the S3 request-rate guidelines or the
  1 Gbps replication quota** are outside the RTC commitment by definition (b.3).

**Access-denied:**

- **A 403 where the key does not exist** and the caller lacks `s3:ListBucket` is,
  on a general purpose bucket, a masked 404 (a.3 step 13; directory bucket: c.2),
  not necessarily a policy problem.
- **An ACL-based grant not applying under `BucketOwnerEnforced`** is by design.

**Request-rate:**

- **A 500 below the SLA threshold and not reproducible** is expected; retry with
  backoff (d.1).
- **503 responses while S3 scales for a new request rate**, on a general
  purpose bucket, are temporary: apply the ramp and backoff that (d.3) quotes
  before recommending a prefix redesign (directory bucket: c.2).

---

## (f) Service-event pre-check

Before reporting a configuration root cause, state whether an **active service
event** could explain the symptom, and check the AWS Health Dashboard plus the
account's own AWS Health events. For **replication**, check **both the source
and the destination region** explicitly.

If the service-event check was not performed, present the configuration finding
as a **caveated** conclusion rather than a certainty, and say which region's
event status is unknown.

---

## (g) Hard-stop referrals: where nobody at AWS will do it for the customer

The recommend-only posture of this skill is a self-imposed limit. For at least
one high-volume case it is also a **policy** limit, and saying so is the useful
answer.

- **Locked out of a bucket by its own bucket policy.** When the request cannot
  meet the bucket policy's conditions, as with a deny-all bucket policy,
  administrative access isn't sufficient to delete the bucket policy
  conditions that cause the lockout, and **AWS Support can't access a bucket
  policy on the customer's behalf**. The page states: "For security and privacy
  reasons, AWS Support doesn't have access to customer data and can't access a
  bucket policy on your behalf" and "Administrative access isn't sufficient to
  delete bucket policy conditions"
  ([s3-accidentally-denied-access](https://repost.aws/knowledge-center/s3-accidentally-denied-access)).
  The customer-facing paths, in the page's order: when the request can meet the
  bucket policy's conditions, meet them and then fix the policy; otherwise, for
  a member account in AWS Organizations, use **centralized root access** with
  **Privileged root actions in member accounts** enabled, from the management
  account or the delegated administrator for IAM; otherwise the **account root
  user**. The IAM pages state: "Select **Privileged root actions in member
  accounts** to allow the management account and the delegated administrator
  for IAM to perform certain tasks that require root user credentials"
  ([id_root-enable-root-access](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-enable-root-access.html))
  and "Once you launch a privileged session, you can delete a misconfigured
  Amazon S3 bucket policy"
  ([id_root-user-privileged-task](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user-privileged-task.html)).
  Name that capability, not **Root credentials management**, which the first
  page describes as allowing "the management account and the delegated
  administrator for IAM to delete root user credentials for member accounts".
  A member account whose root user credentials were deleted needs **Privileged
  root actions in member accounts** enabled to recover them: "You must enable
  Privileged root actions in member accounts to allow member accounts to
  recover their root user credentials after they have been deleted"
  ([id_root-enable-root-access](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-enable-root-access.html)).
  For a Deny statement with no condition block, the page's table pairs the
  condition type "Condition block in Deny statement is missing" with the action
  "Use root user access." Naming this turns a case that would otherwise
  round-trip several times into one answer.
- **S3 Access Grants control-plane behavior** is owned separately from the S3
  data path. This matters only for setting expectations on response time, not
  for the referral text.

Also, when the tree is **ambiguous** after the walk: name the top two candidates
with the single next read-only check that disambiguates each, **and state which
of `s3:GetBucketRequestPayment` and `s3:ListAccessPoints` was refused, if either
was**. Staying silent about an unperformed read implies coverage the diagnosis
did not have.

---

## (h) Escalation-readiness packet

When the diagnosis cannot be self-served, end the report with this bundle,
framed as **"what AWS Support will ask for if you open a case"**, so the
customer's first reply is complete.

**All families:** bucket name and region; AWS account id; a time window in
**UTC** with the timezone stated; the exact error code and message; the
operation; whether the issue is new or a regression; and what changed.

**Access-denied:** several example request identifiers (not one); the requesting
principal ARN; the access method (console, CLI, SDK, or presigned URL); whether
the caller is same-account, cross-account, or cross-organization; and the full
set of relevant policies - identity policy, bucket policy, VPC endpoint policy,
SCP, permissions boundary, session policy, and the KMS key policy.

**Replication:** source and destination bucket and region; the replication
configuration; example keys not replicating **with their replication status**;
the replication role ARN and its policy; the destination bucket policy for
cross-account; the replication metrics; and **when the objects were uploaded
relative to when the rule was created**.

**Lifecycle:** the complete lifecycle configuration; example keys; per-object
last-modified, storage class, and size; when the objects became eligible; and an
S3 Inventory report if one exists.

**Request-rate:** the prefixes involved; observed request rate; read and write
mix; error frequency and duration; whether retry with backoff and jitter is
implemented; and the key naming scheme.

---

## (i) Read permissions: API call to IAM action, and reads the default role lacks

For five of the Step 2 reads the IAM action name is **not** the API name.
Writing a policy from the API name silently grants nothing, which produces a
policy that looks correct and denies anyway, the exact failure mode this skill
diagnoses. Use the right-hand column in policies:

| API call | IAM action to grant |
|---|---|
| `GetBucketPolicy` | `s3:GetBucketPolicy` |
| `GetBucketAcl` | `s3:GetBucketAcl` |
| `GetBucketOwnershipControls` | `s3:GetBucketOwnershipControls` |
| `GetPublicAccessBlock` | **`s3:GetBucketPublicAccessBlock`** |
| `GetBucketEncryption` | **`s3:GetEncryptionConfiguration`** |
| `GetBucketVersioning` | `s3:GetBucketVersioning` |
| `GetBucketReplication` | **`s3:GetReplicationConfiguration`** |
| `GetBucketLifecycleConfiguration` | **`s3:GetLifecycleConfiguration`** |
| `GetObjectLockConfiguration` | **`s3:GetBucketObjectLockConfiguration`** |
| `GetBucketLocation` | `s3:GetBucketLocation` |
| `GetAccessPoint` | `s3:GetAccessPoint` |
| `GetAccessPointPolicy` | `s3:GetAccessPointPolicy` |

On a general purpose bucket, all twelve IAM actions above are granted by
`AIDevOpsAgentAccessPolicy`. For a directory bucket, see (c.2).

**Two optional reads are not granted under the default agent role.** Checked
against `AIDevOpsAgentAccessPolicy` (versions 17 and 19; version 19 has been the
default version since 2026-12-17), the managed policy that the CLI onboarding
guide of AWS Ops Agent (formerly AWS DevOps Agent) attaches to the Agent Space
role it creates, `DevOpsAgentRole-AgentSpace`. A deployment can grant both from the
`BeyondAgentBaselineOptional` statement of `automation/iam-policy.json`, so call
each when it applies and use the fallback only when the call is refused:

| Read | Call it when | If the call is refused |
|---|---|---|
| `s3:GetBucketRequestPayment` | Requester Pays could explain an access-denied failure. When the call succeeds, apply the Payer reading in (a.5). | Requester Pays cannot be read. Do not report it as checked. Treat it as undetermined and fall back to the error signal: name the header rule fix in (a.5) for the failing request as a candidate rather than a confirmed finding. |
| `s3:ListAccessPoints` | Access points matter to an access-denied failure and none is named. Read the result, empty or not, by the ListAccessPoints reading in (a.4). | Access points cannot be *enumerated*, so ask for the access point name rather than discovering it. `s3:GetAccessPoint` and `s3:GetAccessPointPolicy` **are** granted, so a named standard access point (from the user, or from the ARN in the error or CloudTrail event) is then read or asked for by the access point owner rule in (a.4), and for a Multi-Region or Object Lambda Access Point, whose reads the skill does not call, ask for its configuration and policy (a.4). |

When either call is refused, state that the check was not performed instead of
implying it passed.

---

## (j) Severity definitions

| Severity | Meaning | Example |
|---|---|---|
| **Critical** | Data exposure risk or total loss of a protected access path; act now. | Bucket policy grants public `s3:GetObject` while BPA is off; or all replication stopped with growing `BytesPendingReplication` on a DR-critical bucket; or a reproducible 500 InternalError on a production read path. |
| **High** | Primary workflow broken for a whole principal or account; no data-loss risk. | Cross-account role fully denied by missing `kms:Decrypt`; replication rule `Disabled` so no new objects replicate; 500 error rate sustained above the applicable SLA threshold (0.1% or 1% by storage class); a large lifecycle backlog blocked by `FAILED` replication and accruing storage cost. |
| **Medium** | Partial or intermittent failure with a workaround. | 503 SlowDown on one hot prefix while other prefixes succeed; some objects skip a lifecycle transition due to the 128 KB minimum; a moderate blocked-lifecycle backlog behind a replication stall; a directory bucket whose lifecycle cannot expire objects because the S3 Lifecycle service principal lacks the `s3express:CreateSession` ReadWrite grant (c.2). |
| **Low** | Cosmetic, expected behavior, or config drift with no current impact. | Lifecycle rule "not expiring" because objects have not yet reached the configured age, or because lifecycle latency of days is normal; existing objects not replicated because Batch Replication was never run; 500 InternalError below the SLA threshold and not reproducible (retry with backoff); object count rising after enabling versioned-bucket expiration. |

---

## Reference Links

- Troubleshoot Access Denied (403) in Amazon S3:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-403-errors.html
- How Amazon S3 authorizes a request:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-s3-evaluates-access-control.html
- IAM policy evaluation logic:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
- Guidelines for using the available access policy options:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-policy-alternatives-guidelines.html
- Blocking public access to your Amazon S3 storage:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
- Controlling ownership of objects and disabling ACLs:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html
- S3 Access Grants:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-grants.html
- Getting started with S3 Access Grants:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-grants-get-started.html
- GetDataAccess API reference:
  https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_GetDataAccess.html
- Using Requester Pays buckets:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/RequesterPaysBuckets.html
- Troubleshoot 403 Access Denied (re:Post Knowledge Center):
  https://repost.aws/knowledge-center/s3-troubleshoot-403
- Regain access after accidentally denying access in a bucket policy:
  https://repost.aws/knowledge-center/s3-accidentally-denied-access
- AWS account root user:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html
- Centralize root access for member accounts (capabilities to enable):
  https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-enable-root-access.html
- Perform a privileged task on a member account:
  https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user-privileged-task.html
- Replicating objects overview:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication.html
- Configuring replication (V1 and V2 configuration elements):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
- Replicating objects encrypted with SSE-C and SSE-KMS:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-config-for-kms-objects.html
- S3 Replication Time Control (RTC):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-time-control.html
- Replicating existing objects with S3 Batch Replication:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-batch-replication-batch.html
- What does Amazon S3 replicate?:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html
- Batch Replication IAM policies:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-batch-replication-policies.html
- Replication failure reasons:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-failure-codes.html
- Troubleshooting S3 Batch Operations:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshooting-batch-operations.html
- Managing Object Lock (replication token):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html
- Managing your storage lifecycle:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lifecycle-mgmt.html
- Lifecycle configuration elements and rules:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
- Setting a lifecycle configuration (considerations):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-to-set-lifecycle-configuration-intro.html
- Transitioning objects (constraints, minimums, and the object-size default):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-transition-general-considerations.html
- Expiring objects (general considerations):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html
- Troubleshoot lifecycle (replication and Object Lock blockers):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-lifecycle.html
- Lifecycle and other bucket configurations:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-and-other-bucket-config.html
- Working with delete markers:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeleteMarker.html
- Lifecycle on S3 Express One Zone directory buckets:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-objects-lifecycle.html
- Differences for directory buckets:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-differences.html
- Troubleshooting S3 Lifecycle issues for directory buckets:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-lifecycle-troubleshooting.html
- Logging with AWS CloudTrail for directory buckets:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-one-zone-logging.html
- Authorizing Regional endpoint API operations with IAM (directory buckets):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-security-iam.html
- Authenticating and authorizing requests (directory buckets):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-authenticating-authorizing.html
- Authorizing Zonal endpoint API operations with CreateSession:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-create-session.html
- Working with directory buckets (Block Public Access, Object Ownership, quotas):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-overview.html
- Optimizing S3 Express One Zone performance:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-optimizing-performance.html
- High performance workloads (directory buckets):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-high-performance.html
- Configuring IAM policies for using access points for directory buckets:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-directory-buckets-policies.html
- S3 Express One Zone:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-one-zone.html
- Storage classes:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-class-intro.html
- Best practices design patterns: optimizing S3 performance:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance.html
- Performance design patterns (horizontal scaling and request parallelization):
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/optimizing-performance-design-patterns.html
- Reducing the cost of SSE-KMS with S3 Bucket Keys:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-key.html
- How do I troubleshoot an HTTP 500 or 503 error from Amazon S3? (same-key
  requests, cross-Region copy bandwidth, Expedited retrievals):
  https://repost.aws/knowledge-center/http-5xx-errors-s3
- RestoreObject API reference (GlacierExpeditedRetrievalNotAvailable):
  https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
- DeleteObjects API reference:
  https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
- AWS KMS request quotas (SSE-KMS uploads and downloads):
  https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html
- Retry behavior in the AWS SDKs and Tools Reference Guide:
  https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html
- Amazon S3 Service Level Agreement:
  https://aws.amazon.com/s3/sla/
- Amazon S3 event notifications and event types:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-event-types-and-destinations.html
- Monitoring metrics with Amazon CloudWatch:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudwatch-monitoring.html
- Logging with CloudTrail:
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging.html
- CloudTrail LookupEvents API reference:
  https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
- AWS Health Dashboard (service events):
  https://health.aws.amazon.com/health/status
- AWS Ops Agent CLI onboarding guide (the Agent Space role and its managed policy):
  https://docs.aws.amazon.com/devopsagent/latest/userguide/getting-started-with-aws-devops-agent-cli-onboarding-guide.html
