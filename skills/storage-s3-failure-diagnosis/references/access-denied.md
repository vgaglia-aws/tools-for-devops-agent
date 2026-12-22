# S3 Failure Diagnosis - Access-Denied (403)

## (a) Access-Denied (403) Decision Tree

S3 authorization is a layered evaluation. The mental model:

- **Any explicit `Deny` anywhere wins immediately.**
- **Absent an explicit deny, the principal needs an explicit `Allow`** from an
  applicable policy; if none applies, the result is an **implicit deny**.

This tree is written for general purpose buckets; for a directory bucket, (c.2 in lifecycle.md)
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
  differences in (c.2 in lifecycle.md).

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
bucket, see (c.2 in lifecycle.md)) is:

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

On a general purpose bucket (for a directory bucket, see (c.2 in lifecycle.md)), use
`GetBucketPolicy`, `GetBucketAcl`, `GetBucketOwnershipControls`,
`GetPublicAccessBlock`, `GetBucketEncryption`, `GetAccessPoint` /
`GetAccessPointPolicy`, and CloudTrail `LookupEvents` (errorCode=AccessDenied)
to source each check. Two optional reads also source checks: on an
access-denied diagnosis, `GetBucketRequestPayment` when Requester Pays could
explain the denial (layer 11), and `ListAccessPoints` when access points matter
and none is named (layer 10). If either call is refused, use the fallback in
section (i) in cross-family-checks.md. Walk in the order of (a.1):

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
   `/*` object ARN, not the bucket ARN; directory bucket: c.2 in lifecycle.md), no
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
6. **Resource owner allow** (directory bucket: c.2 in lifecycle.md) - a bucket policy `Allow`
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
    directory bucket: c.2 in lifecycle.md).
11. **Requester Pays** - see (a.5).
12. **S3 Access Grants** - see (a.6). Check this BEFORE auditing `s3:GetObject`,
    because on an Access Grants path `s3:GetObject` is the wrong action to look
    for.
13. **Object missing / cross-account ownership** (directory bucket: c.2 in lifecycle.md) - on a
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
none is named; if either call is refused, use the fallback in section (i) in cross-family-checks.md. Ask
the user for, and mark **not performed** if not supplied: the account-level
Block Public Access settings, the KMS key policy, the caller's identity policy,
permissions boundary and session policy, any SCP or RCP, the replication and
Batch Operations role policies, the VPC endpoint policy, Batch Replication job
status, Access Grants grants and locations, the configuration and policy of a
standard access point that is not in an account the agent can read (the access
point owner rule, a.4), the configuration and policy of a
Multi-Region or Object Lambda Access Point (a.4), and any directory-bucket
configuration (c.2 in lifecycle.md). This skill does not read a cross-account caller's identity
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
directory bucket has its own shape; see (c.2 in lifecycle.md)):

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
of a directory bucket, see (c.2 in lifecycle.md).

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
granted under the default agent role (section (i) in cross-family-checks.md). It is also a call only the
bucket owner can make: "To use this version of the operation, you must be the
bucket owner"
([GetBucketRequestPayment](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketRequestPayment.html)).
For a bucket owned by an account other than the one making the call, treat the
call as refused and use the fallback in section (i) in cross-family-checks.md. When the call is refused,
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
