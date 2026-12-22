# S3 Failure Diagnosis - Replication

## (b) Replication Decision Tree

Sources on a general purpose bucket: `GetBucketReplication`,
`GetBucketVersioning`, `GetBucketEncryption`, and CloudWatch
`ReplicationLatency`, `BytesPendingReplication`, `OperationsPendingReplication`.
For a directory bucket, see (c.2 in lifecycle.md).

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
lifecycle** (see c.1 in lifecycle.md). So a replication backlog has a **cost** side effect: the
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
