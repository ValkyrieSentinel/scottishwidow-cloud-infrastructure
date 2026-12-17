# Hunt

The `hunt` root owns the Hunt Host, a `t4g.medium` EC2 instance that runs DuckDB queries against the Corpus. The Hunt Host is disposable. It parses content that an attacker controls, so it has its own VPC and accepts no inbound connections. For the environment, see the [Honeynet README](../../../hetzner/honeynet/README.md). For the terms, see [CONTEXT.md](../../../hetzner/honeynet/CONTEXT.md).

| Item | Value |
| --- | --- |
| Stack component | `aws/honeynet/hunt` |
| Stack | `honeynet` |
| State key | `honeynet/hunt/terraform.tfstate` in `tf-state-scottishwidow-hetzner` |
| Providers | `aws` |

## Resources

| Module | Owns |
| --- | --- |
| `vpc` | The hunt VPC `10.40.0.0/26` with four subnets in `eu-central-1a`. The Hunt Host uses `public_1`. |
| `hunt_host` | The Hunt Host: Ubuntu 24.04 minimal arm64, a 20 GB encrypted gp3 root volume, a public IPv4 |
| `hunt_host_sg` | The security group: no inbound rules, HTTPS outbound only |
| `hunt_host_role` | The instance role: SSM Session Manager, and `s3:ListBucket` and `s3:GetObject` on the Corpus and on the Address Registry |
| `ssm_scratch` | The scratch bucket for the `aws_ssm` Ansible connection. Objects expire after 1 day. |

This root does not read the `corpus` state. It builds the Corpus bucket name from `corpus_bucket_prefix`, and the Address Registry bucket name from `address_registry_bucket_prefix`, each with the account ID and the region.

## Outputs

| Output | Use |
| --- | --- |
| `hunt_host_instance_id` | The target of an SSM session |
| `ssm_scratch_bucket_name` | The `configure-hunt` and `verify-hunt` workflows export it as `SSM_SCRATCH_BUCKET` |
| `corpus_bucket_name` | The workflows export it as `CORPUS_BUCKET` |
| `address_registry_bucket_name` | The workflows export it as `ADDRESS_REGISTRY_BUCKET` |
| `hunt_vpc_id`, `hunt_host_role_arn`, `ssm_scratch_bucket_region` | Reference only |

## Ansible

Ansible configures the Hunt Host over SSM only. The inventory finds the instance by the tags `Name=hunt-host` and `env=honeynet`.

| Playbook | Does |
| --- | --- |
| `site.yml` | Runs the `duckdb` and `corpus_views` roles |
| `verify.yml` | Checks that the views open, that a `dt` filter reads one partition only, that the Session Evidence probe joins to its Suricata flow and is marked as verification traffic, that every closed Cowrie session has a duration, that `corpus_coverage` has rows for each source, that the pinned Registry Release gives AS 13335 for `1.1.1.1`, and that a 13-month scan completes. It also checks that the Operator profile reads the Corpus from the workstation, and that the Registry Release in the Address Registry matches its pinned sha256. |
| `refresh_address_registry.yml` | Runs on the workstation only. Builds one Registry Release and uploads it. The `refresh-address-registry` workflow runs it. See [Address Registry refresh](../../../hetzner/honeynet/README.md#address-registry-refresh). |

| Role | Does |
| --- | --- |
| `duckdb` | Installs the DuckDB CLI and the `httpfs` and `aws` extensions with pinned checksums, writes the session file with one secret for the Corpus and one for the Address Registry, and installs the `hunt` command |
| `corpus_views` | Creates the normalising views and the `address_owner` macro in `/var/lib/hunt/hunt.duckdb`. Its defaults pin the Registry Release. |

The database holds views only. Every query reads the Corpus over S3, so a rewritten view runs again over all stored records with no reprocessing.

| View | Holds |
| --- | --- |
| `corpus_records` | Every Corpus record, verbatim |
| `suricata_records`, `suricata_events`, `suricata_alerts`, `suricata_flows` | Suricata EVE records |
| `cowrie_records`, `cowrie_events` | Cowrie records |
| `opencanary_records`, `opencanary_events` | OpenCanary records |
| `honeypot_sessions` | Honeypot sessions from Cowrie and OpenCanary |
| `flow_sessions` | Suricata flows joined to Honeypot sessions |
| `alert_sessions` | Suricata alerts joined to `flow_sessions` on `flow_id`, `host`, and `dt` via `LEFT JOIN`, keeping unmatched alerts with `NULL` session columns |
| `corpus_coverage` | One row for each `source`, `host` and `dt`, with the first and last event time and the record count |
| `address_registry` | The IPv4 ranges of the pinned Registry Release, with `asn`, `as_organisation` and `country_code` |
| `honeypot_sessions_enriched`, `suricata_alerts_enriched` | The base view, and the `asn`, `as_organisation` and `country_code` of `src_ip` |
| `hunt_rule_hits` | One row for each Suricata rule from a Hunt, rule revision and `dt`, with the alert count and the first and last alert time. It excludes verification traffic. The SID range is `corpus_views_hunt_sid_min` and `corpus_views_hunt_sid_max` in [`roles/corpus_views/defaults/main.yml`](./ansible/roles/corpus_views/defaults/main.yml). |
| `verification_markers` | The Cowrie records that only the Honeynet verification run sends, with the Operator address and the time |

## Provisioning

The `apply` workflow applies this root last. To provision the Hunt Host alone:

```sh
atmos workflow apply-hunt -f honeynet      # applies this root
atmos workflow configure-hunt -f honeynet  # installs DuckDB and creates the views
atmos workflow verify-hunt -f honeynet     # runs verify.yml
```

Run the Honeynet `verify` workflow before `verify-hunt`. `verify-hunt` looks for the Session Evidence probe from the last 7 days.

## Run a Hunt

Open an SSM session from the repository root, then run `hunt`:

```sh
atmos terraform init aws/honeynet/hunt -s honeynet
aws ssm start-session --target "$(atmos terraform output aws/honeynet/hunt -s honeynet --skip-init -- -raw hunt_host_instance_id)"
hunt
```

`hunt` opens the database read-only, loads the Corpus secret from the instance profile and sets a spill directory for the session. DuckDB has a memory limit of 2 GB.

Filter on `dt` so that a query reads only the partitions it needs. To compare counts across periods, divide by the collection time in `corpus_coverage`.

The Honeynet `verify` workflow writes its own traffic into the Corpus, and the Corpus keeps it verbatim. The `*_events` views and every view built on them have a `verification` column. To exclude the verification traffic, add `WHERE NOT verification`. The rule is in the comment above `verification_markers` in [`views.sql.j2`](./ansible/roles/corpus_views/templates/views.sql.j2). The marker values are the `corpus_views_verification_*` values in [`roles/corpus_views/defaults/main.yml`](./ansible/roles/corpus_views/defaults/main.yml). They must match the Honeynet `verify.yml` and `group_vars/all.yml`. A view with the `verification` column reads all Cowrie records, also when the query filters on `dt`.

The owner columns come from the pinned Registry Release, not from the event date. An IPv6 address gives NULL. `country_code` is where the range is located, not where the AS is registered. To add the owner to another view, join `address_registry` on `address_owner(<address>) >= ip_from` with an `ASOF LEFT JOIN`.

## Teardown

```sh
atmos terraform destroy aws/honeynet/hunt -s honeynet
```

The Corpus does not change. The `destroy` workflow also destroys this root first.

## Rules

- The only transport to the Hunt Host is SSM. There is no SSH key and no inbound port.
- `corpus_bucket_prefix` and `address_registry_bucket_prefix` must match the same variables in the `corpus` root.
- `hunt_host_instance_type` must be arm64, to match the AMI.
- `corpus_views_hunt_sid_min` and `corpus_views_hunt_sid_max` must match `suricata_hunt_sid_min` and `suricata_hunt_sid_max` in the Honeynet [`group_vars/all.yml`](../../../hetzner/honeynet/ansible/playbooks/group_vars/all.yml).
- The `tags` must not match the management VPC data source in the Nextcloud root.
- Do not store Corpus data in the hunt database. Change a view in `roles/corpus_views/templates/views.sql.j2`, then run `configure-hunt`.

## Decisions

- [ADR-0018](../../../../docs/adr/0018-the-corpus-is-an-s3-bucket-in-the-shared-aws-account.md): the Corpus is an S3 bucket in the shared AWS account
- [ADR-0020](../../../../docs/adr/0020-the-corpus-keeps-source-records-verbatim.md): the Corpus keeps source records verbatim
- [ADR-0022](../../../../docs/adr/0022-the-corpus-outlives-the-honeynet.md): the Corpus outlives the Honeynet, and `corpus_coverage`
- [ADR-0024](../../../../docs/adr/0024-the-address-registry-lives-outside-the-corpus.md): the Address Registry lives outside the Corpus

### `alert_sessions` join contract

`alert_sessions` joins `suricata_alerts` (`a`) to `flow_sessions` (`fs`) via `LEFT JOIN` on `a.flow_id = fs.flow_id`, `a.host = fs.host`, and `a.dt = fs.dt`:

- Unmatched alerts remain in the result with `NULL` session columns (`source`, `session_id`, `protocol`, `honeypot_ip`, `honeypot_port`, `session_start`, `session_end`) so the Operator can count alerts whose flow session has not appeared yet.
- Joining on `dt` preserves partition pruning and matches `flow_sessions` behavior, accepting misses when a flow starts before UTC midnight and the alert is recorded on the next `dt`.
