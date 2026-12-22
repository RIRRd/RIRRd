# IRRd compatibility checklist

This checklist records four independent states for each IRRd interface:
implemented, tested, deployed and remaining. It was checked against the
source tree at `678c56e` (package version 0.1.5) on 21 December 2026. The
reference set is the IRRd 4.5.6 manual at tag `v4.5.6`
([WHOIS](https://github.com/irrdnet/irrd/blob/v4.5.6/docs/users/queries/whois.rst),
[GraphQL](https://github.com/irrdnet/irrd/blob/v4.5.6/docs/users/queries/graphql.rst),
[mirroring](https://github.com/irrdnet/irrd/blob/v4.5.6/docs/users/mirroring.rst),
[database changes](https://github.com/irrdnet/irrd/blob/v4.5.6/docs/users/database-changes.rst),
[configuration](https://github.com/irrdnet/irrd/blob/v4.5.6/docs/admins/configuration.rst)).
The [feature matrix](IRRD_FEATURE_MATRIX.md) keeps the specification
references and security requirements. Where the two documents disagree, the
code and tests cited here were read more recently.

## How to read the columns

- **Implemented** names the source file and function. `not found` means a
  search of `src/` found no implementation.
- **Tested** names a test. *Local* tests run in this repository's Rust and
  Python suites. *Oracle* tests compare with pinned IRRd 4.5.4 or 4.5.6 in
  the [upstream oracle workflow](../../.github/workflows/upstream-oracle.yml).
  `not found` means a search of `src/`, `tests/` and `tools/` found no case.
  A named test shows that the path is exercised. It does not show full
  parity.
- **Deployed** records only what the [release status](../RELEASE_STATUS.md)
  says about the public node. That page lists read-only TCP WHOIS, HTTP
  WHOIS, GraphQL, the console, policy previews, 14 NRTMv3 journals, six
  scheduled snapshots and origin validation. It does not name the build
  running there and does not list individual commands. No document records
  0.1.5 on the public node. `not recorded` means the repository has no
  statement. Development-node evidence is labelled as such.
- **Remaining** is a concrete gap for a drop-in replacement.

Paths are relative to the repository root. `smoke` means `tests/smoke.rs`,
`protocols` means `tools/testing/protocols.py` and `oracle/` means
`tools/oracle/`.

## WHOIS: IRRd-style commands

All commands are parsed in `src/whois.rs`. Session commands go through
`session_command`; queries go through `parse_query_text` and `execute_inner`.

| Command | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| `!!` | `session_command` (`Persistent`), `handle` | Local: smoke `whois_pipelines_commands_and_keeps_source_selection_per_connection`; protocols `test_tcp_pipeline_exact_frames`. Oracle: `oracle/compare_query_scope.py` `tcp` | TCP WHOIS listed; command not recorded | A session ends with an explicit error after `whois.max_session_queries` lines, 1,000,000 by default. IRRd has no such limit. |
| `!t<seconds>` | `session_command` (`Timeout`), `parse_timeout` | Local: `src/whois.rs` `tcp_timeout_command_is_separate_from_the_query_deadline_and_other_sessions`. Oracle: not found | not recorded | None known. The default is 30 seconds; an operator can lower the 1,000-second ceiling with `whois.max_idle_timeout_seconds`. |
| `!a`, `!a4`, `!a6` | `parse_query_text` (`SetRoutes`), `src/sets.rs` `routes_for_as_set` | Local: smoke `source_aliases_preserve_priority_and_obey_transport_scope`. Oracle: `oracle/compare_query_scope.py`, `oracle/compare_large_queries.py` | not recorded | Finite work and output limits return `F Too many results`. IRRd is unbounded. |
| `!g`, `!6` | `parse_query_text` (`Origin`), `Store::origin_prefixes` | Local: smoke `imports_atomically_and_serves_persisted_objects`. Oracle: `tools/differential_whois.py` default cases, `oracle/compare_query_scope.py` | README shows `!gAS3333` against the public node; no test record | Limited to 262,144 prefixes or 16 MiB. `compatibility.asdot_queries`: not found as a setting; `parse_origin` always accepts ASDOT. |
| `!i<set>`, `!i<set>,1` | `parse_query_text` (`Set`), `src/sets.rs` `members` | Local: smoke `whois_pipelines_commands_and_keeps_source_selection_per_connection`; `src/whois.rs` `set_limits_fail_without_partial_answers_on_tcp_and_http`. Oracle: `oracle/compare_query_scope.py`, `oracle/compare_large_queries.py` | not recorded | `compatibility.ipv4_only_route_set_members`: not found. |
| `!j`, `!j-*` | `parse_query_text` (`SerialRange`), `source_serial_ranges` | Local: `src/whois.rs` `advertises_nrtm3_ranges_with_per_peer_acl_and_ripe_framing`. Oracle: `tools/differential_whois.py` (`!jDIFFERENTIAL`, `!jMISSING`) | not recorded | The last-export serial follows after a scheduled export; tested in `tests/exports.rs` `both_variants_follow_the_interval_and_the_serial_survives_restart`. |
| `!J<sources>`, `!J-*` | `parse_query_text` (`Status`), `source_status` | Local: `src/whois.rs` `key_fields_templates_and_json_status_follow_the_reference_layout`. Oracle: not found | not recorded | The layout follows the IRRd 4.5.4 source; comparison with a running pinned IRRd is still pending. `serial_last_export` is set by scheduled exports. NRTMv4 server and update-time fields are always null. A source in `rpki_excluded_sources` reports `rpki_rov_filter` false (`json_status_reports_no_rov_filter_for_an_excluded_source`). |
| `!m<class>,<key>` | `parse_query_text` (`Object`), `Store::first` | Local: smoke `full_standard_class_profile_is_queryable_after_restart`. Oracle: `tools/differential_whois.py` (25 `!m` cases, legacy route keys) | not recorded | None known in the compared corpus. |
| `!o<mntner>` | `inverse_query("mnt-by")` | Local: `src/whois.rs` `default_limits_return_thousands_of_objects_for_every_search_form`; `tests/compact_writable.rs` `nrtm3_rollback_keeps_indexes_cursor_and_journal_in_step`. Oracle: not found | not recorded | Limited by `whois.max_objects` (262,144) and `whois.max_object_bytes` (96 MiB). Beyond either limit the reply is `F Too many results`. IRRd is unbounded. |
| `!n<text>` | `session_command` (`Identify`); the value is discarded | Local: `tools/bgpq3-integration/check.py` `run` (manual tool, not in a workflow). Oracle: not found | not recorded | The client name is not logged. |
| `!r<prefix>` | `parse_query_text`, `route_query`, `Store::routes_matching_prefix` | Local: smoke `imports_atomically_and_serves_persisted_objects`. Oracle: `tools/differential_whois.py` | not recorded | Limited by `whois.max_objects` (262,144) and `whois.max_object_bytes` (96 MiB). |
| `!r<prefix>,o` | `Store::origins_at_prefix` | Same local test. Oracle: `tools/differential_whois.py`, `oracle/compare_query_scope.py` | not recorded | Limited to 262,144 origins or 16 MiB. |
| `!r<prefix>,l` | `PrefixMatch::ClosestCovering` | Same local test. Oracle: `tools/differential_whois.py` | not recorded | Limited by `whois.max_objects` (262,144) and `whois.max_object_bytes` (96 MiB). |
| `!r<prefix>,L` | `PrefixMatch::AllCovering` | Same local test. Oracle: `tools/differential_whois.py` | not recorded | Limited by `whois.max_objects` (262,144) and `whois.max_object_bytes` (96 MiB). |
| `!r<prefix>,M` | `PrefixMatch::MoreSpecific` | Same local test. Oracle: `tools/differential_whois.py` | not recorded | Limited by `whois.max_objects` (262,144) and `whois.max_object_bytes` (96 MiB). A query for most of a full IPv4 table still exceeds the default. |
| `!s<sources>`, `!s-lc` | `session_command` (`SelectSources`, `ListSources`), `select_sources` | Local: smoke `source_aliases_preserve_priority_and_obey_transport_scope`; protocols `test_tcp_sessions_keep_source_selection_private`. Oracle: `oracle/compare_query_scope.py`, `oracle/compare_source_aliases.py` | not recorded | `sources_default` as a separate setting: not found. The default is every configured source in order, followed by the configured aliases. `!s-*` is a no-op, as in IRRd 4.5.4. |
| `!e<sets>`, `!e-lc` | `session_command` (`Exclude`, `ListExclusions`), `parse_exclusions` | Oracle: `oracle/compare_query_scope.py` (`tcp_exclusions`). `!e-lc`: not found | not recorded | Add a case for `!e-lc`. |
| `!v` | `execute_inner` (`Version`) | Local: `src/whois.rs` `parses_one_bounded_line_and_normalises_legacy_route_keys`; protocols `test_large_mirrored_record_is_retained_but_public_queries_fail_with_limits`. Oracle: not found | Compose health check uses `!v`; public node not recorded | Replies `rust-irrd <version>`. Clients that parse `IRRd -- version` need a change. |
| `!fno-rpki-filter` | `session_command` (`IncludeInvalid`), `src/rov_filter.rs` | Local: smoke `rov_filter_is_connection_scoped_for_diagnostics_and_reloads_without_irr_writes` | not recorded | Filtering is off by default, unlike IRRd in RPKI-aware mode. |
| `!fno-scope-filter` | `session_command` (`IncludeScope`), `src/storage_policy.rs` | WHOIS command: not found. Policy: `src/storage_policy.rs` `overlapping_preferences_use_pinned_global_sources_and_scope_is_independent` | not recorded | Add a TCP session case. |
| `!fno-route-preference-filter` | `session_command` (`IncludeSuppressed`), `src/storage_policy.rs` | WHOIS command: not found. Policy: same test as above | not recorded | Add a TCP session case. |
| `A`/`C`/`D`/`F` framing | `frame_irrd`, `frame_values`, `frame_objects` | Local: protocols `test_tcp_utf8_length_is_bytes`; `src/whois.rs` `missing_parameters_use_the_reference_error_text`. Oracle: `tools/differential_whois.py` compares framing before content | not recorded | Missing-parameter and `!s` errors use IRRd's text; `oracle/compare_query_scope.py` compares `!a` and `!i` exactly. Other error text after `F` still differs. |

## WHOIS: RIPE-style queries and flags

Flags are consumed by `ripe_modifiers` and queries by `parse_query_text`,
both in `src/whois.rs`.

| Query or flag | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| `-x`, `-l`, `-L`, `-M` | `parse_query_text`, `route_query` | Local: `src/whois.rs` `ripe_ip_lookups_require_full_containment_and_apply_class_filters_before_limits`. Oracle: `oracle/compare_query_scope.py` (`-x`, `-L` over HTTP) | not recorded | Limited by `whois.max_objects` (262,144) and `whois.max_object_bytes` (96 MiB). `-l` and `-M` have no oracle case. |
| `-i <attribute> <value>` | `inverse_query`, `Store::inverse` | Local: smoke `imports_atomically_and_serves_persisted_objects`. Oracle: `oracle/compare_query_scope.py` (`origin`, `mnt-by`) | not recorded | Limited by `whois.max_objects` (262,144) and `whois.max_object_bytes` (96 MiB). Supported attributes are those in `rpsl::inverse_field_name`. |
| `-t <class>` | `rpsl::template`, rendered from the [attribute inventory](IRRD_4_5_4_RPSL_ATTRIBUTES.json) | Local: `src/rpsl.rs` `templates_match_the_pinned_attribute_inventory`; `src/whois.rs` `key_fields_templates_and_json_status_follow_the_reference_layout`. Oracle: not found | not recorded | The layout follows the IRRd 4.5.4 source; comparison with a running pinned IRRd is still pending. |
| `-q sources` | `parse_query_text` (`Nrtm3Sources`), `nrtm3_sources` | Local: `src/whois.rs` `advertises_nrtm3_ranges_with_per_peer_acl_and_ripe_framing`. Oracle: not found | not recorded | No oracle case compares the line format with IRRd. |
| `-g <source>:3:<range>` | `parse_journal_query`, `Store::nrtm3_journal` | See NRTMv3 server below | not recorded | See NRTMv3 server below. |
| Free text: primary key | `execute_inner` (`Text`), `Store::exact` | Oracle: `oracle/compare_query_scope.py` (`AS-DUPLICATE` over HTTP) | not recorded | None known. TCP and HTTP replies share the same frame. |
| Free text: IP or prefix | `execute_inner` (`Text`), `Store::covering_resources` | Local: `src/whois.rs` `ripe_ip_lookups_require_full_containment_and_apply_class_filters_before_limits`. Oracle: `oracle/compare_query_scope.py` (four address forms over HTTP) | not recorded | Limited by `whois.max_objects` (262,144) and `whois.max_object_bytes` (96 MiB). |
| Free text: AS number including `as-block` | Exact key only | not found | not recorded | Containing `as-block` lookup is missing on WHOIS. GraphQL `textSearch` has it. |
| Free text: `person` or `role` name | not found | not found | not recorded | Name search is missing on WHOIS. GraphQL `textSearch` has it. |
| `-k` | `ripe_modifiers` | Local: smoke `whois_pipelines_commands_and_keeps_source_selection_per_connection` | not recorded | None known. |
| `-s <sources>`, `-a` | `ripe_modifiers`, `select_sources` | Local: same smoke test. Oracle: `oracle/compare_query_scope.py` (`-s`). `-a`: local only | not recorded | None known. |
| `-T <classes>` | `ripe_modifiers`; reset after each query | Local: `src/whois.rs` `ripe_class_selection_applies_once_on_persistent_tcp_and_preserves_acl`. Oracle: `oracle/compare_query_scope.py` (seven `-T` cases) | not recorded | Deliberate difference: the filter applies only to its own line, following upstream change [#1145](https://github.com/irrdnet/irrd/pull/1145). In IRRd 4.5.4 a line with only `-T` filters the next query on that connection. `oracle/compare_query_scope.py` asserts both behaviours; that case has not been run yet. |
| `-K` | `ripe_modifiers`, `frame_key_fields` | Local: `src/whois.rs` `key_fields_templates_and_json_status_follow_the_reference_layout`. Oracle: not found | not recorded | The layout follows the IRRd 4.5.4 source; comparison with a running pinned IRRd is still pending. As in IRRd, names in key fields are uppercase except for `domain`. Mixed-case set names inside a `route-set` are uppercased; IRRd keeps their case. |
| `-V <agent>` | `ripe_modifiers`; allows a following `!` query | Local: smoke `whois_pipelines_commands_and_keeps_source_selection_per_connection` | not recorded | The value is discarded. |
| `-r`, `-F` | `ripe_modifiers`; accepted and ignored | not found | not recorded | Add a case. |
| `-B` | not found. It is not in the IRRd 4.5 manual | not found | not recorded | Rejected as an invalid query. |
| Errors | `handle` | Local: smoke `imports_atomically_and_serves_persisted_objects` | not recorded | RIPE errors use the `%% ERROR: <message>` frame. The message for an unparsed query differs from IRRd. |

## GraphQL

The schema is built in `src/graphql.rs` `schema_builder` and served by
`serve` at POST `/graphql` and `/graphql/`.

| Item | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| Schema types, fields and arguments | `schema_builder`, `src/graphql_filters.rs` `arguments`, `src/graphql_references.rs` `field` | Oracle: `oracle/compare_graphql_parity.py` against 4.5.6: 36 types, 513 fields and 40 arguments, none missing ([report](GRAPHQL_456.md)) | GraphQL listed; schema version not recorded | Rerun for each new IRRd release. |
| `rpslObjects` | `objects` | Local: `src/graphql.rs` `queries_exact_keys_filters_and_typed_fields`; smoke `graphql_serves_filtered_registry_objects_over_http`. Oracle: `oracle/compare_graphql_parity.py` (71 paired queries), `oracle/compare_inverse_graphql.py` | not recorded | A bare source or class is refused as a broad scan. `recordLimit` defaults to 8 and stops at 128. |
| Inverse filters (`mntBy`, `memberOf`, `mbrsByRef`, `adminC`, `techC`, `zoneC`, `members`, `mpMembers`, `person`, `role`, `origin`) | `INVERSE_FILTERS`, `Store::filtered_objects` | Local: `src/graphql.rs` `inverse_object_filters_combine_with_keys_classes_and_sources`. Oracle: `oracle/compare_inverse_graphql.py` | not recorded | Intersections stop at 4,096 candidates. |
| IP, ASN and text filters, status filters | `src/graphql_filters.rs` `parse` | Local: `src/graphql_filters.rs` `resources_cover_addresses_irregular_ranges_and_nearest_ties`, `status_overrides_keep_other_pinned_policies_and_paging_in_force`. Oracle: `oracle/compare_graphql_parity.py` | not recorded | SQL wildcard and ASDOT text search are disabled. |
| `databaseStatus` | `database_status` | Local: `src/graphql.rs` `database_status_reports_config_and_committed_mirror_state`, `database_status_bounds_default_selection_and_keeps_pinned_int_type`. Oracle: `oracle/compare_graphql_parity.py`, `oracle/compare_source_aliases.py` | not recorded | `objectClassFilter` comes from the stored mirror filter; a mirror with `allow_serial_gaps` that keeps every class reports none, as in WHOIS `!J`. `serialLastExport` is set by scheduled exports (`tests/exports.rs` `both_variants_follow_the_interval_and_the_serial_survives_restart`). The four `nrtm4Server*` fields, `rpslDataUpdated` and `lastUpdate` are always null. The oracle run compares five fields. |
| `asnPrefixes` | `asn_prefixes` | Local: `src/graphql.rs` `resolves_asn_prefixes_with_unsigned_asns_and_source_filters`. Oracle: `oracle/compare_query_scope.py` `graph` | not recorded | Finite output budget. |
| `asSetPrefixes` | `as_set_prefixes` | Local: `src/graphql.rs` `expands_as_set_prefixes_with_exclusions_and_empty_results`. Oracle: `oracle/compare_query_scope.py`, `oracle/compare_large_queries.py` | not recorded | `sqlTrace` is accepted in the schema and refused by `graphql_filters::reject_trace`. |
| `recursiveSetMembers` | `recursive_set_members` | Local: `src/graphql.rs` `recursive_set_members_supports_depth_and_excludes_with_input_limits`. Oracle: `oracle/compare_query_scope.py` | not recorded | `rootSource` as an input is a RIRRd extension. |
| Relationship fields (`mntByObjs`, `adminCObjs`, `memberOfObjs`, …) | `src/graphql_references.rs` `field` | Local: `src/graphql_references.rs` `contact_union_sticky_links_and_weak_set_members_respect_visibility`. Oracle: `oracle/compare_graphql_parity.py` | not recorded | Descendants share 64 lookups and 256 rows per operation. |
| `journal` field | `src/graphql_journal.rs` `field`, `request` | Local: `src/graphql_journal.rs` `journal_schema_history_order_and_credential_redaction_match_local_operations`; `src/storage_graphql_journal.rs` `journal_reads_override_and_suspension_rows_with_their_origin`; `src/submission_operator_tests.rs` `protected_identities_scope_constraints_and_suspension_survive_override`. Oracle: `oracle/compare_graphql_parity.py` (permissions and two changes) | not recorded | Needs `graphql_journal_sources` and a direct loopback client. IRRd uses the NRTM access list. Override rows report `auth_change`; suspension rows report `suspension`. |
| `updated` timestamp | `src/storage_object_times.rs` | Local: `src/graphql.rs` `updated_resolves_on_exact_aliases_filters_and_nested_contacts` | not recorded | The value is this registry's write time. It cannot match times held in the IRRd database being replaced. |
| Limits and errors | `MAX_DEPTH` 8, `MAX_COMPLEXITY` 24, `MAX_HTTP_BYTES` 16 KiB, 8 concurrent requests | Local: `src/graphql.rs` `rejects_unbounded_queries_and_large_alias_sets`, `graph_query_failures_use_typed_codes_and_discard_all_alias_data` | not recorded | Queries that IRRd accepts can fail here. Rejection HTTP statuses differ; `oracle/compare_query_scope.py` records this. |
| GraphiQL at GET `/graphql/` | not found. The bundled console is `src/dashboard.rs` `router` at `/ui/` | Local: `tools/testing/web.py` (console only) | Console listed | A GET explorer at the IRRd path is missing. |
| Mutations and subscriptions | not found. IRRd has none either | Local: protocols `test_graphql_read_only_schema_rejects_mutation` | not recorded | None. |

## NRTMv3

| Item | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| Client: scheduled stream | `src/mirror_worker.rs` `run`, `src/nrtm_client.rs` `fetch_staged`, `src/nrtm3.rs` | Local: smoke `scheduled_mirror_retries_a_bad_transcript_and_publishes_a_valid_update`; `src/mirror_worker.rs` `worker_retries_failed_batch_and_uses_the_committed_cursor`, `remembered_window_skips_the_oversized_last_probe_and_resets_on_other_errors`, `finite_batch_is_followed_at_once_without_waiting_an_interval`, `serial_gaps_stall_the_strict_profile_and_apply_under_the_opt_in`. Oracle: `oracle/check_nrtm3_filtered.py` (parser cases only) | 14 NRTMv3 journals on the public node | `nrtm3_sync.endpoint` is a socket address; host names are not accepted. Serial gaps need `allow_serial_gaps`, which keeps no downstream journal. No live interop run against an IRRd NRTMv3 server was found. |
| Client: one-shot CLI | `src/main.rs` `SourceCommand::SyncNrtm3`, `ApplyNrtm3` | Local: smoke `nrtm3_commits_objects_and_serial_together_over_file_and_tcp`, `bounded_nrtm3_cli_rejects_a_peer_that_exceeds_the_requested_range` | not recorded | None known. |
| Client: `object_class_filter` | `src/config.rs` `MirrorConfig`, `nrtm3::filtered` | Local: smoke `filtered_nrtm3_survives_restart_and_keeps_excluded_classes_out_of_public_queries`; protocols `test_filtered_ripe_extensions_sync_cli_rollback_and_restart` | not recorded | None known. |
| Client: reload after a serial gap | Manual: `import snapshot --reconcile`, `src/snapshot_control.rs` `serve` | Local: `tests/snapshot_repair.rs`; `src/snapshot_control.rs` `six_snapshot_feeds_reconcile_over_private_socket_and_bad_digest_rolls_back` | Six scheduled snapshots on the public node, run by a scheduler outside this repository | Automatic reload from `import_source` with `import_timer`: not found in the daemon. |
| Client: character sets | `nrtm3::Encoding` | Local: `src/nrtm3.rs` `explicit_latin1_decoding_preserves_text_and_strict_utf8_default` | not recorded | None known. |
| Server: `-g SOURCE:3:a-b` and `LAST` | `src/whois.rs` `parse_journal_query`, `execute_inner` (`Nrtm3`) | Local: smoke `authoritative_nrtm3_publishes_changes_and_rejects_ranges_across_rebases`; `tests/compact_writable.rs` `nrtm3_rollback_keeps_indexes_cursor_and_journal_in_step`; `src/whois.rs` `nrtm3_last_is_clamped_so_a_mirror_far_behind_resumes_in_batches`, `advertises_nrtm3_ranges_with_per_peer_acl_and_ripe_framing` (versions 1, 3 and an invalid one). Oracle: not found | not recorded | No run with an IRRd client consuming this server was found; the version 1 framing and the clamped `LAST` header are not oracle-checked. A reply holds at most 1,024 operations and 4 MiB; `LAST` is clamped to that and resumed on the next poll. Journal retention is fixed at 4,096 operations per source. |
| Server: access list | `nrtm3_serve` in `src/config.rs`, `Client::permits_nrtm3` | Local: `src/whois.rs` `advertises_nrtm3_ranges_with_per_peer_acl_and_ripe_framing`; `src/config.rs` `nrtm3_export_peers_accept_addresses_and_prefixes_without_host_bits` | not recorded | Addresses and CIDR prefixes, listed per source rather than as named access lists. `nrtm_access_list_unfiltered`, serial range and age limits, response header and dummified output: not found. |
| Journal for authoritative sources | `Store::nrtm3_journal`, local serials | Local: smoke `authoritative_nrtm3_publishes_changes_and_rejects_ranges_across_rebases` | not recorded | `keep_journal` as a per-source switch: not found. |

## NRTMv4

| Item | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| Client: scheduled sync | `src/mirror_v4.rs` `run`, `src/nrtm4_apply.rs` `apply_remote`, `src/nrtm4_state.rs` `plan` | Local: `src/mirror_v4.rs` `scheduled_https_bootstraps_retries_rotates_and_resumes`, `long_delta_chains_bootstrap_and_catch_up_through_one_spool`, `overlong_delta_plan_restarts_from_the_newer_signed_snapshot`. Oracle: `oracle/check_nrtm4.py` (IRRd 4.5.6 publisher to RIRRd client) | not recorded for the public node. Development node: live RIPE publication ([checklist](../PUBLIC_BETA_CHECKLIST.md)) | `file://` notification URLs: not found for the scheduler; local files use `source apply-nrtm4`. |
| Client: signature, hash and session checks | `src/nrtm4.rs` `verify`, `src/nrtm4_state.rs` `validate` | Local: `src/nrtm4.rs` `rejects_wrong_keys_algorithms_headers_and_tampering`; `src/nrtm4_state.rs` `rejects_same_session_downgrades_and_reference_rewrites` | not recorded | The supported draft revision follows IRRd 4.5.6. Later IETF revisions are open in the feature matrix. |
| Client: key rotation | `src/nrtm4_state.rs` | Local: `src/nrtm4_state.rs` `session_rollover_can_promote_only_a_previously_announced_key` | not recorded | None known. |
| Client: CLI | `src/main.rs` `SourceCommand::SyncNrtm4`, `ApplyNrtm4`, `VerifyNrtm4` | Local: smoke `nrtm4_cli_verifies_signed_metadata_and_the_same_compressed_file_it_parses` | not recorded | None known. |
| Publisher: signed snapshot, deltas and notification | `src/nrtm4_publish/mod.rs` `run` (`source publish-nrtm4`) | Local: `src/nrtm4_publish/tests.rs` (12 cases, including `process_exit_at_publication_boundaries_recovers_on_reopen`). Oracle: `oracle/check_nrtm4.py --rust-publisher` (IRRd 4.5.6 client consumes it) | not recorded | Offline command on a closed database. No daemon task, timer or HTTP route. The operator supplies scheduling and the HTTPS server. |
| Publisher: key rotation and retention | `src/nrtm4_publish/writer.rs` `successor`, `src/nrtm4_publish/files.rs` `prune` | Local: `src/nrtm4_publish/tests.rs` `announced_signer_survives_refresh_and_untrusted_or_retired_signers_fail` | not recorded | None known. |
| Suspension seen by NRTMv4 consumers | `src/storage_suspension.rs` | Oracle: `oracle/check_nrtm4.py --suspension`, `oracle/suspension_case.py` | not recorded | None known. |

## Bulk exports

| Item | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| Per-source RPSL export | `src/main.rs` `ExportCommand::Snapshot`, `Store::export_source`, `Store::export_public_source` | Local: smoke `full_standard_class_profile_is_queryable_after_restart`; `tests/authoritative_allocations.rs` `export` | not recorded | None known for the offline command, which writes plain text. The scheduled export below writes gzip. |
| Public and unfiltered variants | `--public`, `--include-sensitive`; `exports.SOURCE.destination`, `destination_unfiltered` | Local: `src/rpsl_export.rs` `variants_differ_only_in_credentials_and_carry_the_snapshot_serial`; `src/storage.rs` `public_export_borrows_large_records_and_redacts_sensitive_attributes`, `export_selects_only_the_named_source_and_separates_raw_objects` | not recorded | Redacted exports drop `auth` lines; IRRd keeps them with dummy hashes. Scheduled exports leave out objects hidden by origin validation, scope or route preference, as IRRd does; tested in `src/rpsl_export.rs` `exports_hide_what_queries_hide_and_wait_for_validation`. With `rpki_rov_filter` off, invalid routes are exported. The offline command writes every stored object. The NRTMv3 journal records no visibility changes, so a mirror sees them only in the next export. `nrtm_dummified_*`: not found. |
| `SOURCE.CURRENTSERIAL` file | `src/rpsl_export.rs` `install`; offline `--public` prints the serial as JSON | Local: `src/rpsl_export.rs` `an_interruption_never_leaves_a_serial_newer_than_the_data`; `tests/exports.rs` `writes_and_interruptions_during_a_long_export_keep_data_and_serial_paired` | not recorded | None known. |
| `export_timer` schedule | `src/rpsl_export.rs` `run`; `[exports.SOURCE]` `interval_seconds` ([guide](../operations/SCHEDULED_EXPORTS.md)) | Local: `tests/exports.rs` `both_variants_follow_the_interval_and_the_serial_survives_restart`, `writes_and_interruptions_during_a_long_export_keep_data_and_serial_paired`; `src/rpsl_export.rs` `a_failed_export_is_retried_and_shutdown_ends_the_worker`, `low_space_stops_an_export_before_the_reserve_and_keeps_the_previous_files` | not recorded | Changes need a restart; IRRd applies them on `SIGHUP`. |
| Import of an export into IRRd | not found | Oracle fixtures are loaded into both daemons, but a RIRRd export is not loaded into IRRd | not recorded | Add a round-trip case. |

## Event stream

| Item | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| `/v1/event-stream/initial/` | not found | not found | not recorded | Not implemented. |
| `/v1/event-stream/` WebSocket | not found | not found | not recorded | Not implemented. No WebSocket dependency in `Cargo.toml`. |
| `server.http.event_stream_access_list` | not found | not found | not recorded | Not implemented. |

## HTTP and management APIs

| Item | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| GET `/v1/whois/?q=` | `src/whois.rs` `http_router_with_aliases`, `http_query`, `unframe_http` | Local: `src/whois.rs` `http_whois_returns_unframed_results_without_mirror_privileges`. Oracle: `tools/differential_whois.py --http`, `oracle/compare_query_scope.py` | HTTP WHOIS listed | Returns 503 and 504 for capacity and deadline, which IRRd does not. The `sources` parameter is an extension. |
| POST and DELETE `/v1/submit/` | `src/submission_http.rs` `router`, `submit`, `decode_http` | Local: smoke `authoritative_cli_checks_maintainers_and_rolls_back_a_mixed_batch`; `src/submission_http.rs` `reports_name_each_object_and_category_without_echoing_rejected_text`. Oracle: `oracle/compare_policy_set_auth.py`, `oracle/compare_allocation_auth.py` (HTTP outcomes) | Write endpoints are off the public listeners | A batch is atomic; IRRd decides per object. `error_messages` holds one of four fixed categories, not IRRd's detailed text. `info_messages` is empty. Object text is returned only for accepted creates and modifies. |
| POST and DELETE `/v1/suspension/` | `src/submission_http.rs` `suspension`, `src/storage_suspension.rs` `change_suspension` | Local: `src/storage_suspension.rs` `multi_owner_order_restore_journal_and_repack`. Oracle: `oracle/suspension_case.py` | Off the public listeners | Compare the response body with IRRd. |
| Status page `/v1/status/` | `src/status_page.rs` `router`, `report`; `status_access_list` in `src/config.rs`; client address from `src/public_http.rs` `client_address`. Closed when the list is unset | Local: `tests/access.rs` `status_page_is_closed_until_listed_and_reports_sources`, `status_page_judges_the_client_the_public_proxy_names`; `src/public_http.rs` `only_a_loopback_proxy_with_public_queries_names_the_client`. Oracle: not found | not recorded | Remote servers are not queried: the remote section shows the configured peer and the local worker state. The export serial comes from scheduled exports (`tests/exports.rs` `both_variants_follow_the_interval_and_the_serial_survives_restart`). Oldest seen serial, data change time and NRTMv4 server fields print `None` or are absent. The wording has not been compared with IRRd output. `status_access_list` does not govern `/metrics`. |
| Prometheus `/metrics/` | `src/operations.rs` `router` serves `/metrics`, `/healthz`, `/readyz` | Local: protocols `test_local_probes_and_prometheus`, `test_readiness_tracks_committed_visible_sources` | not recorded | Metric names start with `rirrd_`. IRRd dashboards need new queries. The path has no trailing slash. |
| Object browse `/v1/irr/objects` | `src/irr_api.rs` `router` (RIRRd extension) | Local: protocols `test_key_pagination_has_no_duplicate_or_missing_keys` | not recorded | No IRRd equivalent. |
| Web UI accounts | `src/account_portal.rs` `serve_portal` (private listener) | Local: `tests/authoritative/accounts.rs`; `tools/check_account_portal.py` in the router workflow | Off the public listeners | IRRd logins, sessions and WebAuthn are not imported. See [account portal](ACCOUNT_PORTAL.md). |

## Configuration migration and reload

| Item | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| Native TOML with unknown-key rejection | `src/config.rs` `Config::load`, `validate` (`deny_unknown_fields`) | Local: protocols `test_invalid_config_does_not_create_database`; smoke `unconfigured_validator_and_legacy_settings_fail_without_creating_a_database` | not recorded | None. |
| Read or convert `irrd.yaml` | `tools/convert_irrd_config.py` writes TOML and reports every setting; unsupported settings block the output unless `--allow-unsupported` | Local: `tools/testing/test_convert_irrd_config.py`, including `config check` of the output by the daemon. Oracle: not found | not recorded | Needs PyYAML. Host names in `nrtm_host`, scheduled imports and NRTMv4 publication are left to the operator. Export settings become `[exports.SOURCE]`; the directories must already exist. Only synthetic files have been converted. |
| Reload on SIGHUP | `src/main.rs` `ConfigFiles::reload`, `Signals`; `src/config.rs` `RELOADABLE_KEYS`. The whole file is validated first | Local: `tests/runtime.rs` `sighup_reloads_validated_limits_and_sigusr1_is_harmless`; smoke `hangup_reloads_and_user_signal_is_logged_and_both_leave_the_daemon_serving`; `src/config.rs` `reloadable_subset_derives_the_per_ip_default_and_names_changed_keys`; `src/main.rs` `reload_repeats_store_checks_and_reports_the_rpki_file`, `a_hangup_before_serving_stays_pending_instead_of_ending_the_process` | not recorded | Only `whois_access_list`, `status_access_list`, `max_connections_per_ip`, `connection_limit_exempt_ips`, `nrtm3_serve`, `http_public_policy` rates and `log_level` reload. Sources, listeners, mirrors and every other key, and the `--rpki-config` file, still need a restart; a reload that changes one is refused. |
| `server.whois.access_list` | `whois_access_list` in `src/config.rs`; checked at accept in `src/whois.rs` `serve_reloadable`. Unset admits everyone | Local: `tests/access.rs` `whois_access_list_admits_only_listed_clients_and_reloads`; `src/config.rs` `whois_list_defaults_open_and_status_list_defaults_closed`. Oracle: not found | not recorded | An empty list is a configuration error; IRRd treats it as open. RIRRd also has connection limits (`max_connections`, `max_connections_per_ip`, `whois.session_seconds`); the per-client limit has a default and a session has a maximum lifetime, which IRRd does not have; `tests/runtime.rs` `pipelined_queries_and_slow_readers_do_not_outlive_the_session` covers the lifetime. |
| `source_aliases` | `src/query_sources.rs` `expand` | Local: `src/query_sources.rs` `aliases_preserve_priority_deduplicate_and_cannot_cross_interface_scope`. Oracle: `oracle/compare_source_aliases.py` | not recorded | None known. |
| `readonly_standby` | not found | not found | not recorded | Not applicable to the embedded database. Use backup and restore. |
| `auth.set_creation` options | Fixed rules in `src/authoritative_validation.rs` `set_creation_asn` | Local: `validates_set_schemas_and_extracts_creation_parent`. Oracle: `oracle/compare_policy_set_auth.py` | not recorded | `prefix_required` and `autnum_authentication` cannot be configured. |
| Logging options | JSON `tracing` output to standard error in `src/main.rs`; `log_level` in `src/config.rs`, reloaded on SIGHUP | Local: `tests/runtime.rs` `sighup_reloads_validated_limits_and_sigusr1_is_harmless` (starts with `log_level`); smoke `small_host_controls_fail_before_open_and_persist_with_a_small_cache` (invalid value) | not recorded | `log.logfile_path`: not found; output stays on standard error. |

## Authoritative features

| Item | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| 19 object classes with strict validation | `src/authoritative_validation.rs` `validate` | Local: 20 unit tests in that file, including `class_tables_match_the_pinned_irrd_attribute_table`; smoke `authoritative_policy_sets_and_routers_preserve_authorization_and_atomicity`; `tests/authoritative_allocations.rs`. Oracle: `oracle/check_policy_set_schema.py`, `check_allocation_schema.py`, `check_delegation_schema.py`, `check_organisation_schema.py` | Off the public node | `mnt-by` is required on `aut-num` and `domain`. AS0, AS23456, AS65535 and AS4294967295 are refused. A submitted `last-modified` is dropped and none is generated. `authoritative_non_strict_mode_dangerous` and `authoritative_retain_last_modified`: not found. |
| `mnt-by`, parent and route creation checks | `src/authoritative.rs` `authorize`; `allocation_parent` and `route_parent` in `src/storage.rs` | Local: smoke `authoritative_cli_checks_maintainers_and_rolls_back_a_mixed_batch`. Oracle: `oracle/compare_policy_set_auth.py` (71 outcomes), `oracle/compare_allocation_auth.py` | Off the public node | `auth.authenticate_parents_route_creation` cannot be switched off. |
| `BCRYPT-PW` | `src/maintainer_auth.rs` `authenticates`, `validate_new` | Local: `validates_and_verifies_supported_bcrypt_variants`. Oracle: `oracle/compare_policy_set_auth.py` | Off the public node | None known. |
| `MD5-PW` | `src/legacy_md5.rs` `verify`; `legacy_md5_sources` | Local: smoke `legacy_md5_auth_is_source_opt_in_and_can_rotate_to_bcrypt` | Off the public node | Verification only, per source. New MD5 hashes are refused. |
| `CRYPT-PW` | not found. New values are rejected by `validate` | Local: `src/authoritative_validation.rs` `rejects_unsupported_auth_without_echoing_the_value` | Off the public node | Maintainers that hold only `CRYPT-PW` cannot authenticate after migration. A `CRYPT-PW DummyValue` or `MD5-PW DummyValue` placeholder is accepted and replaced by one bcrypt hash. |
| `PGPKEY-` and `key-cert` | `src/signed_update.rs` `verify`, `authorizes`; `src/authoritative_validation/key_cert.rs` `prepare` | Local: `tests/authoritative/signed_cli.rs`, `tests/authoritative/key_lifecycle.rs`. Oracle: `oracle/check_signed_cli.py`, `oracle/check_key_cert.py` | Off the public node | A signature is honoured only through an operator-configured delegation, not from `auth: PGPKEY-` on the maintainer alone. `auth.gnupg_keyring` import: not found. |
| Override | `src/submission_operator.rs` `authenticate` | Local: `src/submission_operator_tests.rs` (four cases) | Off the public node | Direct loopback only. Web override accounts: not found. |
| API keys | `src/accounts.rs` `authorizes`; `api_keys` in `src/submission_http.rs` | Local: `tests/authoritative/accounts.rs`. Oracle: `oracle/check_account_tokens.py` | Off the public node | IRRd keys are not imported. New tokens are issued after re-enrolment. |
| Protected names and references | `src/storage_suspension.rs` `check_name`; reference checks in `src/storage.rs` | Local: smoke `authoritative_references_reject_name_takeover_and_allow_atomic_deletion` | Off the public node | None known. |
| Suspension | `src/storage_suspension.rs` `change_suspension` | Local: five tests in that file. Oracle: `oracle/suspension_case.py` | Off the public node | Enabled for the server by `--suspension-hash-file`. A per-source `suspension_enabled` key: not found. |
| Scope filter | `src/scope.rs` `compile`; `query_scope`, `authoritative_scope` | Local: `src/scope.rs` (four cases). Oracle: `oracle/check_projection.py` | not recorded | Status transitions enter a journal only in the offline projection (`src/storage_projection.rs` `project`). |
| Route object preference | `src/storage_policy.rs` `preferred`; `route_object_preference` | Local: `overlapping_preferences_use_pinned_global_sources_and_scope_is_independent`. Oracle: `oracle/check_projection.py`, `oracle/run_graphql_parity.py` | not recorded | Evaluated at query time. `route_object_preference.update_timer`: not applicable. |
| RPKI-aware mode | `src/rpki.rs`, `src/rov_filter.rs`; `rpki`, `rpki_rov_filter`, `rpki_excluded_sources`, `authoritative_rpki_sources` | Local: smoke `rov_filter_is_connection_scoped_for_diagnostics_and_reloads_without_irr_writes`, `authoritative_rpki_rejects_invalid_batches_but_never_blocks_withdrawal`; protocols `test_rpki_offline_and_atomic_reload`; `src/rov_filter.rs` `excluded_sources_are_never_validated_in_queries_or_status`; `src/rpki/serve_tests.rs`. Oracle: `oracle/check_projection.py` | Origin validation runs on the public node. Invalid routes stay visible in WHOIS and GraphQL | Report-only by default. IRRd's per-source `rpki_excluded` is the `rpki_excluded_sources` list. Pseudo-source `RPKI` objects exist only in the offline projection. `rpki.notify_invalid_enabled`: not found. |
| Notifications | `src/storage_mail.rs`, `src/delivery.rs` `run` (`mail-deliver`), `notice_addresses` in `src/authoritative_validation.rs` | Local: `tests/authoritative/mail_intake.rs`, `src/delivery/tests.rs`. Oracle: `oracle/check_mail_intake.py`. Workflow: `tools/authority-integration/run.sh` with Exim | Off the public node | Delivery needs a trusted local MTA. Report text differs from IRRd. `email.*` settings: not found. |
| E-mail submission | `src/mail_intake.rs` `serve` (Maildir), `src/offline_mail.rs` `parse` (`mail-update`) | Local: `tests/authoritative/mail_intake.rs`, `offline_mail.rs`, `inline_mail.rs` | Off the public node | No `irrd_submit_email` pipe. The reply format differs. |

## Authoritative migration testing

| Item | Implemented | Tested | Deployed | Remaining |
| --- | --- | --- | --- | --- |
| Restore an IRRd export as an authoritative source | `src/main.rs` `import snapshot --authoritative-restore`; `Store::replace_authoritative_source` | Local: `tests/compact_writable.rs` `authoritative_restore_authentication_audit_and_rebase_survive_reopen`. Oracle: `oracle/make_auth_fixture.py` loads one fixture into both daemons | not recorded | Only synthetic fixtures. No run with a production-size IRRd export was found. |
| Keep the published serial across the move | `--serial-floor` | Local: smoke `authoritative_nrtm3_publishes_changes_and_rejects_ranges_across_rebases` | not recorded | The IRRd journal itself is not imported. Downstream NRTMv3 mirrors must reload. |
| Permission inventory from the IRRd database | `tools/account_migration.py` | Local: `tools/testing/test_account_migration.py`. Oracle: `oracle/check_account_migration.py` | not recorded | Read-only report. Users, sessions and API keys are re-enrolled by hand. |
| Side-by-side answers before cutover | `tools/differential_whois.py`, `oracle/compare_*.py` | Run in the oracle workflow on synthetic data | not recorded | No tool compares a live IRRd with a live RIRRd on the operator's own data set. |
| Rollback | `src/backup.rs` `create`, `restore`; [writer migration](WRITER_MIGRATION.md) | Local: protocols `test_backup_restore_and_checksum_rejection`; package rollback in `deploy/packages/rehearsal/guest.sh` | not recorded | Writes accepted after cutover are replayed by hand. |
| End-to-end rehearsal | [Authority qualification](AUTHORITY_QUALIFICATION.md) describes a development run with synthetic users | not found as an automated test | Development node only | No automated case moves a populated IRRd, with PostgreSQL state, maintainers and mirrors, to RIRRd and back. |

## Ten most valuable remaining gaps

Sizes are rough: S is under 300 changed lines, M is 300 to 1,000 and L is
more. Each item needs matching oracle cases.

| # | Gap | Why it matters | Size | Files |
| --- | --- | --- | --- | --- |
| 1 | Oracle comparison of large WHOIS object replies | Object limits are now configurable, but no pinned IRRd case compares thousands of objects or their order | S | `tools/oracle/compare_large_queries.py` |
| 2 | Oracle comparison of the status page and access lists, and event stream access control | The page and both lists exist but were not compared with a pinned IRRd | S | `tools/oracle/`, `src/status_page.rs` |
| 3 | NRTMv4 publication from the running daemon | NRTMv4 mirrors bootstrap and follow these files. Today they need a stopped or copied database and an outside scheduler. Scheduled RPSL exports are done | M to L | `src/main.rs`, `src/storage.rs`, `src/nrtm4_publish/mod.rs`, `src/config.rs` |
| 4 | SIGHUP reload of sources and mirrors | Operators cannot change sources without a restart. Limits, access lists and the log level already reload, and `irrd.yaml` can be converted | M to L | `src/config.rs`, `src/main.rs`, `docs/RUNBOOK.md` |
| 5 | NRTMv3 client parity: host names, automatic full reload, in-daemon snapshot timer | A mirror configuration cannot be translated one to one, and gap recovery is manual | M to L | `src/config.rs`, `src/mirror_worker.rs`, `src/source_fetch.rs`, `src/snapshot_control.rs` |
| 6 | Submission reports and per-object outcomes | Clients and scripts parse IRRd's per-object messages and expect partial success | M | `src/submission_http.rs`, `src/authoritative.rs`, `src/storage_mail.rs`, `tools/oracle/compare_policy_set_auth.py` |
| 7 | Authentication carried by existing maintainers: `CRYPT-PW`, `auth: PGPKEY-` without delegation, existing API keys | Without these, every maintainer must act before cutover | L | `src/maintainer_auth.rs`, `src/signed_update.rs`, `src/authoritative.rs`, `src/accounts/admin.rs` |
| 8 | RIPE-style gaps: name and `as-block` free text, and oracle cases for `-K`, `-t` and `!J` | Standard `whois` clients send these forms | S to M | `src/whois.rs`, `src/rpsl.rs`, `src/authoritative_validation.rs` (templates), `tools/differential_whois.py` |
| 9 | Event stream endpoints | Consumers of `/v1/event-stream/` have no replacement | L | new module, `src/graphql.rs` (router), `src/storage.rs` (global change order), `Cargo.toml` |
| 10 | Automated end-to-end authoritative migration rehearsal on a populated IRRd | The individual steps are tested; the whole move and rollback are not | M | `tools/oracle/` (new case), `tools/account_migration.py`, `.github/workflows/upstream-oracle.yml`, [writer migration](WRITER_MIGRATION.md) |
