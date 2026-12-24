import json
import logging
import os
import re
import threading
import time
from contextlib import contextmanager
from sqlalchemy import text, inspect
from datetime import datetime
from models import db, Migration

logger = logging.getLogger(__name__)


class MigrationRefused(RuntimeError):
    """A migration found data it will not decide about on its own (which of two rows wins, say).

    Raised after the migration has logged what it found and what a person has to do. The runner treats it as any
    failure: the migration is not recorded, nothing it started is committed, and the next boot runs it again, so it
    applies once the data has been put right.
    """


def try_statement(executor, statement, describe, params=None):
    """Run one statement that is allowed to fail, without losing the transaction.

    Several migrations attempt a change and carry on if it was already there --
    adding a column, creating an index, resetting a sequence, reading a table
    that may not exist yet. That idiom is safe on SQLite, where a failed
    statement leaves the transaction usable, and unsafe on PostgreSQL, where
    **any** failed statement aborts the whole transaction. Without a savepoint
    the first already-applied column turns every later statement into
    `InFailedSqlTransaction`: the rest of the migration is skipped, the final
    `commit()` quietly commits nothing, and the log shows one warning that reads
    like it was handled.

    Wrapping each attempt in a savepoint restores the intended behaviour --
    only the failed statement is rolled back.

    Returns True when the statement ran, False when it was skipped.
    """
    try:
        with executor.begin_nested():
            executor.execute(text(statement), params or {})
        return True
    except Exception as exc:
        logger.warning(f"{describe} skipped or failed: {exc}")
        return False


def _migration_list():
    """Every migration this code knows, in the order it applies them: (name, function).

    Module-level so that `pending_migrations()` can compare the list with `migration_history` without running
    anything (the schema gate at boot, OPS-04; the scheduler process of OPS-03 reads the same list).
    """
    return [
        ('001_initial_rbac', _migrate_001_initial_rbac),
        ('002_seed_scan_notifications', _migrate_002_seed_scan_notifications),
        ('003_add_issue_link_table', _migrate_003_add_issue_link_table),
        ('004_add_system_settings_table', _migrate_004_add_system_settings_table),
        ('005_seed_settings_from_env', _migrate_005_seed_settings_from_env),
        ('006_add_audit_log_table', _migrate_006_add_audit_log_table),
        ('007_create_ai_review_table', _migrate_007_create_ai_review_table),
        ('008_add_user_name_to_ai_review', _migrate_008_add_user_name_to_ai_review),
        ('009_add_dev_report_settings', _migrate_009_add_dev_report_settings),
        ('010_create_native_tables', _migrate_010_create_native_tables),
        ('011_seed_sla_config', _migrate_011_seed_sla_config),
        ('012_migrate_risk_acceptances', _migrate_012_migrate_risk_acceptances),
        ('013_create_parser_definitions', _migrate_013_create_parser_definitions),
        ('014_create_risk_acceptance_tables', _migrate_014_create_risk_acceptance_tables),
        ('015_seed_default_parsers', _migrate_015_seed_default_parsers),
        ('016_fix_native_sequences', _migrate_016_fix_native_sequences),
        ('017_add_risk_acceptance_gaps', _migrate_017_add_risk_acceptance_gaps),
        ('018_add_false_positive_tables', _migrate_018_add_false_positive_tables),
        ('019_add_ai_review_settings', _migrate_019_add_ai_review_settings),
        ('020_add_ai_review_to_product_type', _migrate_020_add_ai_review_to_product_type),
        ('021_add_target_ids_to_auto_rules', _migrate_021_add_target_ids_to_auto_rules),
        ('022_backfill_scan_tool_id', _migrate_022_backfill_scan_tool_id),
        ('023_backfill_finding_hash_codes', _migrate_023_backfill_finding_hash_codes),
        ('024_add_prioritization_engine_tables', _migrate_024_add_prioritization_engine_tables),
        ('025_seed_grading_settings', _migrate_025_seed_grading_settings),
        ('026_generalize_issue_link', _migrate_026_generalize_issue_link),
        ('027_backfill_po_access', _migrate_027_backfill_po_access),
        ('028_add_project_prioritization_engine', _migrate_028_add_project_prioritization_engine),
        ('029_add_security_risk_context', _migrate_029_add_security_risk_context),
        ('030_add_product_type_prioritization_engine', _migrate_030_add_product_type_prioritization_engine),
        ('031_priority_backfill_job', _migrate_031_priority_backfill_job),
        ('032_rename_ai_verdicts', _migrate_032_rename_ai_verdicts),
        ('033_fix_dashboard_sequences', _migrate_033_fix_dashboard_sequences),
        ('034_add_risk_acceptance_approval_fields', _migrate_034_add_risk_acceptance_approval_fields),
        ('035_add_risk_approval_config_table', _migrate_035_add_risk_approval_config_table),
        ('036_add_auto_rule_creator_fields', _migrate_036_add_auto_rule_creator_fields),
        ('037_create_vuln_intel_tables', _migrate_037_create_vuln_intel_tables),
        ('038_add_auto_rule_risk_guardrail', _migrate_038_add_auto_rule_risk_guardrail),
        ('039_seed_vuln_intel_settings', _migrate_039_seed_vuln_intel_settings),
        ('040_add_performance_indexes', _migrate_040_add_performance_indexes),
        ('041_add_chat_notification_channels', _migrate_041_add_chat_notification_channels),
        ('042_add_product_snapshot_sla_breaches', _migrate_042_add_product_snapshot_sla_breaches),
        ('043_backfill_null_finding_priorities', _migrate_043_backfill_null_finding_priorities),
        ('044_make_legacy_gitlab_columns_nullable', _migrate_044_make_legacy_gitlab_columns_nullable),
        ('045_add_snapshot_performance_indexes', _migrate_045_add_snapshot_performance_indexes),
        ('046_backfill_dependency_check_components', _migrate_046_backfill_dependency_check_components),
        ('047_fix_broken_engine_weights_and_reweight_internet_accessible', _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible),
        ('048_add_kev_due_date_and_ransomware_use', _migrate_048_add_kev_due_date_and_ransomware_use),
        ('049_normalize_priority_scale_and_fix_legacy_engines', _migrate_049_normalize_priority_scale_and_fix_legacy_engines),
        ('050_add_api_token_table', _migrate_050_add_api_token_table),
        ('051_add_finding_priority_date_index', _migrate_051_add_finding_priority_date_index),
        ('052_add_scheduled_job_run_table', _migrate_052_add_scheduled_job_run_table),
        ('053_add_ai_review_feedback_fields', _migrate_053_add_ai_review_feedback_fields),
        ('054_backfill_cve_from_title_for_cutover_findings', _migrate_054_backfill_cve_from_title_for_cutover_findings),
        ('055_backfill_hash_code_for_cutover_findings', _migrate_055_backfill_hash_code_for_cutover_findings),
        ('056_recompute_priority_after_cutover_cve_backfill', _migrate_056_recompute_priority_after_cutover_cve_backfill),
        ('057_create_product_type_access_tables', _migrate_057_create_product_type_access_tables),
        ('058_create_name_history_tables', _migrate_058_create_name_history_tables),
        ('059_create_project_team_table', _migrate_059_create_project_team_table),
        ('060_backfill_pm_tc_to_rbac', _migrate_060_backfill_pm_tc_to_rbac),
        ('061_merge_engagement_environment_additive_backfill', _migrate_061_merge_engagement_environment_additive_backfill),
        ('062_create_no_fix_auto_ra_table', _migrate_062_create_no_fix_auto_ra_table),
        ('063_seed_no_fix_auto_ra_settings', _migrate_063_seed_no_fix_auto_ra_settings),
        ('064_backfill_owasp_dc_mitigation_from_description', _migrate_064_backfill_owasp_dc_mitigation_from_description),
        ('065_add_product_out_of_development', _migrate_065_add_product_out_of_development),
        ('066_add_package_registry_profiles', _migrate_066_add_package_registry_profiles),
        ('067_add_structured_ai_review_fields', _migrate_067_add_structured_ai_review_fields),
        ('068_seed_custom_openai_max_tokens', _migrate_068_seed_custom_openai_max_tokens),
        ('069_add_notification_threshold', _migrate_069_add_notification_threshold),
        ('070_add_risk_acceptance_revisions', _migrate_070_add_risk_acceptance_revisions),
        ('071_add_finding_intel_scored_at', _migrate_071_add_finding_intel_scored_at),
        ('072_add_test_import_status', _migrate_072_add_test_import_status),
        ('073_add_risk_acceptance_origin', _migrate_073_add_risk_acceptance_origin),
        ('074_create_finding_observation_table', _migrate_074_create_finding_observation_table),
        ('075_add_finding_hash_algorithm', _migrate_075_add_finding_hash_algorithm),
        ('076_create_finding_lifecycle_event_table', _migrate_076_create_finding_lifecycle_event_table),
        ('077_create_lifecycle_outbox', _migrate_077_create_lifecycle_outbox),
        ('078_create_ai_review_job', _migrate_078_create_ai_review_job),
        ('079_add_no_fix_outcome', _migrate_079_add_no_fix_outcome),
        ('080_add_verification_provenance', _migrate_080_add_verification_provenance),
        ('081_create_review_case', _migrate_081_create_review_case),
        ('082_notification_channel_delivery', _migrate_082_notification_channel_delivery),
        ('083_freeze_legacy_partial_batches', _migrate_083_freeze_legacy_partial_batches),
        ('084_test_import_idempotency_columns', _migrate_084_test_import_idempotency_columns),
        ('085_retire_false_positive_bundles', _migrate_085_retire_false_positive_bundles),
        ('086_finding_state_version', _migrate_086_finding_state_version),
        ('087_observation_run_authority', _migrate_087_observation_run_authority),
        ('088_no_fix_queue_scheduling', _migrate_088_no_fix_queue_scheduling),
        ('089_no_fix_identity_version', _migrate_089_no_fix_identity_version),
        ('090_no_fix_decision_inputs', _migrate_090_no_fix_decision_inputs),
        ('091_ai_token_budget_and_cache', _migrate_091_ai_token_budget_and_cache),
        ('092_sla_restart_anchor', _migrate_092_sla_restart_anchor),
        ('093_backfill_archive_named_components',
         _migrate_093_backfill_archive_named_components),
        ('094_index_unindexed_foreign_keys',
         _migrate_094_index_unindexed_foreign_keys),
        ('095_add_product_risk_context_and_project_inheritance',
         _migrate_095_add_product_risk_context_and_project_inheritance),
        ('096_default_unconfigured_projects_to_risk_context_inheritance',
         _migrate_096_default_unconfigured_projects_to_risk_context_inheritance),
        ('097_seed_ai_review_tiered_models',
         _migrate_097_seed_ai_review_tiered_models),
        ('098_seed_openrouter_max_tokens',
         _migrate_098_seed_openrouter_max_tokens),
        ('099_default_dedup_enabled_on_n_product',
         _migrate_099_default_dedup_enabled_on_n_product),
        ('100_create_advisory_intel_table',
         _migrate_100_create_advisory_intel_table),
        ('101_rename_project_mapping_dojo_name_to_product_name',
         _migrate_101_rename_project_mapping_dojo_name_to_product_name),
        ('102_seed_google_ai_studio_tiered_models',
         _migrate_102_seed_google_ai_studio_tiered_models),
        ('103_create_taxonomy_table',
         _migrate_103_create_taxonomy_table),
        ('104_resync_owasp_taxonomy',
         _migrate_104_resync_owasp_taxonomy),
        ('105_reclassify_fortify_findings_and_seed_api_taxonomy',
         _migrate_105_reclassify_fortify_findings_and_seed_api_taxonomy),
        ('106_backfill_owasp_tags_from_cwe',
         _migrate_106_backfill_owasp_tags_from_cwe),
        ('107_reset_misrouted_maven_prefix_nofix',
         _migrate_107_reset_misrouted_maven_prefix_nofix),
        ('108_create_manual_scan_tables',
         _migrate_108_create_manual_scan_tables),
        ('109_requeue_scanner_version_fp_reviews',
         _migrate_109_requeue_scanner_version_fp_reviews),
        ('110_add_manual_scan_report_artifact',
         _migrate_110_add_manual_scan_report_artifact),
        ('111_restore_indexes_missing_on_upgraded_schemas',
         _migrate_111_restore_indexes_missing_on_upgraded_schemas),
        ('112_restore_foreign_keys_missing_on_upgraded_schemas',
         _migrate_112_restore_foreign_keys_missing_on_upgraded_schemas),
        ('113_create_manual_scan_log_archive',
         _migrate_113_create_manual_scan_log_archive),
        ('114_create_scan_schedule',
         _migrate_114_create_scan_schedule),
        ('115_add_manual_scan_report_reactivated_count',
         _migrate_115_add_manual_scan_report_reactivated_count),
        ('116_expand_ai_review_flow_for_ra_precheck',
         _migrate_116_expand_ai_review_flow_for_ra_precheck),
        ('117_drop_unsupported_owasp_edition_tags',
         _migrate_117_drop_unsupported_owasp_edition_tags),
        ('118_backfill_owasp_tags_from_cwe',
         _migrate_118_backfill_owasp_tags_from_cwe),
        ('119_add_audit_actor_type',
         _migrate_119_add_audit_actor_type),
        ('120_add_import_actor_provenance',
         _migrate_120_add_import_actor_provenance),
        ('121_add_audit_write_failure_health',
         _migrate_121_add_audit_write_failure_health),
        ('122_canonicalize_advisory_ecosystems',
         _migrate_122_canonicalize_advisory_ecosystems),
        ('123_add_audit_log_query_indexes',
         _migrate_123_add_audit_log_query_indexes),
        ('124_create_finding_advisory_verdict',
         _migrate_124_create_finding_advisory_verdict),
        ('125_correct_unverified_authoritative_mismatch_labels',
         _migrate_125_correct_unverified_authoritative_mismatch_labels),
        ('126_create_sla_outcome_freeze',
         _migrate_126_create_sla_outcome_freeze),
        ('127_reclassify_dast_and_secret_findings',
         _migrate_127_reclassify_dast_and_secret_findings),
        ('128_add_finding_license_columns',
         _migrate_128_add_finding_license_columns),
        ('129_add_finding_dast_evidence',
         _migrate_129_add_finding_dast_evidence),
        ('130_add_finding_open_cve_index',
         _migrate_130_add_finding_open_cve_index),
        ('131_add_scanner_catalog',
         _migrate_131_add_scanner_catalog),
        ('132_add_test_import_close_skip_reason',
         _migrate_132_add_test_import_close_skip_reason),
        ('133_add_advisory_named_package_status',
         _migrate_133_add_advisory_named_package_status),
        ('134_add_finding_cve_index',
         _migrate_134_add_finding_cve_index),
        ('135_add_user_locale',
         _migrate_135_add_user_locale),
        ('136_create_cve_source_record',
         _migrate_136_create_cve_source_record),
        ('137_advisory_intel_unique_per_range',
         _migrate_137_advisory_intel_unique_per_range),
        ('143_owasp_2025_official_urls',
         _migrate_143_owasp_2025_official_urls),
        ('160_add_user_whats_new_dismissed_version',
         _migrate_160_add_user_whats_new_dismissed_version),
        ('161_add_user_hints',
         _migrate_161_add_user_hints),
        ('162_add_finding_advisory_identity',
         _migrate_162_add_finding_advisory_identity),
        ('163_backfill_finding_advisory_identity',
         _migrate_163_backfill_finding_advisory_identity),
        ('164_add_upload_rejection',
         _migrate_164_add_upload_rejection),
        ('165_add_import_parser_health',
         _migrate_165_add_import_parser_health),
        ('166_rekey_embedded_archive_components',
         _migrate_166_rekey_embedded_archive_components),
        ('167_advisory_content_check',
         _migrate_167_advisory_content_check),
        ('168_drop_adv_content_max_artifact_mb',
         _migrate_168_drop_adv_content_max_artifact_mb),
        ('169_add_finding_sast_identity',
         _migrate_169_add_finding_sast_identity),
        ('170_add_finding_sast_relocation_blocked',
         _migrate_170_add_finding_sast_relocation_blocked),
        ('171_drop_scanner_offline_switches',
         _migrate_171_drop_scanner_offline_switches),
        ('172_add_scan_error_i18n',
         _migrate_172_add_scan_error_i18n),
        ('173_create_dast_route',
         _migrate_173_create_dast_route),
        ('174_api_token_scope',
         _migrate_174_api_token_scope),
        ('175_mail_server_explicit',
         _migrate_175_mail_server_explicit),
        ('176_create_retro_run',
         _migrate_176_create_retro_run),
        ('177_split_adv_content_public_download',
         _migrate_177_split_adv_content_public_download),
        ('178_add_retro_run_metrics',
         _migrate_178_add_retro_run_metrics),
        ('179_create_dast_route_move',
         _migrate_179_create_dast_route_move),
        ('180_create_package_versions',
         _migrate_180_create_package_versions),
        ('181_create_intel_feed_apply',
         _migrate_181_create_intel_feed_apply),
        ('182_create_scanner_suppression',
         _migrate_182_create_scanner_suppression),
        ('183_unique_environment_name_per_project',
         _migrate_183_unique_environment_name_per_project),
        # 184 is reserved (organizer, 2026-10-01).
        ('185_create_intel_feed_fetch',
         _migrate_185_create_intel_feed_fetch),
        ('186_create_scan_artifact_content',
         _migrate_186_create_scan_artifact_content),
        ('187_issue_link_claim_columns',
         _migrate_187_issue_link_claim_columns),
        # 188 was reserved for INT-03 part 8, which needed no migration; it stays unused.
        ('189_outbox_destination_index',
         _migrate_189_outbox_destination_index),
        ('190_perf02_job_run_and_finding_created_indexes',
         _migrate_190_perf02_job_run_and_finding_created_indexes),
        # 191-195 are CPE-02's (organizer, 2026-10-04); 195 is its part 14.
        ('191_finding_scanner_evidence',
         _migrate_191_finding_scanner_evidence),
        ('192_create_nvd_cve',
         _migrate_192_create_nvd_cve),
        ('193_create_artifact_release_digest',
         _migrate_193_create_artifact_release_digest),
        ('194_cpe_check_columns',
         _migrate_194_cpe_check_columns),
        ('195_cpe_package_mapping',
         _migrate_195_cpe_package_mapping),
        ('196_widen_advisory_ecosystems_default',
         _migrate_196_widen_advisory_ecosystems_default),
        ('197_finding_os_identity',
         _migrate_197_finding_os_identity),
        ('198_add_finding_derived_columns',
         _migrate_198_add_finding_derived_columns),
        ('199_derived_finding_unique_index',
         _migrate_199_derived_finding_unique_index),
        ('200_scheduled_job_run_host',
         _migrate_200_scheduled_job_run_host),
        ('201_issue_link_tracker_state_and_errors',
         _migrate_201_issue_link_tracker_state_and_errors),
        # 202-204 are INTG-03's; 204 stays unused (D10).
        ('202_create_integration_connection',
         _migrate_202_create_integration_connection),
        ('203_issue_link_connection_and_environment_repository_id',
         _migrate_203_issue_link_connection_and_environment_repository_id),
        # 205 is INTG-04's.
        ('205_github_app_columns_and_repository_visibility',
         _migrate_205_github_app_columns_and_repository_visibility),
        # 206 is INTG-05's; after 202, whose table its foreign key names.
        ('206_create_issue_tracker_binding',
         _migrate_206_create_issue_tracker_binding),
        # 207 is SEC-14's.
        ('207_environment_scm_proposal',
         _migrate_207_environment_scm_proposal),
        # 208 is INTG-07's.
        ('208_azure_devops_tenant_and_api_version',
         _migrate_208_azure_devops_tenant_and_api_version),
        # 209 is DAST-04's (part 1).
        ('209_create_dast_route_suggestion_tables',
         _migrate_209_create_dast_route_suggestion_tables),
        # 210 may be another branch's and stays unused here; 211 is INTG-09's (part A1), 212 its part D.
        ('211_tracker_poll_columns_and_index',
         _migrate_211_tracker_poll_columns_and_index),
        ('212_webhook_columns',
         _migrate_212_webhook_columns),
        # 213 is LOGIN-06's (reserved by the organizer; 214 is PARSE-14's).
        ('213_dashboard_user_keycloak_subject',
         _migrate_213_dashboard_user_keycloak_subject),
        # 214 is PARSE-14's (part 1).
        ('214_parser_definition_v2_and_revisions',
         _migrate_214_parser_definition_v2_and_revisions),
        # 215 is RPT-01's (part 1, confirmed by the organizer).
        ('215_scan_report_metadata_and_table',
         _migrate_215_scan_report_metadata_and_table),
        # 216 is RPT-04's (part 1, assigned by the organizer; 217 is RPT-06's, 218 RPT-08's).
        ('216_scan_report_schedule',
         _migrate_216_scan_report_schedule),
        # 217 is RPT-06's (part 1).
        ('217_scan_report_kind_baseline_snapshot',
         _migrate_217_scan_report_kind_baseline_snapshot),
        # 218 is RPT-08's (part 1; `kind` is shared with 217).
        # RPT-08 (part 1)
        ('218_scan_report_portfolio_scope',
         _migrate_218_scan_report_portfolio_scope),
        # 219 is LOGIN-07-F2's; 220 is RPT-01-F1's (assigned by the organizer).
        ('219_dashboard_user_email_lower_unique',
         _migrate_219_dashboard_user_email_lower_unique),
        ('220_scan_report_notify_claimed_at',
         _migrate_220_scan_report_notify_claimed_at),
        # 221 is PERF-04's (the organizer's reservation).
        ('221_ai_review_pending_index',
         _migrate_221_ai_review_pending_index),
        # 222 is RPT-02's (part 1, assigned by the organizer).
        ('222_scan_report_format_and_pruned_at',
         _migrate_222_scan_report_format_and_pruned_at),
        # 223 is RPT-03's (part 1, assigned by the organizer).
        ('223_scan_report_signature_info',
         _migrate_223_scan_report_signature_info),
        # 224 is INT-09 part 8's (feed opening branch).
        ('224_drop_ai_review_advisory_lookup_setting',
         _migrate_224_drop_ai_review_advisory_lookup_setting),
        # 225 is DB-02's.
        ('225_drop_modelless_project_tables',
         _migrate_225_drop_modelless_project_tables),
        # 226 is CPE-02-F4 part 1's (the organizer's reservation).
        ('226_create_nvd_product_cve',
         _migrate_226_create_nvd_product_cve),
        # 227 stays unused; 228 is INTG-12 part A's.
        ('228_create_issue_rule_tables',
         _migrate_228_create_issue_rule_tables),
        # 229 is INTG-12 part C's (the organizer's reservation).
        ('229_issue_groups_and_issue_link_group_id',
         _migrate_229_issue_groups_and_issue_link_group_id),
        # 230 is PROD-05's (the licence Project ledger and the usage counter).
        ('230_licence_project_slot_and_usage',
         _migrate_230_licence_project_slot_and_usage),
        # 231 is DASH-01's.
        ('231_seed_excluded_types_default',
         _migrate_231_seed_excluded_types_default),
        # 232 is FEED-ENRICH-01 part 3's (the organizer's reservation).
        ('232_create_advisory_enrichment',
         _migrate_232_create_advisory_enrichment),
        # 233 is CVP-09 part 1's (the CWE page's partial index).
        ('233_finding_cwe_open_index',
         _migrate_233_finding_cwe_open_index),
        # 234 is the 2026-10-17 latency report's fixes 5 and 9 (the workbench sort index, two ai_review indexes).
        ('234_perf_workbench_sort_and_ai_review_indexes',
         _migrate_234_perf_workbench_sort_and_ai_review_indexes),
        # 235 is PERF-2c's weekly product snapshot rollup (the latency report's fix 2c).
        ('235_create_product_snapshot_weekly_rollup',
         _migrate_235_create_product_snapshot_weekly_rollup),
        # 236 is the latency report's fix 14 (duplicate indexes dropped, the model-declared one kept).
        ('236_drop_duplicate_indexes',
         _migrate_236_drop_duplicate_indexes),
        # 237 is the latency report's prefix-redundant indexes (dropped when another index leads with the same columns).
        ('237_drop_prefix_redundant_indexes',
         _migrate_237_drop_prefix_redundant_indexes),
        # 238 is the posture page's `max(n_vuln_intel.updated_at)` read (a btree index on the column).
        ('238_vuln_intel_updated_at_index',
         _migrate_238_vuln_intel_updated_at_index),
        # 239 is INT-09-MVN-SEEDS step 2's `manual_scan_task.maven_missing_parents` (a nullable JSON column).
        ('239_manual_scan_task_maven_missing_parents',
         _migrate_239_manual_scan_task_maven_missing_parents),
        # 240 is PERF-02-F4 step (c): the /brief flagged-review list and count (a partial index on ai_review).
        ('240_ai_review_flagged_pending_index',
         _migrate_240_ai_review_flagged_pending_index),
        # 241 is ARG-2 Phase 2: drop unconsumed 'email' and 'chat' rows from n_lifecycle_outbox.
        ('241_lifecycle_outbox_drop_unconsumed',
         _migrate_241_lifecycle_outbox_drop_unconsumed),
        # 242 is CVP-11 C: the NVD content sync's one-row state table (its lastModified cursor).
        ('242_create_nvd_content_state',
         _migrate_242_create_nvd_content_state),
        # 243 is MAL-01: the per-test component inventory the malicious package check matches against.
        ('243_create_scan_component',
         _migrate_243_create_scan_component),
        # 244 is CVP-12-F1: the OSV details text and aliases of an advisory, one row per advisory id.
        ('244_create_advisory_detail',
         _migrate_244_create_advisory_detail),
        # 245 is SBOM-01 phase 2: n_advisory_intel.published_at (OSV's `published`), the advisory's first-known time.
        ('245_advisory_intel_published_at',
         _migrate_245_advisory_intel_published_at),
        # 246 is reserved for INV-01 (only if its measurement asks for one).
        # 247 is INV-03 part 1: the internal advisory tables (an advisory the security team writes itself).
        ('247_internal_advisory',
         _migrate_247_internal_advisory),
        # 248 is REG-CA-01 part 1: n_package_registry.ca_bundle_pem, a registry profile's own corporate CA.
        ('248_package_registry_ca_bundle',
         _migrate_248_package_registry_ca_bundle),
        # 249 is LIC-01 part 1: the open-source licence policy table and n_finding.license_name.
        ('249_oss_licence_policy',
         _migrate_249_oss_licence_policy),
        # 250 is SCANCFG-01 phase 1: scan_definition, scan_definition_revision and the definition columns of
        # manual_scan_job and scan_schedule.
        ('250_scan_definitions',
         _migrate_250_scan_definitions),
        # 251 stays unused (held for CIH-01-F1, which needed none).
        # 252 is SCANCFG-02 part 1: a Product's scan definition templates (scan_definition.product_type_id).
        ('252_scan_definition_templates',
         _migrate_252_scan_definition_templates),
        # 253 is SBOM-01-F2: n_advisory_intel.affected_versions (OSV's explicit `affected[].versions` list).
        ('253_advisory_intel_affected_versions',
         _migrate_253_advisory_intel_affected_versions),
        # 254 is SCANCFG-03: a definition for each schedule without one whose stored settings fit one.
        ('254_schedule_definitions',
         _migrate_254_schedule_definitions),
        # 255 is NOFIX-REV-01-F1: n_no_fix_auto_ra.retired_risk_acceptance_id and retired_component_digest.
        ('255_no_fix_retired_risk_acceptance',
         _migrate_255_no_fix_retired_risk_acceptance),
        # 256 is SCAN-DETAIL-01 part 2: manual_scan_job.stage_timeline (per-container timing of the attempt's pod).
        ('256_manual_scan_job_stage_timeline',
         _migrate_256_manual_scan_job_stage_timeline),
        # 257 is MS-07C-SEL: n_package_registry.bound_only and n_package_registry_binding (which Products and Projects
        # may use a container image registry login).
        ('257_package_registry_bindings',
         _migrate_257_package_registry_bindings),
        # 258 is ISSUE-RULES-02: n_issue_rule.cves, a nullable scope_id and the scope check that allows the
        # installation-wide scope.
        ('258_issue_rules_02',
         _migrate_258_issue_rules_02),
        # 259 is ISSUE-CLAIM-HOTFIX: issue_link.gitlab_issue_url loses the NOT NULL older databases still hold (the
        # claim row is written before the tracker answers, without a URL).
        ('259_issue_link_gitlab_issue_url_nullable',
         _migrate_259_issue_link_gitlab_issue_url_nullable),
        # 260 is ISSUE-AUTOBIND-01 part C: n_issue_tracker_binding.scope_type and product_type_id, project_id nullable,
        # the scope check and the two partial unique indexes (a Product's default and the installation's).
        ('260_issue_tracker_binding_scope',
         _migrate_260_issue_tracker_binding_scope),
        # 261 is ISSUE-AUTOBIND-01 part D: n_issue_target_approval, the approved target list a Project's owner picks from.
        ('261_issue_target_approval',
         _migrate_261_issue_target_approval),
        # 262 is TOK-SELF-01: api_token.expires_at, self_service, created_by_user_id and expiry_notice_days.
        ('262_api_token_self_service',
         _migrate_262_api_token_self_service),
        # 263 is PRODUCT-NAME-CI-01: a Product's name is unique regardless of letter case.
        ('263_product_name_lower_unique',
         _migrate_263_product_name_lower_unique),
        # 264 is DAST-07: n_dast_route_move.kind, the move of a whole scan by hand (no rule).
        ('264_dast_route_move_kind',
         _migrate_264_dast_route_move_kind),
        # 265 is DAST-20-A: n_dast_scan_host (the DAST host allow-list) and the manual_scan_job columns of a DAST job.
        ('265_dast_scan_definition',
         _migrate_265_dast_scan_definition),
        # 266 is PROFILE-02: the audit_log (user_id, timestamp DESC, id DESC) index the profile page reads through.
        ('266_audit_log_user_timestamp_index',
         _migrate_266_audit_log_user_timestamp_index),
        # 267 is DAST-20-D: n_dast_login (a Product's scan logins for authenticated DAST scans) and
        # manual_scan_task.dast_auth.
        ('267_dast_login',
         _migrate_267_dast_login),
        # 268 is DAST-20-E: manual_scan_job.dast_api_document (the repository OpenAPI document of a DAST API scan).
        ('268_manual_scan_job_dast_api_document',
         _migrate_268_manual_scan_job_dast_api_document),
        ('269_cna_product_discovery', _migrate_269_cna_product_discovery),
        ('270_derived_finding_titles', _migrate_270_derived_finding_titles),
        ('271_derived_package_classification', _migrate_271_derived_package_classification),
        ('272_derived_version_inferred', _migrate_272_derived_version_inferred),
        # 273 is DC-TITLE-01: Dependency-Check titles name the component, not the scanned file (title only).
        ('273_dependency_check_titles', _migrate_273_dependency_check_titles),
        # 274 is RUNNER-01-P11: the runner registry table and the columns a runner lease will use.
        ('274_scan_runner', _migrate_274_scan_runner),
        # 275 is NOTIF-01: the "SLA breaches" kind of a person's e-mail notification setting.
        ('275_notification_pref_sla', _migrate_275_notification_pref_sla),
    ]


#: What `run_migrations()` returns. FINISHED: it went through the whole list (a migration with an ordinary error is
#: left unrecorded and the run moves on, as before). BUSY: another process holds the migration lock, nothing was
#: tried. LOCK_TIMEOUT: a migration kept hitting its lock_timeout past the boot's retry budget; the run stopped there,
#: so nothing after it ran. STOPPED: the database was unreachable, the history unreadable or the lock check failed.
RUN_FINISHED = 'finished'
RUN_BUSY = 'busy'
RUN_LOCK_TIMEOUT = 'lock_timeout'
RUN_STOPPED = 'stopped'

#: SQLSTATE of `lock_timeout` expiring (psycopg2 `LockNotAvailable`).
LOCK_NOT_AVAILABLE = '55P03'
#: MIG-02: SQLSTATE of a deadlock PostgreSQL resolved by aborting this transaction (psycopg2 `DeadlockDetected`).
DEADLOCK_DETECTED = '40P01'

#: The two ways a migration can lose to another transaction (`_lock_conflict()`), and how a log line names each.
LOCK_CONFLICT_TIMEOUT = 'lock_timeout'
LOCK_CONFLICT_DEADLOCK = 'deadlock'
_LOCK_CONFLICT_LABEL = {LOCK_CONFLICT_TIMEOUT: 'lock timeout', LOCK_CONFLICT_DEADLOCK: 'deadlock'}

#: MIG-01: how long one boot may spend retrying migrations blocked by a lock timeout, all retries together, and the
#: pause before each retry. gunicorn's `--timeout 120` (.docker/entrypoint.sh) kills a worker whose boot takes longer,
#: and the migrations themselves need part of that, so the retries get about half. With the migrations' 5 s
#: lock_timeout that is six attempts. A retry is started only when its pause and another attempt as long as the last
#: one still fit.
MIGRATION_LOCK_RETRY_BUDGET_SECONDS = 60
MIGRATION_LOCK_RETRY_PAUSE_SECONDS = 5

#: MIG-01: after a boot stopped on a lock timeout, the process that ran it retries in the background every
#: `LOCK_RETRY_INTERVAL_SECONDS`, for at most `LOCK_RETRY_MAX_SECONDS`; then it gives up with an ERROR and the next
#: restart tries again. Half an hour outlasts by far any import or report transaction that holds n_finding, and a
#: migration that still cannot get its lock after that needs a person.
LOCK_RETRY_INTERVAL_SECONDS = 30
LOCK_RETRY_MAX_SECONDS = 30 * 60

#: Where the lock-timeout state is shared (the app's CACHE: Valkey in production), so the schema gate of every worker
#: and pod, and of the scheduler process, can name it when it gives up; not only the one process that migrated.
LOCK_RETRY_STATE_KEY = 'migrations:lock_retry'


def run_migrations(app, lock_retry_budget=None, lock_retry_pause=None, clock=time.monotonic, sleep=time.sleep):
    """
    Execute pending database migrations in a structured, logged manner.
    Guarded by a lock to ensure only ONE worker/process executes migrations.

    A migration that fails on its lock_timeout (another transaction holds the table) or is aborted as the victim of a
    deadlock (MIG-02: a DDL statement can deadlock with a concurrent transaction in a rolling deploy) is run again after
    `lock_retry_pause` seconds, in a fresh transaction, while `lock_retry_budget` seconds of retrying allow (both
    default to the MIGRATION_LOCK_RETRY_* constants; a budget of 0 means one attempt). Still blocked, the run stops
    there, as for a lost connection: a later migration may depend on it (199 indexes the column 198 adds). The caller
    starts the background retry (`start_lock_timeout_retry`). Returns one of the RUN_* values.
    """
    if lock_retry_budget is None:
        lock_retry_budget = MIGRATION_LOCK_RETRY_BUDGET_SECONDS
    if lock_retry_pause is None:
        lock_retry_pause = MIGRATION_LOCK_RETRY_PAUSE_SECONDS
    logger.info("Checking for pending database migrations...")
    outcome = RUN_STOPPED

    with app.app_context():
        # The advisory lock is session-scoped, meaning it belongs to one
        # *connection*, so it has to be taken and released on the same one.
        # Going through `db.session` for both did not guarantee that: the
        # session's connection is returned to the pool across the commits the
        # migrations perform, and the unlock could then run on a different
        # connection and silently fail to release anything. The lock stayed
        # held for the life of that pooled connection, and the next
        # `run_migrations()` in the process saw it as "another worker is
        # migrating" and skipped -- leaving the schema unbuilt.
        #
        # Pinning one connection for the whole run is what makes acquire and
        # release refer to the same lock owner. It cannot be transaction-scoped
        # (`pg_advisory_xact_lock`) either, because migrations commit as they go
        # and that would drop the lock at the first commit.
        lock_connection = None

        if app.config.get("TESTING") or os.environ.get("TESTING"):
            pass
        else:
            try:
                # 987654321 is a unique 64-bit integer ID for migration advisory lock
                lock_connection = db.engine.connect()
                res = lock_connection.execute(
                    text("SELECT pg_try_advisory_lock(987654321)")).scalar()
                if not res:
                    lock_connection.close()
                    msg = "[MIGRATE] Another worker/pod is currently running migrations. Skipping."
                    logger.info(msg); print(msg)
                    return RUN_BUSY
            except Exception as e:
                if lock_connection is not None:
                    try:
                        lock_connection.close()
                    except Exception:
                        pass
                # Skip, never proceed unlocked. This used to log "Proceeding."
                # and migrate without the lock, so a boot that could not reach
                # the database for the lock ran migrations alongside the worker
                # that did hold it (dev, 2026-09-24). The next boot retries.
                msg = f"[MIGRATE] Could not take the migration lock: {e}. Skipping this run."
                logger.error(msg); print(msg)
                return RUN_STOPPED

        try:
            migrations = _migration_list()

            # Read the history once, and stop if it cannot be read. The old
            # per-migration check answered "not applied" to *any* error, so a
            # worker that could not get a connection re-ran migrations from 001
            # -- and the first one that did get a connection ran its body again.
            # On dev (2026-09-24) that was 034, whose backfill approves every
            # pending risk acceptance: one human request became "approved" with
            # no approver. Unknown history must mean "do nothing", not "do all".
            try:
                applied = _applied_migrations()
            except Exception as e:
                db.session.rollback()
                msg = (f"[MIGRATE] Could not read migration_history: {e}. "
                       "Aborting this run; nothing was applied.")
                logger.error(msg); print(msg)
                return RUN_STOPPED

            # Seconds this run has spent on attempts that hit a lock timeout and on the pauses after them.
            lock_spent = 0.0
            outcome = RUN_FINISHED
            for name, func in migrations:
                if name in applied:
                    msg = f"[MIGRATE] Skipping {name} (already applied)."
                    logger.info(msg); print(msg)
                    continue
                msg = f"[MIGRATE] Applying migration: {name}..."
                logger.info(msg); print(msg)
                attempts = 0
                while True:
                    attempts += 1
                    attempt_started = clock()
                    failure = None
                    try:
                        func(app)
                        _mark_applied(name)
                        msg = f"[MIGRATE] Successfully applied: {name}"
                        logger.info(msg); print(msg)
                    except Exception as e:
                        db.session.rollback()
                        failure = e
                    conflict = None if failure is None else _lock_conflict(failure)
                    if conflict is None:
                        break
                    # Another transaction held the table past the migration's lock_timeout, or deadlocked with it
                    # and PostgreSQL aborted this side (an import or a report on n_finding during a rolling
                    # deploy). Nothing is wrong with the database or the migration: its transaction was rolled
                    # back, and it is safe to run again (every migration is).
                    label = _LOCK_CONFLICT_LABEL[conflict]
                    last_attempt = clock() - attempt_started
                    lock_spent += last_attempt
                    if lock_spent + lock_retry_pause + last_attempt > lock_retry_budget:
                        break
                    msg = (f"[MIGRATE] {name} hit a {label} (attempt {attempts}): another transaction "
                           f"{'holds its table' if conflict == LOCK_CONFLICT_TIMEOUT else 'deadlocked with it'}; "
                           f"retrying in {lock_retry_pause:g}s.")
                    logger.info(msg); print(msg)
                    sleep(lock_retry_pause)
                    lock_spent += lock_retry_pause
                if failure is None:
                    continue
                if conflict is not None:
                    msg = (f"[MIGRATE] {name} still blocked by a {label} after {attempts} attempt(s) over "
                           f"{lock_spent:.0f}s: {failure}. Stopping here, so nothing after it runs out of order; "
                           f"the process that ran this retries it in the background.")
                    # WARNING, not ERROR: nothing has failed for good yet. The background retry's give-up is the ERROR.
                    logger.warning(msg); print(msg)
                    _note_lock_timeout(app, name, attempts, kind=conflict)
                    outcome = RUN_LOCK_TIMEOUT
                    break
                import traceback
                msg = f"[MIGRATE] FAILED applying {name}: {failure}"
                logger.error(msg); print(msg)
                traceback.print_exception(failure)
                if _is_connection_failure(failure):
                    # The database is unreachable, not the migration wrong:
                    # every later one would fail the same way, or worse,
                    # succeed out of order. Leave them for the next boot.
                    msg = "[MIGRATE] Database unavailable; stopping. Remaining migrations run on the next boot."
                    logger.error(msg); print(msg)
                    outcome = RUN_STOPPED
                    break
            if outcome == RUN_FINISHED:
                _clear_lock_timeout(app)
        finally:
            if lock_connection is not None:
                try:
                    lock_connection.execute(
                        text("SELECT pg_advisory_unlock(987654321)"))
                    lock_connection.commit()
                except Exception as e:
                    logger.warning(f"[MIGRATE] Failed to release advisory lock: {e}")
                finally:
                    # Closing returns the connection to the pool, which also
                    # drops any advisory lock still held on it.
                    try:
                        lock_connection.close()
                    except Exception:
                        pass
    return outcome


def _has_pg_error(exc, error_class, pgcode):
    """True when `exc`, or the driver error it wraps, is `error_class` or carries SQLSTATE `pgcode`."""
    for candidate in (exc, getattr(exc, 'orig', None)):
        if candidate is None:
            continue
        if isinstance(candidate, error_class) or getattr(candidate, 'pgcode', None) == pgcode:
            return True
    return False


def _is_lock_timeout(exc):
    """True when `exc` is a statement's lock_timeout expiring (SQLSTATE 55P03), wrapped by SQLAlchemy or not.

    SQLAlchemy wraps psycopg2's `LockNotAvailable` as `OperationalError`, the class `_is_connection_failure` reads as
    "the database is gone"; this is asked first.
    """
    from psycopg2.errors import LockNotAvailable
    return _has_pg_error(exc, LockNotAvailable, LOCK_NOT_AVAILABLE)


def _is_deadlock(exc):
    """MIG-02: True when `exc` is this transaction chosen as the victim of a deadlock (SQLSTATE 40P01).

    Wrapped by SQLAlchemy as `OperationalError`, like a lock timeout, and as little a lost connection.
    """
    from psycopg2.errors import DeadlockDetected
    return _has_pg_error(exc, DeadlockDetected, DEADLOCK_DETECTED)


def _lock_conflict(exc):
    """LOCK_CONFLICT_TIMEOUT or LOCK_CONFLICT_DEADLOCK when `exc` is a collision with another transaction that the
    runner retries (the migration's transaction was rolled back; every migration is safe to run again), else None."""
    if _is_lock_timeout(exc):
        return LOCK_CONFLICT_TIMEOUT
    if _is_deadlock(exc):
        return LOCK_CONFLICT_DEADLOCK
    return None


def _cache(app):
    try:
        return app.config.get('CACHE')
    except Exception:
        return None


def lock_retry_state(app):
    """The lock-timeout (or deadlock, MIG-02) state of the migrations, or None when no migration is blocked by one.

    A dict: `migration` (the name), `kind` ('lock_timeout' or 'deadlock'), `attempts` (so far, in the boot and the background together), `status`
    ('blocked': the boot stopped on it; 'retrying': a background retry runs, until `retry_until`, every
    `retry_every_seconds`; 'gave_up'), `since` and `updated` (UTC, ISO). Read from the shared cache when there is one,
    so a worker that did not migrate sees it too; else from this process.
    """
    cache = _cache(app)
    if cache is not None:
        try:
            state = cache.get(LOCK_RETRY_STATE_KEY)
            if state:
                return dict(state)
        except Exception as exc:
            logger.warning(f"[MIGRATE] Could not read the lock-timeout state from the cache: {exc}")
    state = app.extensions.get('migration_lock_retry')
    return dict(state) if state else None


def _write_lock_retry_state(app, state):
    app.extensions['migration_lock_retry'] = state
    cache = _cache(app)
    if cache is not None:
        try:
            cache.set(LOCK_RETRY_STATE_KEY, state, timeout=int(LOCK_RETRY_MAX_SECONDS) + 600)
        except Exception as exc:
            logger.warning(f"[MIGRATE] Could not share the lock-timeout state through the cache: {exc}")


def _note_lock_timeout(app, name, attempts, kind=LOCK_CONFLICT_TIMEOUT, **changes):
    """Record that `name` is blocked, and by which kind of collision (`kind`: the last one seen)."""
    from datetime import timezone
    now = datetime.now(timezone.utc).isoformat(timespec='seconds')
    state = lock_retry_state(app) or {}
    if state.get('migration') != name:
        state = {'migration': name, 'attempts': 0, 'since': now, 'status': 'blocked'}
    state['kind'] = kind
    state['attempts'] = state.get('attempts', 0) + attempts
    state['updated'] = now
    state.update(changes)
    _write_lock_retry_state(app, state)
    return state


def _clear_lock_timeout(app):
    app.extensions.pop('migration_lock_retry', None)
    cache = _cache(app)
    if cache is not None:
        try:
            cache.delete(LOCK_RETRY_STATE_KEY)
        except Exception as exc:
            logger.warning(f"[MIGRATE] Could not clear the lock-timeout state in the cache: {exc}")


class LockTimeoutRetry:
    """MIG-01: keep running the migrations after a boot stopped on a lock timeout, until the schema is current.

    Before this, a migration that hit its lock_timeout stopped the run and nothing tried again until a process
    restarted, while the schema gate gave up after SCHEMA_WAIT_SECONDS and the new code served on the old schema. Now
    the process whose boot stopped retries every `interval_seconds`: each round reads what is pending (one query) and,
    while something is, calls `run_migrations()` with no retry budget of its own, so the interval paces the attempts.
    `run_migrations()` takes the migration advisory lock as at boot: a round that finds another process holding it
    does nothing and the next round looks again, so two processes never migrate at once, whichever pod they are in.

    Ends when the schema is current, when a round got through the whole list (an ordinary failure is left for the
    next boot, as before), or after `max_seconds` with an ERROR. Started only by `create_app()` after its own
    `run_migrations()` returned RUN_LOCK_TIMEOUT; the scheduler process (SKIP_MIGRATIONS=1) never migrates and never
    starts one. `stop_event` ends it early (tests); the clock is injectable.
    """

    def __init__(self, app, interval_seconds=None, max_seconds=None, clock=time.monotonic, stop_event=None):
        self.app = app
        self.interval_seconds = LOCK_RETRY_INTERVAL_SECONDS if interval_seconds is None else interval_seconds
        self.max_seconds = LOCK_RETRY_MAX_SECONDS if max_seconds is None else max_seconds
        self._clock = clock
        self.stop_event = stop_event or threading.Event()
        self.rounds = 0
        self.retry_until = None

    def _pending(self):
        with self.app.app_context():
            try:
                return pending_migrations()
            finally:
                db.session.remove()

    def _kind_phrase(self):
        """'a lock timeout' or 'a deadlock', from the shared state, for the log lines."""
        kind = (lock_retry_state(self.app) or {}).get('kind', LOCK_CONFLICT_TIMEOUT)
        return f"a {_LOCK_CONFLICT_LABEL.get(kind, 'lock timeout')}"

    def _mark_retrying(self):
        """Say in the shared state that a retry runs, and until when (the gates name it when they give up)."""
        from datetime import timedelta, timezone
        if self.retry_until is None:
            until = datetime.now(timezone.utc) + timedelta(seconds=self.max_seconds)
            self.retry_until = until.isoformat(timespec='seconds')
        state = lock_retry_state(self.app)
        if state is None:
            return
        state.update(status='retrying', retry_every_seconds=self.interval_seconds, retry_until=self.retry_until)
        _write_lock_retry_state(self.app, state)

    def run(self):
        """Retry until current or the bound. Returns True when the schema is current at the end."""
        started = self._clock()
        if self.retry_until is None:
            self._mark_retrying()
        while self._clock() - started < self.max_seconds:
            if self.stop_event.wait(self.interval_seconds):
                logger.info("[MIGRATE] Background retry stopped before the schema was current.")
                return False
            try:
                pending = self._pending()
            except Exception as exc:
                logger.warning(f"[MIGRATE] Background retry could not read migration_history: {exc}")
                continue
            if not pending:
                return self._done(None)
            self.rounds += 1
            logger.info(f"[MIGRATE] Background retry {self.rounds} after {self._kind_phrase()}: {len(pending)} "
                        f"migration(s) pending, from {pending[0]}.")
            outcome = run_migrations(self.app, lock_retry_budget=0)
            if outcome == RUN_FINISHED:
                return self._done(outcome)
            if outcome == RUN_LOCK_TIMEOUT:
                self._mark_retrying()  # the same migration again, or the next one that its success let run
            elif outcome == RUN_BUSY:
                logger.info("[MIGRATE] Background retry: another process holds the migration lock; looking again "
                            f"in {self.interval_seconds:g}s.")
        state = lock_retry_state(self.app) or {}
        missing = state.get('migration', 'a migration')
        logger.error(f"[MIGRATE] Background retry gave up after {int(self._clock() - started)}s and {self.rounds} "
                     f"round(s): {missing} is still blocked by {self._kind_phrase()}. The schema is behind this code; a "
                     f"restart retries it. Look for a long transaction on its table (pg_stat_activity).")
        if state:
            state['status'] = 'gave_up'
            _write_lock_retry_state(self.app, state)
        return False

    def _done(self, outcome):
        try:
            pending = self._pending() if outcome is not None else []
        except Exception as exc:
            logger.warning(f"[MIGRATE] Background retry could not read migration_history after its run: {exc}")
            pending = None
        if pending == []:
            _clear_lock_timeout(self.app)
            logger.info(f"[MIGRATE] Background retry: the schema is current after {self.rounds} round(s).")
            return True
        logger.error(f"[MIGRATE] Background retry: the run went through the list, but "
                     f"{', '.join(pending) if pending else 'an unknown set of migrations'} is still pending (an "
                     f"ordinary failure, logged above); the next boot runs it again.")
        _clear_lock_timeout(self.app)
        return False

    def start(self, name='migration-lock-retry'):
        self._mark_retrying()  # before the thread, so a gate giving up right now already names the retry

        def run():
            try:
                self.run()
            except Exception as exc:
                logger.error(f"[MIGRATE] Background retry failed: {exc}")
        thread = threading.Thread(target=run, name=name, daemon=True)
        thread.start()
        return thread


def start_lock_timeout_retry(app, interval_seconds=None, max_seconds=None, stop_event=None):
    """Start `LockTimeoutRetry` on a daemon thread and return the thread."""
    return LockTimeoutRetry(app, interval_seconds=interval_seconds, max_seconds=max_seconds,
                            stop_event=stop_event).start()

# ... (existing functions)

def _migrate_003_add_issue_link_table(app):
    """
    Migration 003:
    - Create 'issue_link' table to track finding <-> gl_issue relationship.
    """
    with app.app_context():
        # Use SQLAlchemy's create_all with a bind check if needed, 
        # but since it's a new model in dashboard.py (default bind), 
        # we can just invoke create_all for this table specifically if we want,
        # or rely on the fact that app.py calls db.create_all() at start.
        # However, db.create_all() might have run BEFORE this model was added/loaded if 
        # the app was running.
        # To be safe and explicit (like Flyway/Liquibase), we should create it here.
        
        from models import IssueLink
        import sqlalchemy as sa
        
        inspector = sa.inspect(db.engine)
        if not inspector.has_table('issue_link'):
            logger.info("[MIGRATE] 003: Creating table 'issue_link'")
            IssueLink.__table__.create(db.engine)
        else:
            logger.info("[MIGRATE] 003: Table 'issue_link' already exists.")

def _applied_migrations():
    """Names recorded in migration_history. Raises if they cannot be read.

    A missing table is the one case that means "nothing applied" (a database
    create_all() has not reached). Every other error propagates: treating an
    unreadable history as empty re-runs every migration.
    """
    if not inspect(db.engine).has_table(Migration.__tablename__):
        return set()
    return {name for (name,) in db.session.query(Migration.name)}


def _is_connection_failure(exc):
    """True when `exc` says the database could not be reached or was lost.

    Not a lock timeout (MIG-01) and not a deadlock (MIG-02): those are `OperationalError`s too, but the database
    answered, and the runner retries them rather than giving the rest of the run up for the next boot.
    """
    from sqlalchemy.exc import DBAPIError, OperationalError
    if _lock_conflict(exc) is not None:
        return False
    return (isinstance(exc, OperationalError)
            or (isinstance(exc, DBAPIError) and bool(exc.connection_invalidated)))

def _mark_applied(name):
    """Record a successful migration"""
    m = Migration(name=name)
    db.session.add(m)
    db.session.commit()


def known_migration_names():
    """The names in `_migration_list()`, in order."""
    return [name for name, _ in _migration_list()]


def pending_migrations():
    """The migrations this code knows that `migration_history` does not list, in order.

    Needs an app context. Raises when the history cannot be read (the database is unreachable, say): an unknown
    history is not an empty one.
    """
    applied = _applied_migrations()
    return [name for name in known_migration_names() if name not in applied]


#: How long a process that did not migrate waits for the schema before it reports ready and starts its scheduler
#: anyway (OPS-04). Three minutes: gunicorn's `--timeout 120` (.docker/entrypoint.sh) aborts a worker whose boot,
#: migrations included, takes longer, so no migration that can succeed outlasts this wait; and it stays inside helm's
#: `--atomic --wait --timeout 5m`, so a release whose migration failed still ships, as it did before the gate, with
#: the missing names in an ERROR log rather than a rollback. The scheduler process of OPS-03 passes its own bound.
#: MIG-01 keeps this bound: a migration blocked by a lock timeout is retried in the boot (MIGRATION_LOCK_RETRY_*) and
#: then in the background (LOCK_RETRY_*), so the schema catches up once the blocking transaction ends, and the ERROR
#: line says whether such a retry is pending.
SCHEMA_WAIT_SECONDS = 180

#: Seconds between two looks at migration_history while waiting.
SCHEMA_POLL_SECONDS = 5


class SchemaGate:
    """Is the database's schema the one this code was written for?

    A gunicorn worker that loses the migration lock at boot (`pg_try_advisory_lock` in `run_migrations`) skips the
    migrations and used to serve, report ready and start its scheduler on whatever schema the migrating worker had
    reached so far. The gate `passed` only once `migration_history` lists every name in `_migration_list()` -- or once
    `wait_seconds` have gone by since the gate was made: then it gives up with an ERROR naming what is missing, and the
    process carries on as it did before the gate existed (a failed migration does not stop the web, so it must not
    stop the jobs either).

    `refresh()` reads the history (one small query); `/ready` calls it, and so does `wait()`. The state only moves
    forward: once current, current for the life of the process. The clock and the sleep are injectable for tests.
    """

    def __init__(self, app, wait_seconds=SCHEMA_WAIT_SECONDS, poll_seconds=SCHEMA_POLL_SECONDS,
                 clock=time.monotonic, sleep=time.sleep):
        self.app = app
        self.wait_seconds = wait_seconds
        self.poll_seconds = poll_seconds
        self._clock = clock
        self._sleep = sleep
        self.started_at = clock()
        #: The names still missing after the last successful read, as a tuple; None before the first read and after a
        #: read that failed.
        self.pending = None
        #: What the last failed read said, or None.
        self.error = None
        self.checked_at = None
        self.passed_at = None
        self._gave_up_logged = False
        self._healed_logged = False
        self._refreshing = threading.Lock()

    @property
    def is_current(self):
        return self.pending == ()

    @property
    def elapsed(self):
        return (self.passed_at if self.passed_at is not None else self._clock()) - self.started_at

    @property
    def gave_up(self):
        return not self.is_current and self.elapsed >= self.wait_seconds

    @property
    def passed(self):
        """True when the process may go on: the schema is current, or the wait is over."""
        return self.is_current or self.gave_up

    def refresh(self, max_age=None):
        """Re-read migration_history and return `passed`.

        Does not read again while current, while a read younger than `max_age` seconds exists, or while another
        thread is reading (that caller gets the state as it stands): a probe hammering `/ready` costs one query per
        `max_age`, and a slow database does not queue probes behind one another.
        """
        if self.is_current:
            return True
        if max_age is not None and self.checked_at is not None and self._clock() - self.checked_at < max_age:
            return self.passed
        if not self._refreshing.acquire(blocking=False):
            return self.passed
        try:
            try:
                with self.app.app_context():
                    try:
                        names = pending_migrations()
                    finally:
                        db.session.remove()
                self.pending, self.error = tuple(names), None
                if not names and self.passed_at is None:
                    self.passed_at = self._clock()
            except Exception as exc:
                self.pending, self.error = None, str(exc)
                logger.warning(f"[SCHEMA] Could not read migration_history: {exc}")
            self.checked_at = self._clock()
        finally:
            self._refreshing.release()
        if self.gave_up and not self._gave_up_logged:
            self._gave_up_logged = True
            missing = ', '.join(self.pending) if self.pending else f'unknown ({self.error})'
            logger.error(f"[SCHEMA] Waited {int(self.elapsed)}s for the schema this code expects; still missing: "
                         f"{missing}. Continuing on the schema as it is. {self._lock_retry_note()}")
        elif self.is_current and self._gave_up_logged and not self._healed_logged:
            self._healed_logged = True
            logger.info("[SCHEMA] The schema is current now, after this process had stopped waiting for it.")
        return self.passed

    def _lock_retry_note(self):
        """MIG-01: whether a lock timeout (or a deadlock, MIG-02) holds the migrations back and a retry is pending,
        for the give-up line."""
        try:
            state = lock_retry_state(self.app)
        except Exception as exc:
            return f"Lock-timeout state unknown ({exc})."
        if not state:
            return "No migration is recorded as blocked by a lock timeout."
        name, attempts = state.get('migration'), state.get('attempts')
        cause = _LOCK_CONFLICT_LABEL.get(state.get('kind'), 'lock timeout')
        if state.get('status') == 'retrying':
            return (f"A {cause} blocks {name} ({attempts} attempt(s) since {state.get('since')}); it is retried "
                    f"in the background every {state.get('retry_every_seconds')}s until {state.get('retry_until')}, "
                    f"and the schema heals once the transaction holding its table ends.")
        if state.get('status') == 'gave_up':
            return (f"A {cause} blocked {name} ({attempts} attempt(s) since {state.get('since')}); the "
                    f"background retry gave up, a restart retries it.")
        return (f"A {cause} blocks {name} ({attempts} attempt(s) since {state.get('since')}); no background "
                f"retry is recorded yet, a restart retries it.")

    def status(self):
        """What `/ready` reports: no names (the endpoint is public), only the count and the state."""
        return {
            'schema': 'current' if self.is_current else ('unknown' if self.pending is None else 'behind'),
            'pending_migrations': None if self.pending is None else len(self.pending),
            'waited_seconds': int(self.elapsed),
            'gave_up': self.gave_up,
        }

    def wait(self, on_passed=None):
        """Look at the history every `poll_seconds` until `passed`, then call `on_passed`. Returns `is_current`."""
        polls = 0
        while not self.passed:
            self._sleep(self.poll_seconds)
            polls += 1
            self.refresh()
            if not self.passed and polls % max(1, 60 // max(1, self.poll_seconds)) == 0:
                count = 'an unknown number of' if self.pending is None else len(self.pending)
                logger.info(f"[SCHEMA] Still waiting for the schema after {int(self.elapsed)}s: {count} migration(s) "
                            f"pending.")
        if on_passed is not None:
            on_passed()
        return self.is_current

    def wait_in_background(self, on_passed=None, name='schema-gate'):
        """`wait()` on a daemon thread; an exception from `on_passed` is logged, not lost."""
        def run():
            try:
                self.wait(on_passed)
            except Exception as exc:
                logger.error(f"[SCHEMA] The schema gate's follow-up failed: {exc}")
        thread = threading.Thread(target=run, name=name, daemon=True)
        thread.start()
        return thread

# --- Migration Definitions ---

def _migrate_001_initial_rbac(app):
    """
    Migration 001: add the 'role' column to dashboard_user if missing.

    It grants no role. A role comes only from the person's Keycloak groups, at sign-in and in the sync
    (utils/role_mapping.role_from_groups); the first administrator is a member of the `admin` group (OSS-01 4f).
    """
    with db.engine.connect() as conn:
        # Add the column if missing (a fresh database already has it: create_all() builds it from the model).
        from sqlalchemy import inspect
        inspector = inspect(db.engine)
        columns = [c['name'] for c in inspector.get_columns('dashboard_user')]
        
        if 'role' not in columns:
            logger.info("[MIGRATE] 001: Adding 'role' column to dashboard_user")
            # ALTER TABLE ... ADD COLUMN is the portable form here.
            conn.execute(text("ALTER TABLE dashboard_user ADD COLUMN role VARCHAR(20) DEFAULT 'user'"))
            conn.commit()

def _migrate_002_seed_scan_notifications(app):
    """
    Migration 002:
    - Seed the ScanNotification table with current scan data from legacy system.
    - Prevents re-sending "New Scan" emails for old scans when starting with a fresh DB.
    """
    from models import ScanNotification
    
    findings_service = app.config.get('FINDINGS_SERVICE') or app.config.get('DOJO_SERVICE')
    if not findings_service:
        logger.warning("[MIGRATE] 002: FindingsService not available, skipping seed.")
        return

    logger.info("[MIGRATE] 002: Seeding ScanNotification table to prevent duplicate emails...")
    
    try:
        # Fetch all products
        products = findings_service.get_all_products()
        count = 0
        
        for p in products:
            p_id = p['info']['id']
            last_scan_iso = p['info'].get('last_scan_iso')
            
            if not last_scan_iso:
                continue
                
            # Check if record already exists
            existing = ScanNotification.query.filter_by(product_id=p_id).first()
            if not existing:
                try:
                    last_scan_dt = datetime.fromisoformat(last_scan_iso)
                    # Create new record with the *current* last scan date
                    new_record = ScanNotification(
                        product_id=p_id,
                        last_notified_scan_date=last_scan_dt
                    )
                    db.session.add(new_record)
                    count += 1
                except ValueError:
                    logger.warning(f"[MIGRATE] 002: Invalid date format for product {p_id}: {last_scan_iso}")
                    continue
        
        db.session.commit()
        logger.info(f"[MIGRATE] 002: seeded {count} products into ScanNotification.")
        
    except Exception as e:
        logger.error(f"[MIGRATE] 002: Failed to seed notifications: {e}")
        db.session.rollback()
        raise e

def _migrate_004_add_system_settings_table(app):
    """
    Migration 004:
    - Create 'system_setting' table.
    """
    with app.app_context():
        from models import SystemSetting
        import sqlalchemy as sa
        
        inspector = sa.inspect(db.engine)
        if not inspector.has_table('system_setting'):
            logger.info("[MIGRATE] 004: Creating table 'system_setting'")
            SystemSetting.__table__.create(db.engine)
        else:
            logger.info("[MIGRATE] 004: Table 'system_setting' already exists.")

def _migrate_005_seed_settings_from_env(app):
    """
    Migration 005:
    - Seed SystemSetting table from Environment variables.
    - Allows seamless transition from Env-based to DB-based config.
    """
    import os
    from services.settings_service import SettingsService
    
    logger.info("[MIGRATE] 005: Seeding settings from environment variables...")
    service = SettingsService(app)
    
    # Map of Env Key -> (Description, IsSecret)
    keys_to_seed = {
        'MAIL_SERVER': ('SMTP Server Address', False),
        'MAIL_PORT': ('SMTP Port', False),
        'MAIL_USERNAME': ('SMTP Username', False),
        'MAIL_PASSWORD': ('SMTP Password', True),
        'MAIL_USE_TLS': ('Enable TLS', False),
        'MAIL_DEFAULT_SENDER': ('Default Sender Email', False),
        
        'GITLAB_URL': ('GitLab Instance URL', False),
        'GITLAB_API_TOKEN': ('GitLab Personal Access Token', True),
        'GITLAB_CLIENT_ID': ('GitLab OAuth Client ID', False),
        'GITLAB_CLIENT_SECRET': ('GitLab OAuth Client Secret', True),
        
        'AUTH_PROVIDER': ('Authentication Provider (gitlab/keycloak)', False),
        
        'EXCLUDED_TYPES': ('Excluded Product Types (Comma-separated)', False),
        'INCLUDED_PROJECTS': ('Included Project Names (Comma-separated)', False),
        
        'OPENAI_API_KEY': ('OpenAI API Key for AI Review', True),
        'AI_REVIEW_MODEL': ('AI Model for Vulnerability Review (default: google/gemini-2.0-flash-001)', False),

    }
    
    count = 0
    with app.app_context():
        for key, (desc, is_secret) in keys_to_seed.items():
            val = os.environ.get(key)
            if val:
                # set() handles existing check and update
                if service.set(key, val, description=desc, is_secret=is_secret):
                    count += 1
    
    logger.info(f"[MIGRATE] 005: Seeded {count} settings from environment.")


def _migrate_006_add_audit_log_table(app):
    """
    Migration 006:
    - Create 'audit_log' table for admin audit trail.
    """
    with app.app_context():
        from models.dashboard import AuditLog
        import sqlalchemy as sa

        inspector = sa.inspect(db.engine)
        if not inspector.has_table('audit_log'):
            logger.info("[MIGRATE] 006: Creating table 'audit_log'")
            AuditLog.__table__.create(db.engine)
        else:
            logger.info("[MIGRATE] 006: Table 'audit_log' already exists.")


def _migrate_007_create_ai_review_table(app):
    """
    Migration 007:
    - Create 'ai_review' table for AI-powered vulnerability validation results.
    """
    with app.app_context():
        from models.dashboard import AIReview
        import sqlalchemy as sa

        inspector = sa.inspect(db.engine)
        if not inspector.has_table('ai_review'):
            logger.info("[MIGRATE] 007: Creating table 'ai_review'")
            AIReview.__table__.create(db.engine)
        else:
            logger.info("[MIGRATE] 007: Table 'ai_review' already exists.")


def _migrate_008_add_user_name_to_ai_review(app):
    """
    Migration 008:
    - Add 'user_name' column to 'ai_review' table if missing.
    """
    with app.app_context():
        import sqlalchemy as sa
        inspector = sa.inspect(db.engine)
        columns = [c['name'] for c in inspector.get_columns('ai_review')]
        
        if 'user_name' not in columns:
            logger.info("[MIGRATE] 008: Adding 'user_name' column to ai_review")
            with db.engine.connect() as conn:
                conn.execute(text("ALTER TABLE ai_review ADD COLUMN user_name VARCHAR(255)"))
                conn.commit()
        else:
            logger.info("[MIGRATE] 008: Column 'user_name' already exists in ai_review.")

def _migrate_009_add_dev_report_settings(app):
    """
    Migration 009:
    - Seed ENABLE_DEV_REPORTS setting as 'false' by default.
    """
    from services.settings_service import SettingsService
    service = SettingsService(app)
    with app.app_context():
        service.set('ENABLE_DEV_REPORTS', 'false', description='Enable Weekly Developer Reports (true/false)', is_secret=False)
    logger.info("[MIGRATE] 009: Seeded ENABLE_DEV_REPORTS as false.")


def _migrate_010_create_native_tables(app):
    """
    Migration 010:
    - Create all native tables. Since the DB consolidation, native models no
      longer use a separate bind; their tables are already created by the
      unconditional db.create_all() at app startup. This migration is now a
      no-op kept for migration-history continuity.
    """
    with app.app_context():
        logger.info("[MIGRATE] 010: Native tables created via startup db.create_all().")


def _migrate_011_seed_sla_config(app):
    """
    Migration 011:
    - Seed default SLA configuration in SLAInstanceConfig table.
    """
    with app.app_context():
        from models import SLAInstanceConfig
        
        defaults = {
            'Critical': 7,
            'High': 30,
            'Medium': 90,
            'Low': 180,
            'Info': 0
        }
        
        count = 0
        for severity, days in defaults.items():
            existing = db.session.query(SLAInstanceConfig).filter_by(severity=severity).first()
            if not existing:
                enabled = severity != 'Info'
                config = SLAInstanceConfig(severity=severity, days=days, enabled=enabled)
                db.session.add(config)
                count += 1
                
        if count > 0:
            db.session.commit()
            logger.info(f"[MIGRATE] 011: Seeded {count} SLA configuration records.")


def _migrate_012_migrate_risk_acceptances(app):
    """
    Migration 012:
    - Migrate data from DojoRiskAcceptance to NativeRiskAcceptance if available.
    """
    with app.app_context():
        logger.info("[MIGRATE] 012: Risk acceptance migration placeholder.")

def _migrate_013_create_parser_definitions(app):
    """
    Migration 013:
    - Create n_parser_definition table (already handled by db.create_all in 010).
    """
    with app.app_context():
        logger.info("[MIGRATE] 013: Parser definitions table created via 010.")

def _migrate_014_create_risk_acceptance_tables(app):
    """
    Migration 014:
    - Create risk acceptance tables (already handled by db.create_all in 010).
    """
    with app.app_context():
        logger.info("[MIGRATE] 014: Risk acceptance tables created via 010.")

def _migrate_015_seed_default_parsers(app):
    """
    Migration 015:
    - Seed default parsers if necessary.
    """
    with app.app_context():
        logger.info("[MIGRATE] 015: Seed default parsers placeholder.")

def _migrate_016_fix_native_sequences(app):
    """
    Migration 016:
    - Reset PostgreSQL sequences for all native tables to MAX(id).
      Sequences can drift when rows are inserted outside SQLAlchemy
      (e.g. pg_restore, manual SQL, or secops_dump.sql imports).
    """
    with app.app_context():
        engine = db.engines.get("native") or db.engine
        tables = [
            ("n_test",        "n_test_id_seq"),
            ("n_finding",     "n_finding_id_seq"),
            ("n_test_import", "n_test_import_id_seq"),
            ("n_product",     "n_product_id_seq"),
            ("n_project",     "n_project_id_seq"),
            ("n_environment", "n_environment_id_seq"),
            ("n_scan_tool",   "n_scan_tool_id_seq"),
            ("n_product_type","n_product_type_id_seq"),
            ("n_note",        "n_note_id_seq"),
            ("n_app_user",    "n_app_user_id_seq"),
        ]

        with engine.connect() as conn:
            for table, seq in tables:
                if try_statement(
                        conn,
                        f"SELECT setval('{seq}', GREATEST((SELECT COALESCE(MAX(id), 1) FROM {table}), 1))",
                        f"[MIGRATE] 016: Could not reset {seq}"):
                    logger.info(f"[MIGRATE] 016: Reset sequence {seq}.")
            conn.commit()
        logger.info("[MIGRATE] 016: Native sequence fix complete.")

def _migrate_017_add_risk_acceptance_gaps(app):
    """
    Migration 017:
    - Add 'reactivate_expired' and 'restart_sla_expired' columns to 'n_risk_acceptance'.
    """
    with app.app_context():
        import sqlalchemy as sa
        engine = db.engines.get("native") or db.engine
        inspector = sa.inspect(engine)
        
        columns = [c['name'] for c in inspector.get_columns('n_risk_acceptance')]
        
        with engine.connect() as conn:
            if 'reactivate_expired' not in columns:
                logger.info("[MIGRATE] 017: Adding 'reactivate_expired' to n_risk_acceptance")
                conn.execute(text("ALTER TABLE n_risk_acceptance ADD COLUMN reactivate_expired BOOLEAN DEFAULT TRUE NOT NULL"))

                conn.commit()
                
            if 'restart_sla_expired' not in columns:
                logger.info("[MIGRATE] 017: Adding 'restart_sla_expired' to n_risk_acceptance")
                conn.execute(text("ALTER TABLE n_risk_acceptance ADD COLUMN restart_sla_expired BOOLEAN DEFAULT FALSE NOT NULL"))

                conn.commit()
                
        logger.info("[MIGRATE] 017: Risk Acceptance gaps migration complete.")

def _migrate_018_add_false_positive_tables(app):
    with app.app_context():
        from sqlalchemy import text
        from models import db
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_false_positive (
                    id SERIAL PRIMARY KEY,
                    name VARCHAR(200) NOT NULL,
                    justification TEXT NOT NULL,
                    review_date DATE,
                    owner_id INTEGER REFERENCES n_app_user(id),
                    created_by_id INTEGER REFERENCES n_app_user(id),
                    created_at TIMESTAMP DEFAULT NOW()
                )
            """))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_false_positive_finding (
                    false_positive_id INTEGER REFERENCES n_false_positive(id) ON DELETE CASCADE,
                    finding_id        INTEGER REFERENCES n_finding(id) ON DELETE CASCADE,
                    PRIMARY KEY (false_positive_id, finding_id)
                )
            """))

            conn.commit()

def _migrate_019_add_ai_review_settings(app):
    with app.app_context():
        import sqlalchemy as sa
        from sqlalchemy import text
        from models import db
        engine = db.engines.get("native") or db.engine
        inspector = sa.inspect(engine)

        columns_prod_type = [c['name'] for c in inspector.get_columns('n_product_type')]
        columns_prod = [c['name'] for c in inspector.get_columns('n_product')]
        columns_proj = [c['name'] for c in inspector.get_columns('n_project')]

        with engine.connect() as conn:
            if 'ai_review_enabled' not in columns_prod_type:
                logger.info("[MIGRATE] 019: Adding 'ai_review_enabled' to n_product_type")
                conn.execute(text("ALTER TABLE n_product_type ADD COLUMN ai_review_enabled BOOLEAN DEFAULT NULL"))

                conn.commit()

            if 'ai_review_enabled' not in columns_prod:
                logger.info("[MIGRATE] 019: Adding 'ai_review_enabled' to n_product")
                conn.execute(text("ALTER TABLE n_product ADD COLUMN ai_review_enabled BOOLEAN DEFAULT NULL"))

                conn.commit()

            if 'ai_review_enabled' not in columns_proj:
                logger.info("[MIGRATE] 019: Adding 'ai_review_enabled' to n_project")
                conn.execute(text("ALTER TABLE n_project ADD COLUMN ai_review_enabled BOOLEAN DEFAULT NULL"))

                conn.commit()

        logger.info("[MIGRATE] 019: AI review settings columns added.")


def _migrate_020_add_ai_review_to_product_type(app):
    with app.app_context():
        import sqlalchemy as sa
        from sqlalchemy import text
        from models import db
        engine = db.engines.get("native") or db.engine
        inspector = sa.inspect(engine)
        columns = [c['name'] for c in inspector.get_columns('n_product_type')]
        if 'ai_review_enabled' not in columns:
            with engine.connect() as conn:
                logger.info("[MIGRATE] 020: Adding 'ai_review_enabled' to n_product_type")
                conn.execute(text("ALTER TABLE n_product_type ADD COLUMN ai_review_enabled BOOLEAN DEFAULT NULL"))

                conn.commit()
        logger.info("[MIGRATE] 020: n_product_type ai_review_enabled done.")
        

def _migrate_021_add_target_ids_to_auto_rules(app):
    with app.app_context():
        import sqlalchemy as sa
        from sqlalchemy import text
        from models import db
        inspector = sa.inspect(db.engine)
        columns = [c['name'] for c in inspector.get_columns('auto_risk_acceptance_rule')]

        if 'target_ids' not in columns:
            logger.info("[MIGRATE] 021: Adding 'target_ids' to auto_risk_acceptance_rule")
            with db.engine.connect() as conn:
                conn.execute(text("ALTER TABLE auto_risk_acceptance_rule ADD COLUMN target_ids VARCHAR(500)"))
                conn.commit()
        logger.info("[MIGRATE] 021: target_ids added successfully.")


def _migrate_022_backfill_scan_tool_id(app):
    """Backfill scan_tool_id for NativeTest rows that were synced from legacy system
    with NULL scan_tool_id due to ID mismatch between legacy tool type and NativeScanTool.
    Resolves by matching tool type name → NativeScanTool.name."""
    with app.app_context():
        if 'dojo' not in app.config.get('SQLALCHEMY_BINDS', {}):
            logger.warning("[MIGRATE] 022: legacy bind not configured, skipping backfill.")
            return

        from models import db
        from models.native import NativeTest, NativeScanTool
        try:
            from models.dojo import DojoTest, DojoTestType
        except ImportError:
            logger.warning("[MIGRATE] 022: Legacy models not available, skipping backfill.")
            return

        try:
            # Build legacy test_type_id → name map
            dojo_tool_map = {dtt.id: dtt.name for dtt in db.session.query(DojoTestType).all()}
        except Exception as e:
            logger.warning(f"[MIGRATE] 022: Legacy tables missing or DB error, skipping backfill: {e}")
            return

        native_tool_map = {t.name: t.id for t in db.session.query(NativeScanTool).all()}

        null_tests = db.session.query(NativeTest).filter(NativeTest.scan_tool_id.is_(None)).all()
        backfill_count = 0
        for nt in null_tests:
            dt = db.session.query(DojoTest).filter_by(id=nt.id).first()
            if not dt or not dt.test_type_id:
                continue
            tool_name = dojo_tool_map.get(dt.test_type_id)
            if not tool_name:
                continue
            native_tool_id = native_tool_map.get(tool_name)
            if not native_tool_id:
                # Create the NativeScanTool if it doesn't exist yet
                new_tool = NativeScanTool(name=tool_name)
                db.session.add(new_tool)
                db.session.flush()
                native_tool_map[tool_name] = new_tool.id
                native_tool_id = new_tool.id
            nt.scan_tool_id = native_tool_id
            if not nt.title:
                nt.title = tool_name
            backfill_count += 1

        db.session.commit()
        logger.info(f"[MIGRATE] 022: Backfilled scan_tool_id for {backfill_count} NativeTest records.")


def _migrate_023_backfill_finding_hash_codes(app):
    """Compute and store hash_code for findings that were synced from legacy system
    without going through the import service (so they have no hash_code).
    Uses the scan tool name to pick the right dedup fields, falling back to
    (title, severity) for unrecognised scan types."""
    with app.app_context():
        import hashlib
        from models import db
        from models.native import NativeFinding, NativeTest, NativeScanTool

        HASH_FIELDS_PER_SCAN_TYPE = {
            "Trivy Scan":            ["title", "severity"],
            "Snyk Scan":             ["title", "severity", "component_name"],
            "SARIF":                 ["title", "cwe", "file_path"],
            "ZAP Scan":              ["title", "cwe", "severity"],
            "Fortify Scan":          ["title", "severity", "file_path"],
            "Dependency Check Scan": ["component_name", "component_version", "cve"],
        }
        DEFAULT_FIELDS = ["title", "severity", "component_name"]

        def _hash(finding, fields):
            parts = []
            for field in fields:
                val = getattr(finding, field, None)
                parts.append(str(val).strip().lower() if val else "__null__")
            return hashlib.sha256("|".join(parts).encode()).hexdigest()

        null_findings = db.session.query(NativeFinding).filter(
            NativeFinding.hash_code.is_(None)
        ).all()

        count = 0
        batch_size = 500
        for i, f in enumerate(null_findings):
            scan_type = None
            if f.test and f.test.scan_tool:
                scan_type = f.test.scan_tool.name
            fields = HASH_FIELDS_PER_SCAN_TYPE.get(scan_type, DEFAULT_FIELDS)
            f.hash_code = _hash(f, fields)
            count += 1
            if count % batch_size == 0:
                db.session.flush()

        db.session.commit()
        msg = f"[MIGRATE] 023: Computed hash_code for {count} findings."
        logger.info(msg); print(msg)


def _migrate_024_add_prioritization_engine_tables(app):
    with app.app_context():
        import sqlalchemy as sa
        from sqlalchemy import text
        from models import db
        engine = db.engines.get("native") or db.engine
        
        with engine.connect() as conn:
            # Create tables
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_prioritization_engine (
                    id SERIAL PRIMARY KEY,
                    name VARCHAR(255) UNIQUE NOT NULL,
                    description TEXT,
                    is_default BOOLEAN DEFAULT FALSE NOT NULL,
                    weights JSONB,
                    risk_thresholds JSONB,
                    created_at TIMESTAMP DEFAULT NOW()
                )
            """))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_product_prioritization_engine (
                    product_id INTEGER PRIMARY KEY,
                    engine_id INTEGER REFERENCES n_prioritization_engine(id) ON DELETE CASCADE
                )
            """))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS sla_risk_config (
                    id SERIAL PRIMARY KEY,
                    engine_id INTEGER REFERENCES n_prioritization_engine(id) ON DELETE CASCADE,
                    risk_level VARCHAR(50) NOT NULL,
                    days INTEGER NOT NULL,
                    enabled BOOLEAN DEFAULT TRUE NOT NULL
                )
            """))

            # Add fields to existing tables safely
            inspector = sa.inspect(engine)
            
            # NativeProduct fields
            columns_prod = [c['name'] for c in inspector.get_columns('n_product')]
            prod_fields = {
                'criticality': 'VARCHAR(50) DEFAULT \'none\'',
                'user_records': 'INTEGER',
                'revenue': 'FLOAT',
                'external_audience': 'BOOLEAN DEFAULT FALSE',
                'internet_accessible': 'BOOLEAN DEFAULT FALSE',
                'grading_enabled': 'BOOLEAN DEFAULT TRUE'
            }
            
            for col, col_type in prod_fields.items():
                if col not in columns_prod:
                    conn.execute(text(f"ALTER TABLE n_product ADD COLUMN {col} {col_type}"))
                    
            # NativeFinding fields
            columns_find = [c['name'] for c in inspector.get_columns('n_finding')]
            find_fields = {
                'priority': 'INTEGER',
                'risk_level': 'VARCHAR(50)',
                'epss_score': 'FLOAT',
                'kev_listed': 'BOOLEAN DEFAULT FALSE',
                'impact': 'TEXT',
                'severity_justification': 'TEXT',
                'is_manual': 'BOOLEAN DEFAULT FALSE',
                'under_review': 'BOOLEAN DEFAULT FALSE'
            }
            
            for col, col_type in find_fields.items():
                if col not in columns_find:
                    conn.execute(text(f"ALTER TABLE n_finding ADD COLUMN {col} {col_type}"))
                    
            # Seed default prioritization engine
            conn.execute(text("""
                INSERT INTO n_prioritization_engine (name, description, is_default, weights, risk_thresholds)
                VALUES (
                    'Default', 
                    'Standard evaluation metrics prioritization scoring model', 
                    TRUE,
                    '{"severity": 35, "exploitability": 25, "criticality": 20, "user_records": 5, "revenue": 5, "external_audience": 5, "internet_accessible": 5}',
                    '{"urgent": 800, "needs_action": 500, "medium": 200}'
                )
                ON CONFLICT (name) DO NOTHING
            """))
            
            conn.commit()
        logger.info("[MIGRATE] 024: Prioritization Engine infrastructure setup successfully.")


def _migrate_025_seed_grading_settings(app):
    """Seed cap+penalty+threshold grading settings with defaults if not already set."""
    with app.app_context():
        from models import SystemSetting, db as default_db
        defaults = [
            ('GRADING_ENABLED',       'True',  'Enable Security Health Grade calculation (True/False)'),
            ('GRADE_CAP_CRITICAL',    '40',    'Max score when any Critical finding is present'),
            ('GRADE_CAP_HIGH',        '60',    'Max score when any High finding is present'),
            ('GRADE_CAP_MEDIUM',      '80',    'Max score when any Medium finding is present'),
            ('GRADE_CAP_LOW',         '95',    'Max score when any Low finding is present'),
            ('GRADE_PENALTY_CRITICAL','5',     'Points deducted per Critical finding'),
            ('GRADE_PENALTY_HIGH',    '3',     'Points deducted per High finding'),
            ('GRADE_PENALTY_MEDIUM',  '2',     'Points deducted per Medium finding'),
            ('GRADE_PENALTY_LOW',     '1',     'Points deducted per Low finding'),
            ('GRADE_PENALTY_BREACH',  '3',     'Additional points deducted per SLA breach'),
            ('GRADE_THRESHOLD_A',     '90',    'Minimum score for A grade'),
            ('GRADE_THRESHOLD_B',     '75',    'Minimum score for B grade'),
            ('GRADE_THRESHOLD_C',     '60',    'Minimum score for C grade'),
            ('GRADE_THRESHOLD_D',     '40',    'Minimum score for D grade'),
        ]
        for key, value, description in defaults:
            existing = SystemSetting.query.get(key)
            if not existing:
                default_db.session.add(SystemSetting(key=key, value=value, description=description))
        default_db.session.commit()
        logger.info("[MIGRATE] 025: Grading settings seeded.")


def _migrate_026_generalize_issue_link(app):
    """Generalize issue_link table to support multiple trackers; backfill existing rows to gitlab."""
    with app.app_context():
        import sqlalchemy as sa
        engine = db.engine
        inspector = sa.inspect(engine)

        with engine.connect() as conn:
            # --- issue_link ---
            il_cols = [c['name'] for c in inspector.get_columns('issue_link')]
            if 'tracker_type' not in il_cols:
                conn.execute(text("ALTER TABLE issue_link ADD COLUMN tracker_type VARCHAR(20) NOT NULL DEFAULT 'gitlab'"))

            if 'issue_number' not in il_cols:
                conn.execute(text("ALTER TABLE issue_link ADD COLUMN issue_number VARCHAR(50)"))
            if 'tracker_project_ref' not in il_cols:
                conn.execute(text("ALTER TABLE issue_link ADD COLUMN tracker_project_ref VARCHAR(500)"))
            if 'issue_url' not in il_cols:
                conn.execute(text("ALTER TABLE issue_link ADD COLUMN issue_url VARCHAR(511)"))

            # Backfill existing GitLab rows into generic columns
            conn.execute(text("""
                UPDATE issue_link
                SET tracker_type = 'gitlab',
                    issue_number = CAST(gitlab_issue_iid AS VARCHAR),
                    tracker_project_ref = CAST(gitlab_project_id AS VARCHAR),
                    issue_url = gitlab_issue_url
                WHERE issue_number IS NULL
            """))

            # --- project_mapping ---
            pm_cols = [c['name'] for c in inspector.get_columns('project_mapping')]
            if 'tracker_type' not in pm_cols:
                conn.execute(text("ALTER TABLE project_mapping ADD COLUMN tracker_type VARCHAR(20) NOT NULL DEFAULT 'gitlab'"))
            if 'project_ref' not in pm_cols:
                conn.execute(text("ALTER TABLE project_mapping ADD COLUMN project_ref VARCHAR(255)"))
                conn.execute(text("UPDATE project_mapping SET project_ref = gitlab_path WHERE project_ref IS NULL"))

            conn.commit()
        logger.info("[MIGRATE] 026: issue_link and project_mapping generalized for multi-tracker support.")


def _migrate_027_backfill_po_access(app):
    """Grant 'owner' access on their managed products to existing product_manager users."""
    with app.app_context():
        from models.native import NativeProject, NativeAppUser, NativeProjectMember
        from models.dashboard import User

        products = db.session.query(NativeProject).filter(NativeProject.product_manager_id != None).all()
        granted = 0
        for product in products:
            app_user = db.session.get(NativeAppUser, product.product_manager_id)
            if not app_user:
                continue
            # Resolve Keycloak subject via email match in dashboard_user table
            dashboard_user = db.session.query(User).filter_by(email=app_user.email).first()
            if not dashboard_user:
                continue
            keycloak_sub = dashboard_user.id
            existing = db.session.query(NativeProjectMember).filter_by(
                product_id=product.id, user_id=keycloak_sub
            ).first()
            if existing:
                # Upgrade to owner if currently lower
                levels = {'viewer': 1, 'developer': 2, 'maintainer': 3, 'owner': 4}
                if levels.get(existing.access_level, 0) < 4:
                    existing.access_level = 'owner'
                    granted += 1
            else:
                db.session.add(NativeProjectMember(
                    product_id=product.id,
                    user_id=keycloak_sub,
                    access_level='owner',
                    granted_by='migration_027',
                ))
                granted += 1
        db.session.commit()
        logger.info(f"[MIGRATE] 027: Backfilled owner access for {granted} product manager(s).")


def _migrate_028_add_project_prioritization_engine(app):
    """
    Migration 028 (DB-02: no longer creates anything).

    It used to create `n_project_prioritization_engine`. No model or code ever read or wrote that table (project-level
    engine assignments live in `n_product_prioritization_engine`), and migration 225 drops it, so a new database no
    longer builds it first. A database that already has it keeps it until 225 runs.
    """
    logger.info("[MIGRATE] 028: nothing to create (n_project_prioritization_engine was dropped by DB-02, migration 225).")


def _migrate_029_add_security_risk_context(app):
    """Add data_classification, compliance_scope, has_auth to n_product."""
    with app.app_context():
        import sqlalchemy as sa
        engine = db.engines.get('native') or db.engine
        inspector = sa.inspect(engine)
        cols = [c['name'] for c in inspector.get_columns('n_product')]

        with engine.connect() as conn:
            if 'data_classification' not in cols:
                conn.execute(text("ALTER TABLE n_product ADD COLUMN data_classification VARCHAR(50) DEFAULT 'internal'"))
            if 'compliance_scope' not in cols:
                conn.execute(text("ALTER TABLE n_product ADD COLUMN compliance_scope JSONB DEFAULT '[]'"))

            if 'has_auth' not in cols:
                conn.execute(text("ALTER TABLE n_product ADD COLUMN has_auth BOOLEAN NOT NULL DEFAULT FALSE"))

            conn.commit()
        logger.info("[MIGRATE] 029: Added data_classification, compliance_scope, has_auth to n_product.")


def _migrate_030_add_product_type_prioritization_engine(app):
    """
    Migration 030:
    - Create table 'n_product_type_prioritization_engine' for product-level assignments.
    """
    with app.app_context():
        from models import db
        
        engine = db.engines.get('native') or db.engine
        from sqlalchemy import inspect, text
        inspector = inspect(engine)
        
        if 'n_product_type_prioritization_engine' not in inspector.get_table_names():
            with engine.connect() as conn:
                conn.execute(text("""
                    CREATE TABLE n_product_type_prioritization_engine (
                        product_type_id INTEGER NOT NULL,
                        engine_id INTEGER NOT NULL,
                        PRIMARY KEY (product_type_id),
                        FOREIGN KEY(engine_id) REFERENCES n_prioritization_engine(id) ON DELETE CASCADE
                    )
                """))
                conn.commit()
            logger.info("[MIGRATE] 030: Created 'n_product_type_prioritization_engine' table.")
        else:
            logger.info("[MIGRATE] 030: Table 'n_product_type_prioritization_engine' already exists.")

def _migrate_031_priority_backfill_job(app):
    """
    Migration 031:
    - Calculate priority and risk_level for existing findings with NULL priority.
    """
    from models import db
    from models.native import NativeFinding, NativeProject
    from services.priority_service import PriorityService

    with app.app_context():
        priority_service = PriorityService(db.session)
        
        # Fetch findings with NULL priority
        findings = db.session.query(NativeFinding).filter(NativeFinding.priority.is_(None)).all()
        
        if not findings:
            logger.info("[MIGRATE] 031: No findings with NULL priority to backfill.")
            return

        logger.info(f"[MIGRATE] 031: Backfilling priority for {len(findings)} findings...")
        
        # Cache for engine and product to speed up lookup
        product_cache = {}
        engine_cache = {}
        
        count = 0
        batch_size = 500
        for finding in findings:
            # Finding -> Test -> Environment -> Engagement -> Project
            test = finding.test
            if not test:
                continue
            env = test.environment
            if not env:
                continue
            project = env.project
            if not project:
                continue
                
            product_id = project.product_id
            if product_id not in product_cache:
                product_cache[product_id] = db.session.get(NativeProject, product_id)
                engine_cache[product_id] = priority_service.get_engine_for_product(product_id)
                
            product = product_cache.get(product_id)
            engine = engine_cache.get(product_id)
            
            if not product or not engine:
                continue
                
            try:
                priority = priority_service.compute_priority(finding, product, engine)
                risk = priority_service.compute_risk_level(priority, engine)
                
                finding.priority = priority
                finding.risk_level = risk
                count += 1
                
                if count % batch_size == 0:
                    db.session.flush()
            except Exception as e:
                logger.warning(f"[MIGRATE] 031: Failed to compute priority for finding {finding.id}: {e}")
                
        db.session.commit()
        msg = f"[MIGRATE] 031: Computed priority for {count} findings."
        logger.info(msg); print(msg)


def _migrate_032_rename_ai_verdicts(app):
    """
    Migration 032:
    - Rename legacy AIReview verdicts: 'agree' → 'confirmed', 'disagree' → 'flagged'.
    """
    with app.app_context():
        try:
            db.session.execute(text(
                "UPDATE ai_review SET verdict = 'confirmed' WHERE verdict = 'agree'"
            ))
            db.session.execute(text(
                "UPDATE ai_review SET verdict = 'flagged' WHERE verdict = 'disagree'"
            ))
            db.session.commit()
            msg = "[MIGRATE] 032: Renamed ai_review verdicts agree→confirmed, disagree→flagged."
            logger.info(msg); print(msg)
        except Exception as e:
            db.session.rollback()
            logger.warning(f"[MIGRATE] 032: Could not rename verdicts: {e}")


def _migrate_034_add_risk_acceptance_approval_fields(app):
    """
    Migration 034:
    - Add status/approved_by_id/approved_at/rejection_reason to n_risk_acceptance
      for the approval/dual-control workflow.
    - Backfill: every pre-existing row (created before this feature existed) is
      already a live, in-effect risk acceptance — mark it 'approved' rather than
      letting it default to 'pending' and incorrectly surface in the new pending
      approval queue.
    """
    with app.app_context():
        import sqlalchemy as sa
        engine = db.engines.get('native') or db.engine
        inspector = sa.inspect(engine)
        columns = [c['name'] for c in inspector.get_columns('n_risk_acceptance')]

        with engine.connect() as conn:
            status_added = 'status' not in columns
            if status_added:
                default_str = "VARCHAR(20) DEFAULT 'pending' NOT NULL"
                conn.execute(text(f"ALTER TABLE n_risk_acceptance ADD COLUMN status {default_str}"))
            if 'approved_by_id' not in columns:
                conn.execute(text("ALTER TABLE n_risk_acceptance ADD COLUMN approved_by_id INTEGER"))
            if 'approved_at' not in columns:
                ts_type = "TIMESTAMP"
                conn.execute(text(f"ALTER TABLE n_risk_acceptance ADD COLUMN approved_at {ts_type}"))
            if 'rejection_reason' not in columns:
                conn.execute(text("ALTER TABLE n_risk_acceptance ADD COLUMN rejection_reason TEXT"))

            # Only rows that predate the status column are already-effective acceptances.
            # A re-run must leave current pending requests untouched.
            if status_added:
                conn.execute(text(
                    "UPDATE n_risk_acceptance SET status = 'approved', approved_at = created_at "
                    "WHERE status IS NULL OR status = 'pending'"
                ))
            conn.commit()
        logger.info("[MIGRATE] 034: Added RA approval fields and backfilled existing rows to 'approved'.")


def _migrate_035_add_risk_approval_config_table(app):
    """
    Migration 035:
    - Create n_risk_approval_config: per-product override of the minimum access
      level required to approve a Risk Acceptance request. Absence of a row for
      a product means the default ('maintainer') applies.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine

        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_risk_approval_config (
                    id SERIAL PRIMARY KEY,
                    product_id INTEGER UNIQUE NOT NULL REFERENCES n_product(id),
                    min_approver_level VARCHAR(20) DEFAULT 'maintainer' NOT NULL,
                    updated_at TIMESTAMP DEFAULT NOW()
                )
            """))

            conn.commit()
        logger.info("[MIGRATE] 035: Created n_risk_approval_config table.")


def _migrate_036_add_auto_rule_creator_fields(app):
    """
    Migration 036:
    - Add created_by_id/created_by_name/created_by_email to auto_risk_acceptance_rule
      (default bind — this table lives in the dashboard DB, not native) for
      traceability now that rule creation is access-gated.
    """
    with app.app_context():
        import sqlalchemy as sa
        inspector = sa.inspect(db.engine)
        columns = [c['name'] for c in inspector.get_columns('auto_risk_acceptance_rule')]

        with db.engine.connect() as conn:
            if 'created_by_id' not in columns:
                conn.execute(text("ALTER TABLE auto_risk_acceptance_rule ADD COLUMN created_by_id VARCHAR(100)"))
            if 'created_by_name' not in columns:
                conn.execute(text("ALTER TABLE auto_risk_acceptance_rule ADD COLUMN created_by_name VARCHAR(255)"))
            if 'created_by_email' not in columns:
                conn.execute(text("ALTER TABLE auto_risk_acceptance_rule ADD COLUMN created_by_email VARCHAR(255)"))
            conn.commit()
        logger.info("[MIGRATE] 036: Added creator traceability fields to auto_risk_acceptance_rule.")


def _migrate_033_fix_dashboard_sequences(app):
    """
    Migration 033:
    - Reset PostgreSQL sequences for legacy dashboard.py tables to MAX(id).
      Same drift as migration 016, but for the pre-native tables: they can
      end up behind the actual max id when seeded from a pg_restore/raw SQL
      dump (e.g. secops_dump.sql) instead of via SQLAlchemy inserts, causing
      UniqueViolation on the next ORM insert (observed on product_snapshot).
    """
    with app.app_context():
        engine = db.engine
        tables = [
            ("sync_snapshot",            "sync_snapshot_id_seq"),
            ("product_snapshot",         "product_snapshot_id_seq"),
            ("finding_classification",   "finding_classification_id_seq"),
            ("project_mapping",          "project_mapping_id_seq"),
            ("stale_notification",       "stale_notification_id_seq"),
            ("issue_link",               "issue_link_id_seq"),
            ("scan_notification",        "scan_notification_id_seq"),
            ("audit_log",                "audit_log_id_seq"),
            ("ai_review",                "ai_review_id_seq"),
            ("auto_risk_acceptance_rule","auto_risk_acceptance_rule_id_seq"),
            ("migration_history",        "migration_history_id_seq"),
        ]

        with engine.connect() as conn:
            for table, seq in tables:
                if try_statement(
                        conn,
                        f"SELECT setval('{seq}', GREATEST((SELECT COALESCE(MAX(id), 1) FROM {table}), 1))",
                        f"[MIGRATE] 033: Could not reset {seq}"):
                    logger.info(f"[MIGRATE] 033: Reset sequence {seq}.")
            conn.commit()
        logger.info("[MIGRATE] 033: Dashboard sequence fix complete.")


def _migrate_037_create_vuln_intel_tables(app):
    """
    Migration 037:
    - Create n_vuln_intel (CVE -> EPSS score / KEV status lookup) and
      n_vuln_intel_ingest_log, for the pluggable EPSS/KEV enrichment layer.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine

        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_vuln_intel (
                    cve VARCHAR(50) PRIMARY KEY,
                    epss_score FLOAT,
                    kev_listed BOOLEAN DEFAULT FALSE NOT NULL,
                    kev_date_added DATE,
                    updated_at TIMESTAMP DEFAULT NOW()
                )
            """))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_vuln_intel_ingest_log (
                    id SERIAL PRIMARY KEY,
                    source VARCHAR(20) NOT NULL,
                    mode VARCHAR(20) NOT NULL,
                    uploaded_by_id INTEGER REFERENCES n_app_user(id),
                    record_count INTEGER DEFAULT 0 NOT NULL,
                    created_at TIMESTAMP DEFAULT NOW()
                )
            """))

            conn.commit()
        logger.info("[MIGRATE] 037: Created n_vuln_intel and n_vuln_intel_ingest_log tables.")


def _migrate_038_add_auto_rule_risk_guardrail(app):
    """
    Migration 038:
    - Add max_risk_level to auto_risk_acceptance_rule (default bind).
    """
    with app.app_context():
        import sqlalchemy as sa
        inspector = sa.inspect(db.engine)
        columns = [c['name'] for c in inspector.get_columns('auto_risk_acceptance_rule')]

        if 'max_risk_level' not in columns:
            with db.engine.connect() as conn:
                conn.execute(text("ALTER TABLE auto_risk_acceptance_rule ADD COLUMN max_risk_level VARCHAR(20)"))
                conn.commit()
        logger.info("[MIGRATE] 038: Added max_risk_level to auto_risk_acceptance_rule.")


def _migrate_039_seed_vuln_intel_settings(app):
    """
    Migration 039:
    - Seed default EPSS/KEV enrichment settings. Auto-fetch defaults OFF —
      this is opt-in so air-gapped deployments see zero behavior change
      unless an admin explicitly enables it or uses the manual upload page.
    """
    with app.app_context():
        from models import SystemSetting, db as default_db
        defaults = [
            ('VULN_INTEL_AUTO_FETCH_ENABLED', 'false', 'Automatically download EPSS/KEV data daily (requires outbound internet access)'),
            # The address FIRST documents today (kept equal to the registry default, tests/test_set_02_group_b.py).
            # This seeded epss.cyentia.com until 2026-09-30; an installation that already ran this migration keeps
            # the row it holds, so its stored address does not change with this edit.
            ('VULN_INTEL_EPSS_URL', 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz', 'EPSS bulk score file URL'),
            ('VULN_INTEL_KEV_URL', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 'CISA KEV catalog URL'),
        ]
        for key, value, description in defaults:
            existing = SystemSetting.query.get(key)
            if not existing:
                default_db.session.add(SystemSetting(key=key, value=value, description=description))
        default_db.session.commit()
        logger.info("[MIGRATE] 039: Seeded VULN_INTEL_* settings.")


def _migrate_040_add_performance_indexes(app):
    """
    Migration 040:
    - Add database performance indexes for query acceleration (n_finding, n_test, n_environment, n_project).
    """
    with app.app_context():
        from models import db
        indexes = [
            ("idx_project_product_id", "n_project", ["product_id"]),
            ("idx_environment_project_id", "n_environment", ["project_id"]),
            ("idx_test_environment_id", "n_test", ["environment_id"]),
            ("idx_test_import_test_id", "n_test_import", ["test_id"]),
            ("idx_finding_test_id", "n_finding", ["test_id"]),
            ("idx_finding_sla_exp", "n_finding", ["sla_expiration_date"]),
            ("idx_finding_severity", "n_finding", ["severity"]),
            ("idx_finding_date", "n_finding", ["date"]),
            ("idx_finding_robust_status", "n_finding", ["test_id", "active", "false_p", "duplicate", "risk_accepted"]),
        ]
        
        for index_name, table_name, columns in indexes:
            cols_str = ", ".join(columns)
            try_statement(
                db.session,
                f"CREATE INDEX IF NOT EXISTS {index_name} ON {table_name} ({cols_str})",
                f"Index creation ({index_name})")
        
        db.session.commit()
        logger.info("[MIGRATE] 040: Created database performance indexes.")


def _migrate_041_add_chat_notification_channels(app):
    """
    Migration 041:
    - Add slack_webhook_url, teams_webhook_url, channels_enabled to n_notification_config.

    OSS-01 G12: the catalogue is read first (`pg_attribute` through `to_regclass`, following `search_path` like the
    ALTER) and only a missing column is added. On an empty database `create_all()` has just built the table from the
    model with all three, and each ALTER used to fail there: three "column add skipped or failed" warnings and three
    PostgreSQL errors on a healthy first start. A column that is missing is still added through `try_statement`, so a
    real failure warns as before; a failed catalogue read raises and the runner does not record the migration.
    """
    with app.app_context():
        from models import db
        cols = [
            ("slack_webhook_url", "VARCHAR(500)"),
            ("teams_webhook_url", "VARCHAR(500)"),
            ("channels_enabled", "BOOLEAN DEFAULT FALSE"),
        ]
        present = {row[0] for row in db.session.execute(text(
            "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_notification_config') "
            "AND attnum > 0 AND NOT attisdropped")).all()}
        for col_name, col_type in cols:
            if col_name in present:
                logger.info(f"[MIGRATE] 041: n_notification_config.{col_name} already exists.")
                continue
            try_statement(
                db.session,
                f"ALTER TABLE n_notification_config ADD COLUMN {col_name} {col_type}",
                f"Migration 041 column add ({col_name})")
        db.session.commit()
        logger.info("[MIGRATE] 041: Added Slack/Teams webhook columns to n_notification_config.")


def _migrate_042_add_product_snapshot_sla_breaches(app):
    """
    Migration 042:
    - Add sla_breaches column to product_snapshot table.
    """
    with app.app_context():
        from models import db
        inspector = inspect(db.engine)
        columns = [c['name'] for c in inspector.get_columns('product_snapshot')]
        if 'sla_breaches' not in columns:
            try:
                db.session.execute(text("ALTER TABLE product_snapshot ADD COLUMN sla_breaches INTEGER"))
                db.session.commit()
                logger.info("[MIGRATE] 042: Added sla_breaches column to product_snapshot table.")
            except Exception as e:
                db.session.rollback()
                logger.warning(f"Migration 042 failed to add column: {e}")


def _migrate_043_backfill_null_finding_priorities(app):
    """
    Migration 043:
    - Backfill priority and risk_level for any NativeFinding where priority is NULL.
    """
    with app.app_context():
        from models import db
        from services.priority_service import backfill_all_null_priorities
        count = backfill_all_null_priorities(db.session)
        logger.info(f"[MIGRATE] 043: Backfilled priority and risk_level for {count} finding(s).")


def _migrate_044_make_legacy_gitlab_columns_nullable(app):
    """
    Migration 044:
    - Drop NOT NULL constraints on legacy gitlab_project_id and gitlab_issue_iid columns in issue_link table.
    """
    with app.app_context():
        from models import db
        engine = db.engine
        try:
            db.session.execute(text("ALTER TABLE issue_link ALTER COLUMN gitlab_project_id DROP NOT NULL"))
            db.session.execute(text("ALTER TABLE issue_link ALTER COLUMN gitlab_issue_iid DROP NOT NULL"))
            db.session.commit()
            logger.info("[MIGRATE] 044: Made gitlab_project_id and gitlab_issue_iid nullable in issue_link table.")
        except Exception as e:
            db.session.rollback()
            logger.warning(f"Migration 044 column alter failed: {e}")

def _migrate_045_add_snapshot_performance_indexes(app):
    """
    Migration 045:
    - Add missing indexes on sync_snapshot/product_snapshot. Confirmed in
      production: with none besides the primary key, get_all_product_trends()
      (called on every products-page cache miss) took 6-9s scanning/sorting
      millions of rows. CONCURRENTLY so this never blocks the snapshot job
      (writes every 15min) or reads on these actively-used tables — it just
      can't run inside a transaction block, hence the raw autocommit
      connection instead of the usual db.session.execute()+commit().

    MIG-03: the connection comes from `_bounded_autocommit()` (the MIG-01 lock bound), and no failure is swallowed
    any more: a lock timeout or deadlock reaches the runner, which retries it (MIG-01/MIG-02), and any other error
    fails the migration, which stays unrecorded and runs again on the next boot. Re-run safe like 190: a valid index
    is skipped, and an INVALID leftover of an interrupted build is dropped and built again (`IF NOT EXISTS` alone
    would take it for done).
    """
    with app.app_context():
        indexes = [
            ("idx_sync_snapshot_timestamp", "sync_snapshot", ["timestamp"]),
            ("idx_product_snapshot_snapshot_id", "product_snapshot", ["snapshot_id"]),
            ("idx_product_snapshot_product_id", "product_snapshot", ["product_id"]),
        ]
        with _bounded_autocommit() as conn:
            for index_name, table_name, columns in indexes:
                cols_str = ", ".join(columns)
                valid = conn.execute(text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                                     {'name': index_name}).scalar()
                if valid is False:
                    logger.warning(f'[MIGRATE] 045: {index_name} exists but is INVALID (an interrupted build); '
                                   f'rebuilding.')
                    conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {index_name}'))
                if valid is not True:
                    conn.execute(text(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {index_name} ON {table_name} ({cols_str})"))
        logger.info("[MIGRATE] 045: Created snapshot table performance indexes.")


def _migrate_046_backfill_dependency_check_components(app):
    """
    Migration 046:
    - DependencyCheckParser used to dump OWASP Dependency-Check's raw
      fileName straight into component_name and never set component_version
      at all — fileName's format isn't consistent across DC's own analyzers
      ("hono" bare vs "reportlab:4.5.1" combined), so existing findings are a
      mix of correctly-split and "name:version" jammed into component_name
      with component_version empty. Split the jammed ones now the parser
      itself is fixed to prefer the report's own PURL identifier — this also
      matters for reimport dedup (dedup_service matches on
      component_name+component_version+cve), so a stale jammed value would
      permanently mismatch every future reimport of the same dependency.
    """
    with app.app_context():
        from models import db
        from models.native import NativeFinding, NativeTest, NativeScanTool

        batch_size = 2000
        total_fixed = 0

        while True:
            rows = (
                db.session.query(NativeFinding)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
                .filter(
                    NativeScanTool.name == 'Dependency Check Scan',
                    db.or_(NativeFinding.component_version.is_(None), NativeFinding.component_version == ''),
                    NativeFinding.component_name.like('%:%'),
                )
                .order_by(NativeFinding.id.asc())
                .limit(batch_size)
                .all()
            )
            if not rows:
                break

            for f in rows:
                name, _, version = (f.component_name or '').rpartition(':')
                if name and version:
                    f.component_name = name
                    f.component_version = version
                    total_fixed += 1
                else:
                    # Shouldn't happen given the LIKE filter, but avoid an
                    # infinite loop if a row can't actually be split.
                    f.component_version = f.component_version or ' '

            db.session.commit()
            if len(rows) < batch_size:
                break

        # The ' ' placeholder above (for the defensive branch) should never
        # actually be needed, but clear it back out if it was.
        db.session.query(NativeFinding).filter(NativeFinding.component_version == ' ').update(
            {NativeFinding.component_version: ''}, synchronize_session=False
        )
        db.session.commit()

        logger.info(f"[MIGRATE] 046: Split component_name/component_version for {total_fixed} Dependency Check finding(s).")



def _migrate_064_backfill_owasp_dc_mitigation_from_description(app):
    """
    Migration 064:
    - extract_mitigation_from_description() gained two patterns it had been
      missing: the fix statement with the VERSIONS as its subject ("Versions
      4.1.135.Final and 4.2.15.Final patch the issue.") and "Prior to versions
      X and Y". GHSA text passed through by Dependency-Check uses both
      constantly, and neither matched — the existing fix pattern required the
      verb to be followed by "in", and the fallback only knew the word
      "before". Confirmed live on netty findings #164870/#164871/#164918, all
      imported with a blank mitigation while their own description named the
      patched versions twice.
    - The parser only runs at import, so findings already in the database keep
      their blank mitigation until re-imported. Fill them in now: on the
      restored production dump this recovers 332 findings, 270 of them the
      same netty advisory.
    - Strictly additive. Only rows whose mitigation is NULL or blank are
      touched, so a human-written or previously-extracted mitigation is never
      overwritten, and re-running the migration is a no-op.
    """
    with app.app_context():
        from models import db
        from models.native import NativeFinding, NativeTest, NativeScanTool
        from services.parsers.owasp_dep_check import extract_mitigation_from_description

        batch_size = 2000
        last_id = 0
        total_filled = 0
        total_scanned = 0

        while True:
            rows = (
                db.session.query(NativeFinding)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
                .filter(
                    NativeScanTool.name == 'Dependency Check Scan',
                    db.or_(NativeFinding.mitigation.is_(None), NativeFinding.mitigation == ''),
                    NativeFinding.description.isnot(None),
                    NativeFinding.id > last_id,
                )
                .order_by(NativeFinding.id.asc())
                .limit(batch_size)
                .all()
            )
            if not rows:
                break

            # Paginate on id rather than a plain LIMIT: rows that yield no
            # mitigation stay blank and would be re-selected forever.
            last_id = rows[-1].id
            total_scanned += len(rows)

            for f in rows:
                extracted = extract_mitigation_from_description(f.description)
                if extracted:
                    f.mitigation = extracted
                    total_filled += 1

            db.session.commit()

        logger.info(
            f"[MIGRATE] 064: Backfilled mitigation on {total_filled} of "
            f"{total_scanned} blank Dependency Check finding(s)."
        )


def _migrate_047_fix_broken_engine_weights_and_reweight_internet_accessible(app):
    """
    Migration 047:
    - Business decision: internet_accessible now weighs far more heavily in
      the priority score (2% -> 15%) than before, because for this
      business's banking/government client base an internet-facing
      vulnerability is categorically more dangerous than the same
      vulnerability on an internal-only system. severity/criticality/
      compliance/environment were reduced proportionally to make room;
      exploitability/data_classification/has_auth/external_audience are
      unchanged. See services/priority_service.py DEFAULT_WEIGHTS.
    - Data-integrity fix: one NativePrioritizationEngine row was saved with
      weights summing to 120% instead of 100%
      ({severity:35, exploitability:25, criticality:20, data_classification:10,
      compliance:10, environment:5, has_auth:5, external_audience:5,
      internet_accessible:5}) — every save-path's sum-must-equal-100
      validation (routes/config.py) should have blocked this, so this row
      predates that validation or was written outside the UI. Reset ONLY
      engines matching this exact broken signature to the new weight
      distribution — deliberately-customized engines with a different
      (even if also non-100) weight configuration are left untouched.
    - Retroactively recompute priority/risk_level for every finding under
      every product each fixed engine affects, mirroring the "which
      products does this engine affect" logic in
      routes/config.py::edit_prioritization_engine() (direct product
      assignment via NativeProductPrioritizationEngine, product-type
      assignment via NativeProductTypePrioritizationEngine, and — if the
      engine is the global default — every product), so stored scores
      don't go stale. Calls recompute_findings_for_product() directly and
      synchronously (migrations run once at startup under an advisory
      lock — no need for the async/background-thread trigger helpers used
      by request-time route handlers).
    - No-ops cleanly if no engine has the broken signature (e.g. a fresh DB
      that never had the bug).
    """
    with app.app_context():
        from models import db
        from models.native import (
            NativePrioritizationEngine, NativeProject,
            NativeProjectPrioritizationEngine, NativeProductPrioritizationEngine,
        )
        from services.priority_service import recompute_findings_for_product

        BROKEN_WEIGHTS = {
            'severity': 35, 'exploitability': 25, 'criticality': 20,
            'data_classification': 10, 'compliance': 10, 'environment': 5,
            'has_auth': 5, 'external_audience': 5, 'internet_accessible': 5,
        }
        NEW_WEIGHTS = {
            'severity': 25, 'exploitability': 20, 'criticality': 12,
            'data_classification': 10, 'compliance': 8, 'environment': 2,
            'has_auth': 5, 'external_audience': 3, 'internet_accessible': 15,
        }

        engines = db.session.query(NativePrioritizationEngine).all()
        broken_engines = [e for e in engines if e.weights == BROKEN_WEIGHTS]

        if not broken_engines:
            logger.info("[MIGRATE] 047: No prioritization engine with the broken 120%-summing weight signature found; nothing to do.")
            return

        affected_product_ids = set()
        for engine in broken_engines:
            engine.weights = dict(NEW_WEIGHTS)

            direct_product_ids = [
                p.product_id for p in
                db.session.query(NativeProjectPrioritizationEngine).filter_by(engine_id=engine.id).all()
            ]
            affected_product_ids.update(direct_product_ids)

            product_type_ids = [
                p.product_type_id for p in
                db.session.query(NativeProductPrioritizationEngine).filter_by(engine_id=engine.id).all()
            ]
            if product_type_ids:
                affected_product_ids.update(
                    p.id for p in db.session.query(NativeProject)
                    .filter(NativeProject.prod_type_id.in_(product_type_ids)).all()
                )

            if engine.is_default:
                affected_product_ids.update(p.id for p in db.session.query(NativeProject.id).all())

        db.session.commit()

        for product_id in affected_product_ids:
            try:
                recompute_findings_for_product(product_id, session=db.session)
            except Exception:
                logger.exception(f"[MIGRATE] 047: Failed to recompute priority for product #{product_id}.")
                db.session.rollback()

        logger.info(
            f"[MIGRATE] 047: Fixed {len(broken_engines)} prioritization engine(s) with the broken weight "
            f"signature and recomputed priority for {len(affected_product_ids)} affected product(s)."
        )



def _migrate_048_add_kev_due_date_and_ransomware_use(app):
    """
    Migration 048:
    - Add kev_due_date / kev_ransomware_use to n_vuln_intel. CISA's KEV feed
      has always included dueDate (the federal remediation deadline) and
      knownRansomwareCampaignUse, but ingest_kev_file() only ever parsed
      cveID/dateAdded — both fields were silently discarded. See
      services/vuln_intel_service.py.
    """
    with app.app_context():
        from models import db
        engine = db.engines.get('native') or db.engine
        inspector = inspect(engine)

        columns = [c['name'] for c in inspector.get_columns('n_vuln_intel')]

        with engine.connect() as conn:
            if 'kev_due_date' not in columns:
                col_type = 'DATE'
                conn.execute(text(f"ALTER TABLE n_vuln_intel ADD COLUMN kev_due_date {col_type}"))
            if 'kev_ransomware_use' not in columns:
                col_type = 'VARCHAR(20)'
                conn.execute(text(f"ALTER TABLE n_vuln_intel ADD COLUMN kev_ransomware_use {col_type}"))
            conn.commit()

        logger.info("[MIGRATE] 048: Added kev_due_date and kev_ransomware_use to n_vuln_intel.")


def _migrate_065_add_product_out_of_development(app):
    """
    Migration 065:
    - Add out_of_development to n_product. A project that is no longer being
      developed keeps its page, cards and findings, but stops counting towards
      org-wide metrics, scores, rankings, the weekly report and the alert
      emails. DEFAULT FALSE backfills existing rows in the same statement, so
      the model's nullable=False stays honest without a separate UPDATE.
    """
    with app.app_context():
        from models import db
        engine = db.engines.get('native') or db.engine
        inspector = inspect(engine)

        columns = [c['name'] for c in inspector.get_columns('n_product')]

        with engine.connect() as conn:
            if 'out_of_development' not in columns:
                col_type = 'BOOLEAN DEFAULT FALSE'
                conn.execute(text(f"ALTER TABLE n_product ADD COLUMN out_of_development {col_type}"))
            conn.commit()

        logger.info("[MIGRATE] 065: Added out_of_development to n_product.")


# Canonical set of weight keys the current formula actually reads
# (compute_priority_breakdown()'s raw_components). An engine whose stored
# `weights` dict is missing any of these predates the current 9-factor
# scheme entirely (e.g. migration 024's original seeded "Default" engine,
# which used now-dead 'user_records'/'revenue' keys from an older,
# never-shipped scoring model) — DEFAULT_WEIGHTS quietly fills the gaps at
# score time via {**DEFAULT_WEIGHTS, **(engine.weights or {})}, which means
# such an engine's own stale values for keys it DOES have (like
# internet_accessible) permanently shadow any future DEFAULT_WEIGHTS change,
# as confirmed live: the today's internet_accessible re-weighting (2 -> 15)
# never took effect for any product falling back to this engine, because it
# explicitly still had internet_accessible: 5 in its own stored dict.
_CANONICAL_WEIGHT_KEYS = {
    'severity', 'exploitability', 'criticality', 'data_classification',
    'compliance', 'environment', 'has_auth', 'external_audience', 'internet_accessible',
}

_OLD_DEFAULT_RISK_THRESHOLDS = {'urgent': 800, 'needs_action': 500, 'medium': 200}


def _migrate_049_normalize_priority_scale_and_fix_legacy_engines(app):
    """
    Migration 049:
    - Rescale the priority formula's severity component from 0-1000 to
      0-100 (matching every other factor) and the final total from a
      fictional 0-1150 ceiling to a genuinely-reachable 0-1000. Under the
      old scheme, the real achievable maximum was 9*severity_weight+100
      (~325-415 under this deployment's actual weight configs) while
      risk_thresholds were calibrated against 1150 -- 'needs_action' (500)
      needed a severity weight >=44%, 'urgent' (800) needed >=78%, both
      impossible under any weight set that also gives real weight to the
      other 8 factors. In practice this meant normal scoring (outside
      today's new KEV override) could only ever produce 'low' or 'medium'.
      See services/priority_service.py's compute_priority_breakdown() for
      the corrected formula.
    - Reset risk_thresholds to the new, genuinely-calibrated defaults
      (700/450/200) for any engine whose thresholds are unset or still
      exactly match the old broken default (800/500/200) -- a real custom
      threshold (anything else) is left alone, since we can't safely guess
      what an admin intended, but is logged so it can be reviewed manually
      now that the scale it's measured against has changed.
    - Replace the weights of any engine whose stored `weights` dict is
      missing one or more of the current 9 canonical factor keys (a legacy,
      pre-current-scheme engine) with the correct, complete weight
      distribution -- partial dicts silently inherit DEFAULT_WEIGHTS for
      the keys they're missing, which is how the internet_accessible
      re-weight silently failed to apply to this deployment's actual
      default engine (see _CANONICAL_WEIGHT_KEYS comment above).
    - Retroactively recomputes priority/risk_level for every finding across
      every product -- unlike migration 047 (scoped to one specific broken
      engine), this changes the scoring SCALE itself, so every finding's
      stored value is stale regardless of which engine produced it.
    """
    with app.app_context():
        from models import db
        from models.native import NativePrioritizationEngine, NativeProject
        from services.priority_service import DEFAULT_WEIGHTS, DEFAULT_RISK_THRESHOLDS, recompute_findings_for_product

        engines = db.session.query(NativePrioritizationEngine).all()

        thresholds_reset = 0
        weights_fixed = 0
        for engine in engines:
            if not engine.risk_thresholds or engine.risk_thresholds == _OLD_DEFAULT_RISK_THRESHOLDS:
                engine.risk_thresholds = dict(DEFAULT_RISK_THRESHOLDS)
                thresholds_reset += 1
            else:
                logger.warning(
                    f"[MIGRATE] 049: Engine #{engine.id} ({engine.name}) has custom risk_thresholds "
                    f"{engine.risk_thresholds} calibrated against the old 0-1150 scale -- left as-is, "
                    f"review manually against the new 0-1000 scale."
                )

            weight_keys = set((engine.weights or {}).keys())
            if not _CANONICAL_WEIGHT_KEYS.issubset(weight_keys):
                logger.info(
                    f"[MIGRATE] 049: Engine #{engine.id} ({engine.name}) weights {engine.weights} "
                    f"missing canonical key(s) {_CANONICAL_WEIGHT_KEYS - weight_keys} -- replacing with "
                    f"the current default distribution."
                )
                engine.weights = dict(DEFAULT_WEIGHTS)
                weights_fixed += 1

        db.session.commit()
        logger.info(f"[MIGRATE] 049: Reset thresholds on {thresholds_reset} engine(s), fixed weights on {weights_fixed} legacy engine(s).")

        total_recomputed = 0
        for (product_id,) in db.session.query(NativeProject.id).all():
            try:
                total_recomputed += recompute_findings_for_product(product_id, session=db.session)
            except Exception:
                logger.exception(f"[MIGRATE] 049: Failed to recompute priority for product #{product_id}.")
                db.session.rollback()

        logger.info(f"[MIGRATE] 049: Retroactively recomputed priority/risk_level for {total_recomputed} finding(s) across all products under the corrected 0-1000 scale.")


def _migrate_050_add_api_token_table(app):
    """
    Migration 050:
    - Create 'api_token' table for per-client API token management.
    """
    with app.app_context():
        from models import db, ApiToken
        import sqlalchemy as sa
        inspector = sa.inspect(db.engine)
        if not inspector.has_table('api_token'):
            logger.info("[MIGRATE] 050: Creating table 'api_token'")
            ApiToken.__table__.create(db.engine)
        else:
            logger.info("[MIGRATE] 050: Table 'api_token' already exists.")


def _migrate_051_add_finding_priority_date_index(app):
    """
    Migration 051:
    - Add composite index on n_finding (priority, date) for findings list pagination performance.
    """
    with app.app_context():
        from models import db
        import sqlalchemy as sa
        inspector = sa.inspect(db.engine)
        indexes = [idx['name'] for idx in inspector.get_indexes('n_finding')]
        if 'idx_finding_priority_date' not in indexes:
            logger.info("[MIGRATE] 051: Creating index 'idx_finding_priority_date' on 'n_finding'")
            with db.engine.connect() as conn:
                conn.execute(sa.text("CREATE INDEX idx_finding_priority_date ON n_finding (priority, date)"))
                conn.commit()
        else:
            logger.info("[MIGRATE] 051: Index 'idx_finding_priority_date' already exists.")


def _migrate_052_add_scheduled_job_run_table(app):
    """
    Migration 052:
    - Create 'scheduled_job_run' table to log background job executions, duration, outcome, and errors.
    """
    with app.app_context():
        from models import db, ScheduledJobRun
        import sqlalchemy as sa
        inspector = sa.inspect(db.engine)
        if not inspector.has_table('scheduled_job_run'):
            logger.info("[MIGRATE] 052: Creating table 'scheduled_job_run'")
            ScheduledJobRun.__table__.create(db.engine)
        else:
            logger.info("[MIGRATE] 052: Table 'scheduled_job_run' already exists.")


def _migrate_053_add_ai_review_feedback_fields(app):
    """
    Migration 053:
    - Add human_assessment, assessed_by_email, assessed_at, assessment_note columns to 'ai_review' table.
    """
    with app.app_context():
        from models import db
        import sqlalchemy as sa
        inspector = sa.inspect(db.engine)
        columns = [c['name'].lower() for c in inspector.get_columns('ai_review')]
        with db.engine.connect() as conn:
            if 'human_assessment' not in columns:
                conn.execute(sa.text("ALTER TABLE ai_review ADD COLUMN human_assessment VARCHAR(20)"))
            if 'assessed_by_email' not in columns:
                conn.execute(sa.text("ALTER TABLE ai_review ADD COLUMN assessed_by_email VARCHAR(255)"))
            if 'assessed_at' not in columns:
                conn.execute(sa.text("ALTER TABLE ai_review ADD COLUMN assessed_at TIMESTAMP"))
            if 'assessment_note' not in columns:
                conn.execute(sa.text("ALTER TABLE ai_review ADD COLUMN assessment_note TEXT"))
            conn.commit()


def _migrate_054_backfill_cve_from_title_for_cutover_findings(app):
    """
    Migration 054:
    - Initial data cutover (run 2026-08-09) never populated cve/cvssv3_score/hash_code/
      unique_id_from_tool -- it wasn't in scope of what was mapped.
      ~74k of ~80k findings org-wide came in through that cutover and have
      cve=NULL, even though the CVE ID is usually right there in the
      finding's own title text (e.g. "CVE-2024-23953 org.apache.hive:...").
    - Backfilling cve alone (no rescan needed) already restores EPSS/KEV
      scoring for these findings, since _resolve_epss_kev() joins
      NativeVulnIntel by cve at score-compute time rather than requiring it
      to have been set at import time. CVSS score itself isn't recoverable
      this way (not present as text in the title) -- that still requires a
      fresh scan to repopulate.
    - Regex-only, additive: only ever fills a currently-NULL cve, never
      overwrites an existing value. Verified against production data before
      writing this: 70,985 of 74,178 null-cve findings (95.7%) match
      `CVE-\\d{4}-\\d{4,7}` in their title; the ~3,200 that don't are
      genuinely non-CVE findings (SAST issues like "Access Control - X.java",
      GHSA-only advisories) and correctly stay NULL.
    """
    with app.app_context():
        import re
        from models import db
        from models.native import NativeFinding

        cve_pattern = re.compile(r'CVE-\d{4}-\d{4,7}', re.IGNORECASE)
        batch_size = 2000
        total_fixed = 0

        last_id = 0
        while True:
            rows = (
                db.session.query(NativeFinding)
                .filter(NativeFinding.cve.is_(None), NativeFinding.id > last_id)
                .order_by(NativeFinding.id.asc())
                .limit(batch_size)
                .all()
            )
            if not rows:
                break

            for f in rows:
                match = cve_pattern.search(f.title or '')
                if match:
                    f.cve = match.group(0).upper()
                    total_fixed += 1
                last_id = f.id

            db.session.commit()
            if len(rows) < batch_size:
                break

        msg = f"[MIGRATE] 054: Backfilled cve from title text for {total_fixed} finding(s)."
        logger.info(msg); print(msg)


def _migrate_055_backfill_hash_code_for_cutover_findings(app):
    """
    Migration 055:
    - Same cutover gap as migration 054, for hash_code/unique_id_from_tool
      instead of cve. Without a hash_code, DedupService.find_duplicate()
      can't match these findings against a future reimport of the same
      scan, so instead of the fixed/enriched data healing them in place
      (the mechanism already relied on for the Fortify parser fix), every
      future reimport would create a brand-new duplicate finding next to
      the stale original.
    - Reuses DedupService's real, current HASH_FIELDS_PER_SCAN_TYPE (not a
      separately-maintained copy -- migration 023 hand-copied its own field
      list years ago and it has since drifted from what DedupService
      actually uses today, which would silently produce hash_codes that
      don't match what a real reimport computes).
    - Runs *after* migration 054 on purpose, so Dependency Check / CycloneDX
      findings (whose dedup key includes `cve`) get to hash against the
      just-backfilled real CVE instead of a null placeholder.
    - Safety guard this migration adds on top of DedupService's field lists:
      Trivy/Snyk/Fortify's *entire* dedup key is `unique_id_from_tool`,
      which the cutover also never set and which can't be reliably
      reconstructed from what's stored on the finding today. Hashing
      "__null__" alone would give every such finding for that tool the same
      hash_code -- a collision, not a dedup key, and actively harmful (both
      to get_findings_for_product()'s own hash_code-based de-dup display,
      and to a future reimport potentially matching the wrong finding).
      So: skip backfilling (leave hash_code NULL, its safe/already-correct
      "can't be deduped by this key" state) for any finding whose full set
      of hash fields would resolve to entirely empty/null values. This is a
      general emptiness check, not a hardcoded tool list.
    """
    with app.app_context():
        import hashlib
        from models import db
        from models.native import NativeFinding, NativeTest, NativeScanTool
        from services.dedup_service import DedupService

        batch_size = 2000
        total_fixed = 0
        total_skipped_degenerate = 0
        last_id = 0

        while True:
            rows = (
                db.session.query(NativeFinding)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
                .filter(NativeFinding.hash_code.is_(None), NativeFinding.id > last_id)
                .order_by(NativeFinding.id.asc())
                .limit(batch_size)
                .all()
            )
            if not rows:
                break

            for f in rows:
                scan_type = f.test.scan_tool.name if (f.test and f.test.scan_tool) else None
                fields = DedupService.HASH_FIELDS_PER_SCAN_TYPE.get(scan_type, DedupService.DEFAULT_HASH_FIELDS)

                values = [getattr(f, field, None) for field in fields]
                if not any(v for v in values):
                    total_skipped_degenerate += 1
                    last_id = f.id
                    continue

                parts = [str(v).strip().lower() if v else "__null__" for v in values]
                f.hash_code = hashlib.sha256("|".join(parts).encode()).hexdigest()
                total_fixed += 1
                last_id = f.id

            db.session.commit()
            if len(rows) < batch_size:
                break

        msg = (
            f"[MIGRATE] 055: Backfilled hash_code for {total_fixed} finding(s); "
            f"skipped {total_skipped_degenerate} with an entirely-empty dedup key "
            f"(left NULL rather than assign a colliding hash)."
        )
        logger.info(msg); print(msg)


def _migrate_056_recompute_priority_after_cutover_cve_backfill(app):
    """
    Migration 056:
    - Migrations 054/055 backfilled cve and hash_code for the ~74k findings
      the initial cutover never populated, but priority/
      risk_level on those findings are still whatever they were computed as
      when cve was NULL -- meaning EPSS/KEV could never have factored in,
      and a KEV-listed finding could never have gotten its 'urgent' override.
      Confirmed live: 5 KEV-listed findings on product 87 alone (netty
      CVE-2023-44487, jquery CVE-2020-11023) were still stored as
      risk_level='low' after 054/055 ran, because nothing had told them to
      recompute -- every page that reads the stored column (Triage Queue,
      Findings, My Queue) kept showing the stale score.
    - Same retroactive-recompute pattern migration 049 used for the
      severity-scale fix: loop every product, call
      recompute_findings_for_product() so every finding's priority/
      risk_level reflects the newly-available cve (and therefore EPSS/KEV)
      data. Scoped to all products rather than just the ~74k backfilled
      findings' products, since that's effectively all of them anyway and
      a per-finding scope would need to duplicate recompute_findings_for_product's
      own per-product batching logic for no real savings.
    """
    with app.app_context():
        from models import db
        from models.native import NativeProject
        from services.priority_service import recompute_findings_for_product

        total_recomputed = 0
        for (product_id,) in db.session.query(NativeProject.id).all():
            try:
                total_recomputed += recompute_findings_for_product(product_id, session=db.session)
            except Exception:
                logger.exception(f"[MIGRATE] 056: Failed to recompute priority for product #{product_id}.")
                db.session.rollback()

        msg = f"[MIGRATE] 056: Recomputed priority/risk_level for {total_recomputed} finding(s) across all products after the cutover cve/hash_code backfill."
        logger.info(msg); print(msg)


def _migrate_057_create_product_type_access_tables(app):
    """
    Migration 057:
    - Create n_product_type_member and n_product_type_team tables for ProductType-level access controls.
    """
    with app.app_context():
        from models import db
        engine = db.engines.get('native') or db.engine

        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_product_type_member (
                    product_type_id INTEGER NOT NULL REFERENCES n_product_type(id),
                    user_id VARCHAR(100) NOT NULL,
                    access_level VARCHAR(20) NOT NULL,
                    granted_by VARCHAR(100),
                    granted_at TIMESTAMP DEFAULT NOW(),
                    PRIMARY KEY (product_type_id, user_id)
                )
            """))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_product_type_team (
                    product_type_id INTEGER NOT NULL REFERENCES n_product_type(id),
                    team_id INTEGER NOT NULL REFERENCES n_team(id),
                    access_level VARCHAR(20) NOT NULL,
                    granted_by VARCHAR(100),
                    granted_at TIMESTAMP DEFAULT NOW(),
                    PRIMARY KEY (product_type_id, team_id)
                )
            """))

            conn.commit()
        logger.info("[MIGRATE] 057: Created n_product_type_member and n_product_type_team tables.")


def _migrate_058_create_name_history_tables(app):
    """
    Migration 058:
    - Create n_product_name_history and n_project_name_history -- no columns
      added to n_product/n_project themselves. Every UI rename records the
      old name here; API scan imports fall back to this table when the
      live `name` lookup misses, so renaming stays purely a display change
      and CI pipelines never need to be updated to match.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine

        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_product_name_history (
                    id SERIAL PRIMARY KEY,
                    product_id INTEGER NOT NULL REFERENCES n_product(id),
                    old_name VARCHAR(255) NOT NULL,
                    changed_at TIMESTAMP DEFAULT NOW()
                )
            """))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_product_name_history_product_id ON n_product_name_history (product_id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_product_name_history_old_name ON n_product_name_history (old_name)"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_project_name_history (
                    id SERIAL PRIMARY KEY,
                    project_id INTEGER NOT NULL REFERENCES n_project(id),
                    old_name VARCHAR(255) NOT NULL,
                    changed_at TIMESTAMP DEFAULT NOW()
                )
            """))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_project_name_history_project_id ON n_project_name_history (project_id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_project_name_history_old_name ON n_project_name_history (old_name)"))

            conn.commit()
        logger.info("[MIGRATE] 058: Created n_product_name_history and n_project_name_history tables.")


def _migrate_059_create_project_team_table(app):
    """
    Migration 059 (DB-02: no longer creates anything).

    It used to create `n_project_team`, the team grants on the old project level. Nothing has read it since the
    2026-08-21 hierarchy rename (team access is `n_product_team` now), it has no model, and migration 225 drops it, so a
    new database no longer builds it first. A database that already has it keeps it until 225 runs.
    """
    logger.info("[MIGRATE] 059: nothing to create (n_project_team was dropped by DB-02, migration 225).")


def _migrate_060_backfill_pm_tc_to_rbac(app):
    """
    Migration 060:
    - Backfill NativeProduct.product_manager_id as 'owner' access in NativeProductMember.
    - Backfill NativeProduct.technical_contact_id as 'developer' access in NativeProductMember.
    - Upgrade-only semantics: never downgrade existing higher grants.
    """
    with app.app_context():
        from models.native import NativeProject, NativeAppUser, NativeProjectMember
        from models.dashboard import User

        levels = {'viewer': 1, 'developer': 2, 'maintainer': 3, 'owner': 4}
        pm_count = 0
        tc_count = 0

        def _resolve_user(app_user_id, role_name, product_id):
            if not app_user_id:
                return None
            app_user = db.session.get(NativeAppUser, app_user_id)
            if not app_user:
                return None
            if not app_user.email:
                logger.warning(f"[MIGRATE] 060: Product {product_id} {role_name} NativeAppUser {app_user.id} has no email. Skipping.")
                return None
            dash_user = db.session.query(User).filter_by(email=app_user.email).first()
            if not dash_user:
                logger.warning(f"[MIGRATE] 060: Product {product_id} {role_name} email '{app_user.email}' has no matching dashboard.User. Skipping.")
                return None
            return dash_user

        products = db.session.query(NativeProject).filter(
            (NativeProject.product_manager_id != None) | (NativeProject.technical_contact_id != None)
        ).all()

        for product in products:
            # 1. Technical Contact -> developer
            tc_user = _resolve_user(product.technical_contact_id, "TC", product.id)
            if tc_user:
                existing = db.session.query(NativeProjectMember).filter_by(
                    product_id=product.id, user_id=tc_user.id
                ).first()
                if existing:
                    if levels.get(existing.access_level, 0) < levels['developer']:
                        existing.access_level = 'developer'
                        tc_count += 1
                else:
                    db.session.add(NativeProjectMember(
                        product_id=product.id,
                        user_id=tc_user.id,
                        access_level='developer',
                        granted_by='migration_060',
                    ))
                    db.session.flush()
                    tc_count += 1

            # 2. Product Manager -> owner
            pm_user = _resolve_user(product.product_manager_id, "PM", product.id)
            if pm_user:
                existing = db.session.query(NativeProjectMember).filter_by(
                    product_id=product.id, user_id=pm_user.id
                ).first()
                if existing:
                    if levels.get(existing.access_level, 0) < levels['owner']:
                        existing.access_level = 'owner'
                        pm_count += 1
                else:
                    db.session.add(NativeProjectMember(
                        product_id=product.id,
                        user_id=pm_user.id,
                        access_level='owner',
                        granted_by='migration_060',
                    ))
                    db.session.flush()
                    pm_count += 1

        db.session.commit()
        logger.info(f"[MIGRATE] 060: Backfilled {pm_count} Product Manager(s) (owner) and {tc_count} Technical Contact(s) (developer) to RBAC.")


def _migrate_061_merge_engagement_environment_additive_backfill(app):
    """
    Migration 061:
    - Pre-check: Ensure n_environment has no project_id with >1 environment children before writing.
    - Schema: Add product_id, ai_review_enabled, source_code_management_uri to n_environment.
    - Schema: Create n_environment_name_history table.
    - Backfill: Copy name, product_id, ai_review_enabled, source_code_management_uri, and description
      from n_project (NativeEngagement) into n_environment (NativeEnvironment).
    - Name History Backfill: Copy n_project_name_history records into n_environment_name_history.

    OSS-01 G12 follow-up: `add_col_if_missing` reads `pg_attribute` through `to_regclass('n_environment')` once and
    only issues `ALTER TABLE n_environment ADD COLUMN` for columns that are missing. On an empty database `create_all()`
    already creates all three columns, and the old helper triggered three PostgreSQL duplicate-column errors on every
    healthy first start. Any missing column is added through `try_statement` (savepoint on `conn` with a warning on
    failure), while a failed catalogue read raises so the runner does not record the migration.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine

        with engine.connect() as conn:
            # 1. Pre-check: verify 1:1 invariant
            check_query = text("""
                SELECT project_id, COUNT(*) as cnt
                FROM n_environment
                WHERE project_id IS NOT NULL
                GROUP BY project_id
                HAVING COUNT(*) > 1
            """)
            duplicates = conn.execute(check_query).fetchall()
            if duplicates:
                offending = [f"project_id={row[0]} (count={row[1]})" for row in duplicates]
                msg = f"[MIGRATE] 061: ABORTED! Found projects with multiple environments: {', '.join(offending)}. Manual inspection required before merging."
                logger.error(msg)
                raise RuntimeError(msg)

            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_environment') "
                "AND attnum > 0 AND NOT attisdropped")).all()}

            # Helper to safely add column if missing
            def add_col_if_missing(col_name, col_type_sql):
                if col_name in present:
                    logger.info(f"[MIGRATE] 061: n_environment.{col_name} already exists.")
                    return
                if try_statement(
                        conn,
                        f"ALTER TABLE n_environment ADD COLUMN {col_name} {col_type_sql}",
                        f"Migration 061 column add ({col_name})"):
                    present.add(col_name)

            # 2. DDL additions to n_environment & n_environment_name_history table creation
            try:
                conn.execute(text("ALTER TABLE n_environment ALTER COLUMN project_id DROP NOT NULL"))
                conn.commit()
            except Exception:
                conn.rollback()

            add_col_if_missing("product_id", "INTEGER REFERENCES n_product(id)")
            add_col_if_missing("ai_review_enabled", "BOOLEAN DEFAULT NULL")
            add_col_if_missing("source_code_management_uri", "VARCHAR(500)")

            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_environment_product_id ON n_environment (product_id)"))

            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_environment_name_history (
                    id SERIAL PRIMARY KEY,
                    environment_id INTEGER NOT NULL REFERENCES n_environment(id),
                    old_name VARCHAR(255) NOT NULL,
                    changed_at TIMESTAMP DEFAULT NOW()
                )
            """))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_environment_name_history_environment_id ON n_environment_name_history (environment_id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_environment_name_history_old_name ON n_environment_name_history (old_name)"))
            conn.commit()

        # 3. ORM backfill
        from models.native import (
            NativeEngagement,
            NativeEnvironment,
            NativeEngagementNameHistory,
            NativeEnvironmentNameHistory
        )

        engagements = db.session.query(NativeEngagement).all()
        env_count = 0
        for eng in engagements:
            env = db.session.query(NativeEnvironment).filter_by(project_id=eng.id).first()
            if not env:
                continue

            # Field-winner rules:
            # 1. name -> from Engagement (CI project_name / engagement_name)
            env.name = eng.name
            # 2. product_id -> from Engagement (flattening hierarchy)
            env.product_id = eng.product_id
            # 3. ai_review_enabled -> from Engagement
            env.ai_review_enabled = eng.ai_review_enabled
            # 4. source_code_management_uri -> from Engagement
            env.source_code_management_uri = eng.source_code_management_uri

            # 5. description resolution: Environment wins if present; if both present & different, warn.
            if env.description and eng.description and env.description.strip() != eng.description.strip():
                logger.warning(
                    f"[MIGRATE] 061: Conflicting description for Engagement {eng.id} ('{eng.description}') "
                    f"and Environment {env.id} ('{env.description}'). Keeping Environment description."
                )
            elif not env.description and eng.description:
                env.description = eng.description

            db.session.flush()
            env_count += 1

        # 4. Copy name history: NativeEngagementNameHistory -> NativeEnvironmentNameHistory
        hist_count = 0
        histories = db.session.query(NativeEngagementNameHistory).all()
        for h in histories:
            env = db.session.query(NativeEnvironment).filter_by(project_id=h.project_id).first()
            if not env:
                continue
            existing = db.session.query(NativeEnvironmentNameHistory).filter_by(
                environment_id=env.id,
                old_name=h.old_name
            ).first()
            if not existing:
                db.session.add(NativeEnvironmentNameHistory(
                    environment_id=env.id,
                    old_name=h.old_name,
                    changed_at=h.changed_at
                ))
                db.session.flush()
                hist_count += 1

        db.session.commit()
        logger.info(f"[MIGRATE] 061: Backfilled {env_count} environments and copied {hist_count} name history records.")


def _migrate_062_create_no_fix_auto_ra_table(app):
    """
    Migration 062:
    - Create n_no_fix_auto_ra table for the No-Fix-Available automatic risk
      acceptance feature.  One row per finding, FK to n_finding and
      n_risk_acceptance.  Idempotent (CREATE TABLE IF NOT EXISTS).
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine

        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_no_fix_auto_ra (
                    id SERIAL PRIMARY KEY,
                    finding_id INTEGER NOT NULL UNIQUE REFERENCES n_finding(id),
                    risk_acceptance_id INTEGER REFERENCES n_risk_acceptance(id),
                    ecosystem VARCHAR(20) NOT NULL,
                    package_name VARCHAR(300) NOT NULL,
                    installed_version VARCHAR(100) NOT NULL,
                    status VARCHAR(20) NOT NULL DEFAULT 'pending',
                    first_checked_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    last_checked_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    last_check_error TEXT,
                    reopened_at TIMESTAMP,
                    reopened_version VARCHAR(100)
                )
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS idx_no_fix_auto_ra_finding_id ON n_no_fix_auto_ra(finding_id)
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS idx_no_fix_auto_ra_ra_id ON n_no_fix_auto_ra(risk_acceptance_id)
            """))

            conn.commit()
        logger.info("[MIGRATE] 062: Created n_no_fix_auto_ra table.")


def _migrate_063_seed_no_fix_auto_ra_settings(app):
    """
    Migration 063:
    - Seed the NO_FIX_AUTO_RA_ENABLED system setting.  Defaults to 'false'
      because this feature makes outbound registry calls (PyPI/npm/Maven/NuGet)
      and must be explicitly opted into for air-gapped environments.
    """
    with app.app_context():
        from models import SystemSetting, db as default_db
        defaults = [
            ('NO_FIX_AUTO_RA_ENABLED', 'false',
             'Automatically risk-accept dependency findings with no fixed version available yet '
             'by checking PyPI/npm/Maven/NuGet package registries'),
        ]
        for key, value, description in defaults:
            existing = SystemSetting.query.get(key)
            if not existing:
                default_db.session.add(SystemSetting(key=key, value=value, description=description))
        default_db.session.commit()
        logger.info("[MIGRATE] 063: Seeded NO_FIX_AUTO_RA_ENABLED setting.")


def _migrate_066_add_package_registry_profiles(app):
    """Create vendor-neutral registry profiles/routes and bind No-Fix rows."""
    with app.app_context():
        engine = db.engines.get('native') or db.engine

        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_package_registry (
                    id SERIAL PRIMARY KEY,
                    name VARCHAR(120) NOT NULL UNIQUE,
                    ecosystem VARCHAR(20) NOT NULL,
                    protocol VARCHAR(30) NOT NULL,
                    base_url VARCHAR(1000) NOT NULL,
                    auth_type VARCHAR(20) NOT NULL DEFAULT 'none',
                    auth_header VARCHAR(100),
                    username VARCHAR(255),
                    secret_setting_key VARCHAR(160) UNIQUE,
                    verify_tls BOOLEAN NOT NULL DEFAULT TRUE,
                    timeout_seconds INTEGER NOT NULL DEFAULT 10,
                    enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
                )
            """))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_package_registry_route (
                    id SERIAL PRIMARY KEY,
                    name VARCHAR(160) NOT NULL,
                    registry_id INTEGER NOT NULL REFERENCES n_package_registry(id) ON DELETE CASCADE,
                    project_id INTEGER REFERENCES n_product(id),
                    ecosystem VARCHAR(20) NOT NULL,
                    match_type VARCHAR(20) NOT NULL DEFAULT 'exact',
                    pattern VARCHAR(500) NOT NULL DEFAULT '',
                    priority INTEGER NOT NULL DEFAULT 100,
                    fallback_policy VARCHAR(20) NOT NULL DEFAULT 'authoritative',
                    enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
                )
            """))
            columns = {row[1] for row in conn.execute(text("""
                SELECT table_name, column_name
                FROM information_schema.columns
                WHERE table_schema = current_schema()
                  AND table_name = 'n_no_fix_auto_ra'
            """)).fetchall()}
            if 'registry_profile_id' not in columns:
                conn.execute(text("""
                    ALTER TABLE n_no_fix_auto_ra
                    ADD COLUMN registry_profile_id INTEGER REFERENCES n_package_registry(id)
                """))

            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_package_registry_ecosystem ON n_package_registry (ecosystem)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_package_registry_route_registry_id ON n_package_registry_route (registry_id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_package_registry_route_project_id ON n_package_registry_route (project_id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_package_registry_route_ecosystem ON n_package_registry_route (ecosystem)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_no_fix_auto_ra_registry_profile_id ON n_no_fix_auto_ra (registry_profile_id)"))
            conn.commit()
        logger.info("[MIGRATE] 066: Added package registry profiles and routes.")


def _migrate_067_add_structured_ai_review_fields(app):
    """Add explainable AI-review output and conservative auto-FP settings."""
    with app.app_context():
        engine = db.engine
        column_types = {
            'assessment': 'VARCHAR(40)',
            'confidence': 'DOUBLE PRECISION',
            'evidence_quality': 'VARCHAR(20)',
            'reason_code': 'VARCHAR(60)',
            'evidence_json': 'TEXT',
            'missing_evidence_json': 'TEXT',
            'prompt_version': 'VARCHAR(30)',
            'parse_mode': 'VARCHAR(30)',
            'machine_verified': 'BOOLEAN NOT NULL DEFAULT FALSE',
            'auto_applied': 'BOOLEAN NOT NULL DEFAULT FALSE',
        }
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'ai_review'
                """)).fetchall()
            }

            for column, sql_type in column_types.items():
                if column not in existing:
                    conn.execute(text(f"ALTER TABLE ai_review ADD COLUMN {column} {sql_type}"))
            conn.commit()

        from models import SystemSetting, db as default_db
        defaults = [
            # Seeded off: this reaches api.github.com per CVE whenever the local
            # advisory table has no match, and the product's default posture is
            # air-gapped. Installations that already hold a row keep their value
            # -- this migration has run there, so changing the seed cannot and
            # must not flip a choice an operator may have made (AIR-01).
            ('AI_REVIEW_ADVISORY_LOOKUP_ENABLED', '0',
             'Enrich SCA AI reviews from the GitHub Advisory Database '
             '(calls api.github.com/advisories per CVE; requires outbound internet access)'),
            ('AI_FP_AUTO_APPLY_ENABLED', '0',
             'Automatically apply machine-verified high-confidence AI false positives'),
            ('AI_FP_CONFIDENCE_THRESHOLD', '0.95',
             'Minimum model confidence required for automatic FP application or AI reversal'),
            ('AI_FP_MIN_ASSESSED_SAMPLES', '50',
             'Minimum explicitly assessed AI FP suggestions required before automation'),
            ('AI_FP_MIN_PRECISION', '0.99',
             'Minimum Wilson lower-bound precision required before automatic FP application'),
        ]
        for key, value, description in defaults:
            if not default_db.session.get(SystemSetting, key):
                default_db.session.add(SystemSetting(
                    key=key, value=value, description=description, is_secret=False,
                ))
        default_db.session.commit()
        logger.info("[MIGRATE] 067: Added structured AI review fields and auto-FP settings.")


def _migrate_068_seed_custom_openai_max_tokens(app):
    """Seed the UI-editable output budget for custom OpenAI-compatible providers."""
    with app.app_context():
        from models import SystemSetting, db as default_db

        key = 'CUSTOM_OPENAI_MAX_TOKENS'
        if not default_db.session.get(SystemSetting, key):
            default_db.session.add(SystemSetting(
                key=key,
                value='6000',
                description=(
                    'Maximum output tokens requested from the custom provider '
                    '(default: 6000; allowed: 256-65536)'
                ),
                is_secret=False,
            ))
            default_db.session.commit()
        logger.info("[MIGRATE] 068: Seeded custom OpenAI-compatible max output tokens.")


def _migrate_069_add_notification_threshold(app):
    """Persist the validated minimum severity from notification settings."""
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_notification_config'
                """)).fetchall()
            }

            if 'threshold_severity' not in existing:
                conn.execute(text(
                    "ALTER TABLE n_notification_config "
                    "ADD COLUMN threshold_severity VARCHAR(20) NOT NULL DEFAULT 'info'"
                ))
            conn.commit()
        logger.info("[MIGRATE] 069: Added notification severity threshold.")


def _migrate_070_add_risk_acceptance_revisions(app):
    """
    Migration 070:
    - Create n_risk_acceptance_revision: the immutable per-decision-round record
      behind approved-RA revisions (an edit to an approved bundle becomes a new
      pending revision instead of silently rewriting an approved decision).
    - Backfill exactly one revision per existing Risk Acceptance, mirroring the
      terms and finding scope that bundle carries today, so nothing loses its
      decision history at cutover.
    - Add ai_review.decision_ref so an AI review dispatched after approval can be
      correlated to the revision/decision that authorized it.

    Idempotent: CREATE TABLE IF NOT EXISTS, column presence check, and the
    backfill skips any RA that already has a revision. Rollback path: dropping
    n_risk_acceptance_revision and the decision_ref column restores the previous
    behaviour — no existing column is rewritten or dropped by this migration.
    """
    import json as _json

    with app.app_context():
        native_engine = db.engines.get('native') or db.engine

        with native_engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_risk_acceptance_revision (
                    id SERIAL PRIMARY KEY,
                    risk_acceptance_id INTEGER NOT NULL REFERENCES n_risk_acceptance(id),
                    revision_no INTEGER NOT NULL,
                    status VARCHAR(20) NOT NULL DEFAULT 'pending',
                    name VARCHAR(200),
                    proof TEXT,
                    security_recommendation TEXT,
                    expiration_date DATE,
                    reactivate_expired BOOLEAN NOT NULL DEFAULT TRUE,
                    restart_sla_expired BOOLEAN NOT NULL DEFAULT FALSE,
                    finding_ids_json TEXT,
                    requested_by_id INTEGER REFERENCES n_app_user(id),
                    requested_at TIMESTAMP DEFAULT NOW(),
                    decided_by_id INTEGER REFERENCES n_app_user(id),
                    decided_at TIMESTAMP,
                    decision_reason TEXT,
                    CONSTRAINT uq_ra_revision_no UNIQUE (risk_acceptance_id, revision_no)
                )
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS idx_ra_revision_ra_id
                ON n_risk_acceptance_revision(risk_acceptance_id)
            """))

            conn.commit()

        # --- Backfill one revision per existing bundle -----------------------
        with native_engine.connect() as conn:
            already = {
                row[0] for row in conn.execute(
                    text("SELECT DISTINCT risk_acceptance_id FROM n_risk_acceptance_revision")
                ).fetchall()
            }
            ras = conn.execute(text("""
                SELECT id, name, proof, security_recommendation, expiration_date,
                       reactivate_expired, restart_sla_expired, status,
                       created_by_id, created_at, approved_by_id, approved_at, rejection_reason
                FROM n_risk_acceptance
            """)).fetchall()

            inserted = 0
            for r in ras:
                ra_id = r[0]
                if ra_id in already:
                    continue
                finding_ids = [
                    row[0] for row in conn.execute(
                        text("SELECT finding_id FROM n_risk_acceptance_finding WHERE risk_acceptance_id = :i"),
                        {"i": ra_id}
                    ).fetchall()
                ]
                ra_status = r[7] or 'pending'
                rev_status = ra_status if ra_status in ('pending', 'approved', 'rejected') else 'pending'
                conn.execute(text("""
                    INSERT INTO n_risk_acceptance_revision
                        (risk_acceptance_id, revision_no, status, name, proof,
                         security_recommendation, expiration_date, reactivate_expired,
                         restart_sla_expired, finding_ids_json, requested_by_id,
                         requested_at, decided_by_id, decided_at, decision_reason)
                    VALUES
                        (:ra_id, 1, :status, :name, :proof, :sec_rec, :exp, :reactivate,
                         :restart, :fids, :req_by, :req_at, :dec_by, :dec_at, :dec_reason)
                """), {
                    "ra_id": ra_id,
                    "status": rev_status,
                    "name": r[1],
                    "proof": r[2],
                    "sec_rec": r[3],
                    "exp": r[4],
                    "reactivate": r[5] if r[5] is not None else True,
                    "restart": r[6] if r[6] is not None else False,
                    "fids": _json.dumps(sorted(int(f) for f in finding_ids)),
                    "req_by": r[8],
                    "req_at": r[9],
                    "dec_by": r[10],
                    "dec_at": r[11],
                    "dec_reason": r[12],
                })
                inserted += 1
            conn.commit()

        # --- ai_review.decision_ref (primary DB, not the native bind) --------
        engine = db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'ai_review'
                """)).fetchall()
            }

            if 'decision_ref' not in existing:
                conn.execute(text("ALTER TABLE ai_review ADD COLUMN decision_ref VARCHAR(60)"))
            conn.commit()

        logger.info(f"[MIGRATE] 070: Created n_risk_acceptance_revision, backfilled {inserted} revision(s), "
                    f"added ai_review.decision_ref.")


def _migrate_071_add_finding_intel_scored_at(app):
    """
    Migration 071:
    - Add n_finding.intel_scored_at: when a finding's priority/risk_level were
      last computed against threat intel. Compared with n_vuln_intel.updated_at
      to tell a score that has seen the current EPSS/KEV from one that predates
      it; a stale or absent stamp fails every automatic close/accept closed.
    - Seed VULN_INTEL_RECOMPUTE_* limits for the bounded post-ingest rescore.

    Deliberately left NULL for existing rows rather than backfilled with a
    timestamp: nobody knows what intel those scores actually saw, and inventing
    a stamp would silently declare them fresh. NULL means "unknown, treat as
    stale", which is the fail-closed reading. A maintainer's one-off repair script
    (dry-run by default; not part of this repository) is the bounded way to clear the backlog.

    Rollback: drop the column; nothing else reads it, and every gate degrades
    to its pre-071 behaviour.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_finding'
                """)).fetchall()
            }

            if 'intel_scored_at' not in existing:
                conn.execute(text("ALTER TABLE n_finding ADD COLUMN intel_scored_at TIMESTAMP"))
            conn.commit()

        from models import SystemSetting, db as default_db
        defaults = [
            ('VULN_INTEL_RECOMPUTE_BATCH_SIZE', '500',
             'Findings rescored per commit after an EPSS/KEV ingest'),
            ('VULN_INTEL_RECOMPUTE_MAX_FINDINGS', '50000',
             'Upper bound on findings rescored in one EPSS/KEV ingest; the rest are '
             'left for the next ingest or the repair script rather than run unbounded'),
        ]
        for key, value, description in defaults:
            if not default_db.session.get(SystemSetting, key):
                default_db.session.add(SystemSetting(key=key, value=value, description=description))
        default_db.session.commit()

        logger.info("[MIGRATE] 071: Added n_finding.intel_scored_at and seeded recompute limits.")


def _migrate_072_add_test_import_status(app):
    """
    Migration 072:
    - Add n_test_import.status / .diagnostics: whether the imported report was
      well-formed and described a finished scan. Without this a rejected or
      truncated artifact is indistinguishable from a clean scan in history and
      over the API.
    - Seed SCAN_IMPORT_MAX_FINDINGS and SCAN_IMPORT_MAX_BYTES.

    Existing rows are backfilled as 'legacy', NOT 'ok'. They were imported under
    the old contract, which treated every successful parse as a complete scan
    and never asked the question this column answers — so calling them 'ok'
    would be a claim about completeness that nothing ever established. 'ok' is
    reserved for imports actually validated under the new contract, and the CI
    gate and observation history must not derive historical completeness from a
    'legacy' row.

    Rollback: drop the two columns and the settings; every consumer falls back
    to the pre-072 behaviour.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_test_import'
                """)).fetchall()
            }

            status_added = 'status' not in existing
            if status_added:
                conn.execute(text(
                    "ALTER TABLE n_test_import ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'ok'"))
            if 'diagnostics' not in existing:
                conn.execute(text("ALTER TABLE n_test_import ADD COLUMN diagnostics TEXT"))
            # Backfill only when adding status, in the same transaction as the column.
            # A re-run must preserve imports validated under the current contract.
            if status_added:
                conn.execute(text("UPDATE n_test_import SET status = 'legacy' "
                                  "WHERE status IS NULL OR status = 'ok'"))
            conn.commit()

        from models import SystemSetting, db as default_db
        defaults = [
            ('SCAN_IMPORT_MAX_FINDINGS', '50000',
             'Maximum findings accepted from a single scan report; a larger report is '
             'refused rather than silently truncated'),
            ('SCAN_IMPORT_MAX_BYTES', str(256 * 1024 * 1024),
             'Maximum size in bytes of a single scan artifact, refused before parsing so an '
             'unbounded upload is never read into memory first. Not a substitute for a '
             'body-size limit at the ingress'),
        ]
        for key, value, description in defaults:
            if not default_db.session.get(SystemSetting, key):
                default_db.session.add(SystemSetting(key=key, value=value, description=description))
        default_db.session.commit()

        logger.info("[MIGRATE] 072: Added n_test_import.status/diagnostics, marked pre-contract "
                    "imports 'legacy', and seeded the import size/count limits.")


def _migrate_073_add_risk_acceptance_origin(app):
    """
    Migration 073:
    - Add n_risk_acceptance.origin: who made this decision — 'human',
      'auto_rule' or 'no_fix'.

    Automation is allowed to retire an acceptance it made itself, and is not
    allowed to touch a person's. That question used to be answered by matching
    a prefix on `name`, which is user-editable free text: titling your own
    acceptance "Auto-Rule: ..." handed the scheduler permission to revoke it,
    and renaming a genuine auto-RA took that permission away.

    Backfill comes only from durable machine-written evidence, never from the
    name:

    * rows linked from n_no_fix_auto_ra -> 'no_fix';
    * rows the scheduler recorded in audit_log as action='auto_risk_accept'
      -> 'auto_rule' (audit_log lives on the dashboard bind, so this is matched
      in Python rather than joined in SQL).

    Everything else stays NULL on purpose. NULL means "origin unknown", which
    is_automatic_risk_acceptance() reads as *not* automatic — so an unproven
    row is escalated to its owner instead of being revoked by a machine. That
    is the fail-closed direction: the cost is a human confirming a revocation,
    not a machine deleting a decision it cannot prove it made.

    Rollback: drop the column. Every acceptance then reads as origin-unknown
    and automation escalates instead of revoking, which is safe but noisier.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_risk_acceptance'
                """)).fetchall()
            }

            if 'origin' not in existing:
                conn.execute(text("ALTER TABLE n_risk_acceptance ADD COLUMN origin VARCHAR(30)"))
            conn.commit()

        no_fix_ids, audit_ids = set(), set()
        with engine.connect() as conn:
            try:
                no_fix_ids = {
                    row[0] for row in conn.execute(text(
                        "SELECT risk_acceptance_id FROM n_no_fix_auto_ra "
                        "WHERE risk_acceptance_id IS NOT NULL")).fetchall()
                }
            except Exception:
                logger.info("[MIGRATE] 073: no n_no_fix_auto_ra table; skipping that backfill.")

        try:
            from models import db as default_db
            rows = default_db.session.execute(text(
                "SELECT target_id FROM audit_log WHERE action = 'auto_risk_accept' "
                "AND target_type = 'risk_acceptance' AND target_id IS NOT NULL")).fetchall()
            for row in rows:
                try:
                    audit_ids.add(int(row[0]))
                except (TypeError, ValueError):
                    continue
        except Exception:
            # The failed SELECT leaves this session's transaction aborted, and
            # it is the shared one every later migration uses -- without the
            # rollback they would all die with InFailedSqlTransaction rather
            # than merely skipping this backfill.
            default_db.session.rollback()
            logger.info("[MIGRATE] 073: audit_log unavailable; skipping auto-rule backfill.")

        with engine.connect() as conn:
            for ra_ids, origin in ((no_fix_ids, 'no_fix'), (audit_ids - no_fix_ids, 'auto_rule')):
                for ra_id in ra_ids:
                    conn.execute(
                        text("UPDATE n_risk_acceptance SET origin = :origin "
                             "WHERE id = :id AND origin IS NULL"),
                        {'origin': origin, 'id': ra_id})
            conn.commit()

        logger.info("[MIGRATE] 073: Added n_risk_acceptance.origin; backfilled %d no-fix and "
                    "%d rule-engine row(s) from machine-written evidence. Every other row stays "
                    "NULL (origin unknown -> escalate, never auto-revoke).",
                    len(no_fix_ids), len(audit_ids - no_fix_ids))


def _migrate_074_create_finding_observation_table(app):
    """
    Migration 074:
    - Create n_finding_observation table: immutable per-scan-import observation record.
    - Unique constraint on (test_import_id, finding_id).
    - Idempotent: CREATE TABLE IF NOT EXISTS, index checks.
    """
    with app.app_context():
        native_engine = db.engines.get('native') or db.engine

        with native_engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_finding_observation (
                    id SERIAL PRIMARY KEY,
                    test_import_id INTEGER NOT NULL REFERENCES n_test_import(id) ON DELETE CASCADE,
                    finding_id INTEGER NOT NULL REFERENCES n_finding(id) ON DELETE CASCADE,
                    test_id INTEGER NOT NULL REFERENCES n_test(id) ON DELETE CASCADE,
                    environment_id INTEGER NOT NULL REFERENCES n_environment(id),
                    scan_tool_id INTEGER REFERENCES n_scan_tool(id),
                    test_title VARCHAR(500),
                    service VARCHAR(200),
                    outcome VARCHAR(30) NOT NULL,
                    evidence_fingerprint VARCHAR(64),
                    scan_date DATE,
                    commit_hash VARCHAR(150),
                    build_id VARCHAR(150),
                    observed_at TIMESTAMP DEFAULT NOW() NOT NULL,
                    CONSTRAINT uq_finding_observation_import_finding UNIQUE (test_import_id, finding_id)
                )
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS idx_finding_obs_finding
                ON n_finding_observation(finding_id)
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS idx_finding_obs_import
                ON n_finding_observation(test_import_id)
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS idx_finding_obs_stream
                ON n_finding_observation(environment_id, scan_tool_id, test_title, service)
            """))

            conn.commit()
        logger.info("[MIGRATE] 074: Created n_finding_observation table and indexes.")


def _migrate_075_add_finding_hash_algorithm(app):
    """
    Migration 075:
    - Add n_finding.hash_algorithm: which identity computation produced
      `hash_code`.

    Dedup compares a freshly computed hash against stored ones. When the
    computation changes — a parser fix, or a scanner whose identity was missing
    its location — every stored hash becomes incomparable, and without knowing
    which rule wrote a row there is no way to tell "this is the same finding,
    hashed by the old rule" from "this is a new finding". The first import after
    such a change would otherwise duplicate every finding in the database.

    Existing rows are stamped 1, the original computation. That is a statement
    about which code wrote them, not a guess: every row that exists before this
    migration was written by the pre-versioning rule.

    Rollback: drop the column. Dedup then reads every stored hash as generation
    1, which is exactly what it already assumes for a NULL.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_finding'
                """)).fetchall()
            }

            if 'hash_algorithm' not in existing:
                conn.execute(text("ALTER TABLE n_finding ADD COLUMN hash_algorithm INTEGER"))
            conn.execute(text("UPDATE n_finding SET hash_algorithm = 1 "
                              "WHERE hash_algorithm IS NULL AND hash_code IS NOT NULL"))
            conn.commit()

        logger.info("[MIGRATE] 075: Added n_finding.hash_algorithm and stamped existing hashes "
                    "as generation 1.")


def _migrate_076_create_finding_lifecycle_event_table(app):
    """
    Migration 076:
    - Create n_finding_lifecycle_event table to record immutable lifecycle events
      for every state transition (opened, closed, mitigated, false_positive,
      risk_accepted, expired, verified, edited, duplicate, out_of_scope).
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_finding_lifecycle_event (
                    id SERIAL PRIMARY KEY,
                    finding_id INTEGER NOT NULL REFERENCES n_finding(id) ON DELETE CASCADE,
                    event_type VARCHAR(50) NOT NULL,
                    old_state VARCHAR(50),
                    new_state VARCHAR(50),
                    actor_id INTEGER REFERENCES n_app_user(id),
                    actor_email VARCHAR(255),
                    actor_name VARCHAR(255),
                    decision_ref VARCHAR(100),
                    reason TEXT,
                    payload_json TEXT,
                    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT (NOW() AT TIME ZONE 'utc') NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_f_lifecycle_event_finding ON n_finding_lifecycle_event(finding_id);
                CREATE INDEX IF NOT EXISTS idx_f_lifecycle_event_type ON n_finding_lifecycle_event(event_type);
                CREATE INDEX IF NOT EXISTS idx_f_lifecycle_event_created ON n_finding_lifecycle_event(created_at);
            """))

            conn.commit()

        logger.info("[MIGRATE] 076: Created n_finding_lifecycle_event table.")


def _migrate_077_create_lifecycle_outbox(app):
    """
    Migration 077:
    - Create n_lifecycle_outbox: one delivery obligation per (event, destination),
      written in the same transaction as the change it describes.
    - Create n_pending_notification_import: batching-window membership as rows.
    - Add lease/attempt columns to n_pending_notification.

    Three problems, one shape.

    `sent` on a pending notification was set by the CLAIM, before anything was
    sent. A worker that died in between left the row marked sent and the
    notification lost with no trace; a send that failed hit `if sent: sent=True`,
    already true, so the failure changed nothing and it was never retried.
    `sent` now means delivered, and claiming takes an expiring lease instead.

    The batching window kept its member imports in a JSON list. Two concurrent
    imports both read it, both appended their own id, both wrote it back — last
    write won and the other import vanished from the notification. Membership is
    now rows, which cannot overwrite each other.

    And nothing tied the obligation to the transaction at all. The outbox does.

    Backfill: existing JSON lists are copied into the new relation, so a
    notification scheduled before this migration keeps every import it had. The
    JSON column is left in place and still read as a fallback; it is simply no
    longer written.

    Rollback: drop the two tables and the added columns. The notification job
    then reverts to the pre-077 behaviour, which is the bug — so roll back the
    code with it.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_lifecycle_outbox (
                    id SERIAL PRIMARY KEY,
                    event_type VARCHAR(60) NOT NULL,
                    event_key VARCHAR(200) NOT NULL,
                    destination VARCHAR(40) NOT NULL,
                    aggregate_type VARCHAR(40),
                    aggregate_id INTEGER,
                    payload_json TEXT,
                    payload_version INTEGER NOT NULL DEFAULT 1,
                    status VARCHAR(20) NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TIMESTAMP,
                    lease_owner VARCHAR(100),
                    lease_expires_at TIMESTAMP,
                    last_error TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMP,
                    delivered_at TIMESTAMP,
                    CONSTRAINT uq_outbox_event_destination UNIQUE (event_key, destination)
                )
            """))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_pending_notification_import (
                    id SERIAL PRIMARY KEY,
                    pending_notification_id INTEGER NOT NULL
                        REFERENCES n_pending_notification(id) ON DELETE CASCADE,
                    test_import_id INTEGER NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    CONSTRAINT uq_pending_notification_import
                        UNIQUE (pending_notification_id, test_import_id)
                )
            """))
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_pending_notification'
                """)).fetchall()
            }

            for column, ddl in (
                ('claim_owner', "ALTER TABLE n_pending_notification ADD COLUMN claim_owner VARCHAR(100)"),
                ('claim_expires_at', "ALTER TABLE n_pending_notification ADD COLUMN claim_expires_at TIMESTAMP"),
                ('attempts', "ALTER TABLE n_pending_notification ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0"),
                ('last_error', "ALTER TABLE n_pending_notification ADD COLUMN last_error TEXT"),
            ):
                if column not in existing:
                    conn.execute(text(ddl))

            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_outbox_ready "
                              "ON n_lifecycle_outbox (status, next_attempt_at)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_outbox_lease "
                              "ON n_lifecycle_outbox (status, lease_expires_at)"))
            conn.commit()

        # Backfill batching membership from the JSON lists that are still live.
        import json as _json
        from datetime import datetime as _dt, timezone as _tz
        moved = 0
        with engine.connect() as conn:
            where_clause = "sent = false"
            rows = conn.execute(text(
                f"SELECT id, test_import_ids FROM n_pending_notification WHERE {where_clause}"
            )).fetchall()
            for pending_id, raw in rows:
                if not raw:
                    continue
                try:
                    ids = raw if isinstance(raw, list) else _json.loads(raw)
                except (TypeError, ValueError):
                    continue
                for import_id in ids or []:
                    try:
                        test_import_id = int(import_id)
                    except (TypeError, ValueError):
                        continue
                    try:
                        # A duplicate or unresolvable id is expected here, so the
                        # insert needs its own savepoint: on PostgreSQL a failed
                        # statement aborts the entire transaction, and without
                        # this the first such row would silence every later
                        # insert and leave the commit below with nothing to do.
                        with conn.begin_nested():
                            conn.execute(text(
                                "INSERT INTO n_pending_notification_import "
                                "(pending_notification_id, test_import_id, created_at) "
                                "VALUES (:p, :t, :c)"),
                                {'p': pending_id, 't': test_import_id,
                                 'c': _dt.now(_tz.utc).replace(tzinfo=None)})
                        moved += 1
                    except Exception:
                        # Already present, or an id that no longer resolves.
                        continue
            conn.commit()

        logger.info("[MIGRATE] 077: Created n_lifecycle_outbox and "
                    "n_pending_notification_import, added notification lease columns, "
                    "and moved %d batched import(s) out of JSON.", moved)


def _migrate_078_create_ai_review_job(app):
    """
    Migration 078:
    - Create ai_review_job: the durable record of AI-review work.
    - Seed AI_REVIEW_MAX_CONCURRENT_JOBS.

    An AI review existed only as a daemon thread plus a row stuck at
    verdict='pending'. A pod restart took the thread and left the row orphaned
    forever: nothing knew the work had been promised, so nothing retried it and
    nothing reported it missing. Every import also opened its own worker pool
    and every retry click spawned its own thread, so there was no ceiling on
    concurrent model calls at all.

    The table also stores the CONTEXT OF THE DECISION under review — the
    analyst's own note and whether they were exempt from auto-revert. Neither
    was persisted anywhere, so the catch-up sweep replayed reviews with an empty
    note and is_sec_admin=False, judging a different decision than the one a
    human made.

    No backfill. Existing orphaned `pending` AIReview rows are deliberately NOT
    turned into jobs: nobody knows what note or exemption they carried, and
    inventing them would put fabricated context in front of a model. They are
    left for the controlled recovery path (an operator re-triggers a review,
    which creates a real job with real context).

    Rollback: drop the table and the setting. Reviews revert to fire-and-forget
    threads — which is the bug, so roll back the code with it.
    """
    with app.app_context():
        engine = db.engine  # ai_review lives on the primary/dashboard bind
        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS ai_review_job (
                    id SERIAL PRIMARY KEY,
                    finding_id INTEGER NOT NULL,
                    flow VARCHAR(20) NOT NULL,
                    decision_ref VARCHAR(100) NOT NULL DEFAULT '',
                    evidence_fingerprint VARCHAR(64) NOT NULL DEFAULT '',
                    review_id INTEGER,
                    user_email VARCHAR(255),
                    user_name VARCHAR(255),
                    user_note TEXT,
                    is_sec_admin BOOLEAN NOT NULL DEFAULT FALSE,
                    prompt_version VARCHAR(30),
                    model_hint VARCHAR(100),
                    status VARCHAR(20) NOT NULL DEFAULT 'queued',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TIMESTAMP,
                    lease_owner VARCHAR(100),
                    lease_expires_at TIMESTAMP,
                    last_error TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMP,
                    finished_at TIMESTAMP,
                    CONSTRAINT uq_ai_review_job_identity
                        UNIQUE (finding_id, flow, decision_ref, evidence_fingerprint)
                )
            """))

            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_ai_review_job_ready "
                              "ON ai_review_job (status, next_attempt_at)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_ai_review_job_lease "
                              "ON ai_review_job (status, lease_expires_at)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_ai_review_job_finding "
                              "ON ai_review_job (finding_id)"))
            conn.commit()

        from models import SystemSetting, db as default_db
        if not default_db.session.get(SystemSetting, 'AI_REVIEW_MAX_CONCURRENT_JOBS'):
            default_db.session.add(SystemSetting(
                key='AI_REVIEW_MAX_CONCURRENT_JOBS', value='4',
                description='Deployment-wide ceiling on concurrent AI review model calls. '
                            'Previously there was none: one worker pool per import plus one '
                            'thread per retry click'))
            default_db.session.commit()

        logger.info("[MIGRATE] 078: Created ai_review_job and seeded the concurrency ceiling.")


def _migrate_079_add_no_fix_outcome(app):
    """
    Migration 079:
    - Add n_no_fix_auto_ra.outcome / .outcome_reason / .outcome_evidence.

    The No-Fix lifecycle read a package registry's *latest version* as the
    *CVE's fix status*: no newer release meant "no fix exists" and auto-accepted
    the risk. A registry knows nothing about the CVE. These columns record which
    of four things a check actually established, and the provenance it rested
    on.

    Existing rows are left NULL on purpose. Their decision was made by the old
    rule, and nobody can say now whether an advisory would have confirmed it —
    inventing an outcome would be fabricating the evidence this task exists to
    require. NULL reads as legacy evidence: never a confirmed no-fix, and
    surfaced for bounded revalidation on the next scheduled check.

    Bulk revalidation of existing acceptances in production is a separate,
    explicitly authorized operation and is NOT performed here.

    Rollback: drop the three columns; the service falls back to treating every
    row as legacy, which blocks new automatic acceptance rather than allowing it.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_no_fix_auto_ra'
                """)).fetchall()
            }

            for column, ddl in (
                ('outcome', "ALTER TABLE n_no_fix_auto_ra ADD COLUMN outcome VARCHAR(40)"),
                ('outcome_reason', "ALTER TABLE n_no_fix_auto_ra ADD COLUMN outcome_reason TEXT"),
                ('outcome_evidence', "ALTER TABLE n_no_fix_auto_ra ADD COLUMN outcome_evidence TEXT"),
            ):
                if column not in existing:
                    conn.execute(text(ddl))
            conn.commit()

        logger.info("[MIGRATE] 079: Added no-fix outcome/evidence columns. Existing rows stay "
                    "NULL (legacy evidence, not a confirmed no-fix).")


def _migrate_080_add_verification_provenance(app):
    """
    Migration 080:
    - Add n_finding.verified_source / .verified_by_id / .verified_at / .verified_evidence.

    `verified` was a bare boolean: it said a finding had been confirmed, but not
    by whom, against what, or when. A CI pipeline's automated check, an
    analyst's manual triage and a bulk import flag were indistinguishable, and a
    verification made against one commit and one scan stayed silently true after
    both had been replaced.

    Existing verified rows are left with NULL provenance on purpose. Nobody can
    now say who verified them or against what evidence, and inventing an actor
    or a fingerprint would fabricate exactly the audit trail these columns exist
    to provide. NULL reads as legacy: verified, provenance unknown, therefore
    never counted as a current verification (verification_service.freshness()
    returns UNKNOWN, which is treated like STALE by every gate).

    No backfill of `verified` itself and no bulk re-verification: that is a
    separate, explicitly authorized operation.

    Rollback: drop the four columns. `verified` keeps working as the plain
    boolean it was, which is the bug — roll back the code with it.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_finding'
                """)).fetchall()
            }

            for column, ddl in (
                ('verified_source', "ALTER TABLE n_finding ADD COLUMN verified_source VARCHAR(20)"),
                ('verified_by_id', "ALTER TABLE n_finding ADD COLUMN verified_by_id INTEGER"),
                ('verified_at', "ALTER TABLE n_finding ADD COLUMN verified_at TIMESTAMP"),
                ('verified_evidence', "ALTER TABLE n_finding ADD COLUMN verified_evidence VARCHAR(64)"),
            ):
                if column not in existing:
                    conn.execute(text(ddl))
            conn.commit()

        logger.info("[MIGRATE] 080: Added verification provenance columns. Existing verified rows "
                    "stay NULL (legacy provenance, never read as a current verification).")


def _migrate_081_create_review_case(app):
    """
    Migration 081:
    - Create n_review_case: the manual review queue.

    Work that needed a person reached nobody. An AI review that returned
    `needs_review` went into a row no list surfaced; an AI job that exhausted
    its retries parked in `manual_review` with no queue in front of it; a false
    positive's `review_date` was a reminder nothing read; and
    `n_finding.under_review` was a boolean no code path ever set to True, so the
    triage filter reading it matched nothing.

    `case_key` is UNIQUE, which is what makes opening a case idempotent: the
    same condition detected on every sweep collapses to one row, and a
    materially different condition carries a different key and so becomes a new
    case rather than being swallowed by a resolved one.

    No backfill of historical conditions. The sweeps
    (review_case_service.sync_*) create cases from live state on their next run;
    manufacturing cases for every past needs_review verdict would open a backlog
    of work nobody scheduled. `under_review` is left as it is — it was never
    True for any row — and becomes derived from open cases from here on.

    Rollback: drop the table. `under_review` reverts to a permanently-False
    column and the queue disappears, which is the bug — roll back the code too.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_review_case (
                    id SERIAL PRIMARY KEY,
                    finding_id INTEGER NOT NULL REFERENCES n_finding(id),
                    product_id INTEGER,
                    case_type VARCHAR(40) NOT NULL,
                    case_key VARCHAR(200) NOT NULL UNIQUE,
                    reason TEXT NOT NULL DEFAULT '',
                    detail TEXT,
                    source_ref VARCHAR(120),
                    owner_id INTEGER,
                    due_date DATE,
                    status VARCHAR(20) NOT NULL DEFAULT 'open',
                    resolution TEXT,
                    resolved_by_id INTEGER,
                    resolved_at TIMESTAMP,
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMP
                )
            """))

            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_review_case_scope "
                              "ON n_review_case (status, product_id, due_date)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_review_case_finding "
                              "ON n_review_case (finding_id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_review_case_owner "
                              "ON n_review_case (status, owner_id)"))
            conn.commit()

        logger.info("[MIGRATE] 081: Created n_review_case. No historical backfill; sweeps open "
                    "cases from live state.")


def _migrate_082_notification_channel_delivery(app):
    """
    Migration 082:
    - Add n_pending_notification.batch_version.
    - Create n_pending_notification_delivery.

    Two failures shared one flag. `sent` covered every destination at once, so
    an email that went out with a chat webhook that failed set `sent=True` and
    the chat retry was lost, while the reverse replayed the chat message on the
    next tick. And batch membership was not frozen when a worker took the batch,
    so an import scheduled during a delivery was attached to the row that had
    already been snapshotted — the delivery's success then marked it sent even
    though it was never in anything that was sent.

    `batch_version` is what freezes membership: a producer joining a window bumps
    it under a conditional UPDATE that also requires the window to be unclaimed,
    and a claim bumps it too. A producer that loses that race starts a new
    window instead of joining a batch already in flight.

    Existing rows: `batch_version` defaults to 0, which is correct — nothing has
    joined them under the new contract yet. No delivery rows are backfilled for
    notifications already marked sent: nobody can now say which destinations
    actually received them, and inventing per-channel history would fabricate
    delivery evidence. Unsent rows get their delivery rows created by the
    processor on its next pass.

    Rollback: drop the table and the column. Delivery reverts to one flag for
    every channel, which is the bug — roll back the code with it.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_pending_notification'
                """)).fetchall()
            }

            if 'batch_version' not in existing:
                conn.execute(text("ALTER TABLE n_pending_notification "
                                  "ADD COLUMN batch_version INTEGER NOT NULL DEFAULT 0"))
            # Membership freezes at the FIRST claim and stays frozen; the
            # lease can be released for a channel retry without reopening the
            # batch to new imports.
            if 'first_claimed_at' not in existing:
                conn.execute(text("ALTER TABLE n_pending_notification "
                                  "ADD COLUMN first_claimed_at TIMESTAMP"))

            outbox_columns = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_lifecycle_outbox'
                """)).fetchall()
            }

            # Claims were never counted, only reported failures were — so a
            # worker that crashed after claiming left the row claimable forever
            # with attempts still at zero.
            if outbox_columns and 'claim_count' not in outbox_columns:
                conn.execute(text("ALTER TABLE n_lifecycle_outbox "
                                  "ADD COLUMN claim_count INTEGER NOT NULL DEFAULT 0"))

            # Bounded revalidation of the legacy (NULL-outcome) no-fix rows needs
            # somewhere to count passes, or the backlog is re-queried forever.
            # Added here rather than in 079 so a deployment that has already
            # applied 079 still gets the column.
            no_fix_columns = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_no_fix_auto_ra'
                """)).fetchall()
            }

            if no_fix_columns and 'revalidation_passes' not in no_fix_columns:
                conn.execute(text("ALTER TABLE n_no_fix_auto_ra "
                                  "ADD COLUMN revalidation_passes INTEGER NOT NULL DEFAULT 0"))

            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_pending_notification_delivery (
                    id SERIAL PRIMARY KEY,
                    pending_notification_id INTEGER NOT NULL
                        REFERENCES n_pending_notification(id) ON DELETE CASCADE,
                    channel VARCHAR(30) NOT NULL,
                    status VARCHAR(20) NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TIMESTAMP,
                    delivered_at TIMESTAMP,
                    last_error TEXT,
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMP,
                    CONSTRAINT uq_pending_notification_delivery
                        UNIQUE (pending_notification_id, channel)
                )
            """))

            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_pending_delivery_status "
                              "ON n_pending_notification_delivery (status, next_attempt_at)"))
            conn.commit()

        logger.info("[MIGRATE] 082: Added per-destination notification delivery state and "
                    "batch_version. No per-channel history invented for already-sent rows.")


def _migrate_083_freeze_legacy_partial_batches(app):
    """
    Migration 083:
    - Freeze membership for pending notifications that were already in flight
      when 082 landed.

    082 added `first_claimed_at` with no backfill, on the reading that NULL
    means "never claimed". For a row that has never been touched that is right.
    For a row that a worker had already claimed — or partly delivered — before
    the upgrade, it is wrong, and wrong in the dangerous direction: NULL reads
    as "open", so the producer will attach a NEW import to a batch whose email
    has already gone out. That import is then never mentioned in the email
    anybody received, while the chat retry sends a larger snapshot than the
    email did. The absence of evidence about a claim is not evidence that no
    claim happened.

    So anything that carries a trace of having been worked on is frozen
    conservatively: a current or past claim owner, a recorded attempt, a send
    timestamp, or any delivery row at all. `first_claimed_at` is set to the best
    timestamp available — the claim expiry if there is one, otherwise the first
    import — because the exact instant does not matter here. Only NULL vs
    NOT NULL is read.

    Rows genuinely untouched (no owner, no attempts, no delivery rows) keep NULL
    and stay open, which is correct: they are still collecting.

    This is a separate migration rather than an edit to 082 because 082 may
    already be applied — an applied migration does not run again, so a column
    or a backfill added to it would silently never reach those deployments.

    Idempotent (the UPDATE re-applies to nothing once run) and non-destructive:
    it only fills NULLs. Rollback: `UPDATE n_pending_notification SET
    first_claimed_at = NULL` for these rows — which reopens partly delivered
    batches, i.e. restores the bug. Roll the code back with it.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            columns = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_pending_notification'
                """)).fetchall()
            }

            if 'first_claimed_at' not in columns:
                logger.info("[MIGRATE] 083: n_pending_notification.first_claimed_at absent; "
                            "nothing to freeze.")
                return

            result = conn.execute(text("""
                UPDATE n_pending_notification
                   SET first_claimed_at = COALESCE(claim_expires_at, sent_at, first_import_at)
                 WHERE first_claimed_at IS NULL
                   AND (
                        claim_owner IS NOT NULL
                     OR COALESCE(attempts, 0) > 0
                     OR sent_at IS NOT NULL
                     OR EXISTS (SELECT 1 FROM n_pending_notification_delivery d
                                 WHERE d.pending_notification_id = n_pending_notification.id)
                   )
            """))
            conn.commit()

        logger.info("[MIGRATE] 083: Froze membership for %s pending notification(s) that were "
                    "already claimed or partly delivered before 082. Untouched windows stay "
                    "open.", getattr(result, 'rowcount', 'unknown'))


def _migrate_088_no_fix_queue_scheduling(app):
    """
    Migration 088:
    - Add No-Fix Auto-RA queue-scheduling columns to n_no_fix_auto_ra:
      last_success_at, next_check_at (indexed), failure_streak, skip_reason.

    Lifecycle-15 separates "we tried" (last_checked_at) from "we established
    evidence" (last_success_at): an active acceptance's validity is judged on
    evidence age, not attempt recency, so a persistently failing registry can
    no longer keep refreshing stale evidence invisibly. next_check_at carries
    the scheduled due time so the nightly recheck becomes a fair queue instead
    of an id-ordered head scan, and failure_streak drives the configurable
    unknown/error backoff. skip_reason records why a row was found ineligible
    so the decision is inspectable and re-evaluable.

    Idempotent and non-destructive: nullable/DEFAULT columns only, no data
    rewrite. NULL next_check_at means "due immediately", which keeps every
    pre-existing row behaving exactly as it did before this migration.
    Rollback: drop the four columns; the code falls back to attempt-time-only
    scheduling (the pre-085 behaviour).
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_no_fix_auto_ra'
                """)).fetchall()
            }

            if 'last_success_at' not in existing:
                conn.execute(text("ALTER TABLE n_no_fix_auto_ra "
                                  "ADD COLUMN last_success_at TIMESTAMP"))
            if 'next_check_at' not in existing:
                conn.execute(text("ALTER TABLE n_no_fix_auto_ra "
                                  "ADD COLUMN next_check_at TIMESTAMP"))
            if 'failure_streak' not in existing:
                conn.execute(text("ALTER TABLE n_no_fix_auto_ra "
                                  "ADD COLUMN failure_streak INTEGER DEFAULT 0 NOT NULL"))
            if 'skip_reason' not in existing:
                conn.execute(text("ALTER TABLE n_no_fix_auto_ra "
                                  "ADD COLUMN skip_reason TEXT"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_no_fix_next_check "
                              "ON n_no_fix_auto_ra (next_check_at)"))
            conn.commit()


def _migrate_084_test_import_idempotency_columns(app):
    """
    Migration 084:
    - Add n_test_import.artifact_hash and n_test_import.import_options.

    The import idempotency check needs two facts about a previous import: which
    artifact it carried, and which semantic options it ran under. Neither had a
    column. `artifact_hash` was assigned to the ORM object and silently dropped
    at flush, and both were instead space-encoded into `diagnostics` and parsed
    back out by prefix.

    Two things were wrong with that. `diagnostics` is the human-readable field a
    person reads to find out what was odd about an import, and encoding machine
    state into it meant a perfectly clean import always carried one — which is
    exactly what the scan-completeness contract says it must not. And the
    encoding is whitespace-delimited free text: a real diagnostic containing a
    token that looks like the prefix would be read back as idempotency state.

    Backfill is deliberate and narrow: the values are parsed out of the existing
    `diagnostics` text for rows that carry the old encoding, so retries of
    imports made before this migration keep matching. `diagnostics` itself is
    left alone — rewriting historical text would destroy the only record of what
    those imports actually reported.

    Idempotent and non-destructive: adds nullable columns, fills them only where
    they are NULL. Rollback: drop both columns; idempotency then falls back to
    the legacy diagnostics parsing that the code still supports.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_test_import'
                """)).fetchall()
            }

            if 'artifact_hash' not in existing:
                conn.execute(text("ALTER TABLE n_test_import "
                                  "ADD COLUMN artifact_hash VARCHAR(64)"))
            if 'import_options' not in existing:
                conn.execute(text("ALTER TABLE n_test_import "
                                  "ADD COLUMN import_options VARCHAR(200)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_test_import_artifact_hash "
                              "ON n_test_import (artifact_hash)"))
            conn.commit()

        # Backfill from the old encoding, in Python: the tokens are positional
        # inside free text and no portable SQL expression reads them safely.
        with engine.connect() as conn:
            rows = conn.execute(text(
                "SELECT id, diagnostics FROM n_test_import "
                "WHERE diagnostics IS NOT NULL "
                "AND (artifact_hash IS NULL OR import_options IS NULL)"
            )).fetchall()
            moved = 0
            for row_id, diagnostics in rows:
                artifact_hash = options = None
                for token in str(diagnostics or '').split():
                    if token.startswith('artifact_hash:'):
                        artifact_hash = token.split(':', 1)[1] or None
                    elif token.startswith('opts:'):
                        options = token
                if artifact_hash is None and options is None:
                    continue
                conn.execute(text(
                    "UPDATE n_test_import "
                    "SET artifact_hash = COALESCE(artifact_hash, :h), "
                    "    import_options = COALESCE(import_options, :o) "
                    "WHERE id = :id"),
                    {'h': artifact_hash, 'o': options, 'id': row_id})
                moved += 1
            conn.commit()

        logger.info("[MIGRATE] 084: Added n_test_import.artifact_hash/import_options and "
                    "recovered idempotency state for %s historical import(s). Diagnostics "
                    "text left untouched.", moved)


def _migrate_085_retire_false_positive_bundles(app):
    """
    Migration 085:
    - Add n_false_positive.retired_at / retired_by_id / retired_reason.

    Withdrawing a false-positive decision DELETED the container and its junction
    rows. Two things were destroyed by that. The record of the decision itself —
    who called it a false positive, on what grounds, and when — survived only as
    an audit line saying a bundle was deleted, which does not say what it had
    said. And the link rows, so nothing could afterwards tell whether a finding
    had ever carried that decision.

    A withdrawn decision is now retired rather than erased: the row and its links
    stay, `retired_at` records when, and every resolver ignores a retired bundle.

    No backfill: bundles already deleted cannot be recovered, and rows that still
    exist are by definition not retired, so NULL is the correct value for all of
    them. Idempotent and non-destructive — it only adds nullable columns.

    Rollback: drop the three columns. Retired bundles then read as live again,
    which would re-close findings whose decision was withdrawn — roll the code
    back with it.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_false_positive'
                """)).fetchall()
            }

            if 'retired_at' not in existing:
                conn.execute(text("ALTER TABLE n_false_positive ADD COLUMN retired_at TIMESTAMP"))
            if 'retired_by_id' not in existing:
                conn.execute(text("ALTER TABLE n_false_positive "
                                  "ADD COLUMN retired_by_id INTEGER"))
            if 'retired_reason' not in existing:
                conn.execute(text("ALTER TABLE n_false_positive ADD COLUMN retired_reason TEXT"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_false_positive_retired "
                              "ON n_false_positive (retired_at)"))
            conn.commit()

        logger.info("[MIGRATE] 085: False positive bundles are retired, not deleted. "
                    "No backfill: existing rows are live by definition.")


def _migrate_086_finding_state_version(app):
    """
    Migration 086:
    - Add n_finding.state_version.

    Lifecycle transitions were centralised in one service, which made them
    consistent but not concurrent: the guard was `session.get()` followed by a
    Python comparison, so two requests could both read `active=True`, both
    conclude their transition was valid, and both write. The loser's decision
    silently replaced the winner's, with both audit entries claiming success.
    The optional `expected_active` parameter did not close this — the production
    routes never passed it, so for real traffic there was no check at all.

    `state_version` is the transition's precondition: read at the start, and the
    commit carries `WHERE state_version = <what was read>`. A decision made
    against a state that has since moved is refused rather than applied. Unlike
    a row lock this works on SQLite too, and it needs nothing from the caller.

    Existing rows start at 0, which is correct: no transition has yet run under
    the new contract, and the first one to touch each row establishes its
    baseline. NOT NULL with a server default, so rows written by code that
    predates this column still satisfy the constraint.

    Idempotent and non-destructive. Rollback: drop the column; transitions fall
    back to having no concurrency precondition, which is the bug — roll the code
    back with it.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_finding'
                """)).fetchall()
            }

            if 'state_version' not in existing:
                conn.execute(text("ALTER TABLE n_finding "
                                  "ADD COLUMN state_version INTEGER NOT NULL DEFAULT 0"))
            conn.commit()

        logger.info("[MIGRATE] 086: Added n_finding.state_version. Existing rows start at 0; "
                    "the first transition on each row sets its baseline.")


def _migrate_087_observation_run_authority(app):
    """
    Migration 087:
    - Add n_finding_observation.run_authority and backfill it to 'authoritative'.

    "Which run is current?" had two independent answers. The import decided
    admissibility from the run position (`build_id`) and refused to let a run it
    could not place close findings; `source_provenance` sorted the observations
    itself and picked whichever it preferred. So a run the import had rejected
    as unplaceable could still be presented as the finding's current source —
    the system rejected a report and then read its code.

    This column stores the import's own verdict on the row it produced, at the
    moment it produced it, so the resolver reads the decision instead of
    re-deriving it from a preference. Only 'authoritative' and 'unordered'
    observations may speak for the finding's current state; 'unknown' and
    'superseded' rows stay in the history as evidence of what that run saw.

    Existing rows are backfilled to 'authoritative' rather than left NULL: they
    were written under the old contract, where every observation was eligible,
    and inventing a verdict that downgrades them would rewrite history we did
    not record. The reader treats NULL the same way for the same reason.

    Idempotent, nullable, no data loss. Rollback: drop the column; the resolver
    falls back to treating every observation as eligible, which is the bug —
    roll the code back with it.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_finding_observation'
                """)).fetchall()
            }

            if 'run_authority' not in existing:
                conn.execute(text("ALTER TABLE n_finding_observation "
                                  "ADD COLUMN run_authority VARCHAR(20)"))
            conn.execute(text("UPDATE n_finding_observation SET run_authority = 'authoritative' "
                              "WHERE run_authority IS NULL"))
            conn.commit()

        logger.info("[MIGRATE] 087: Added n_finding_observation.run_authority. Pre-existing "
                    "observations are recorded as authoritative — the verdict they were "
                    "written under.")


def _migrate_089_no_fix_identity_version(app):
    """
    Migration 089:
    - Add n_no_fix_auto_ra.identity_version.

    A registry check reads the package identity off the tracking row, then
    spends seconds or minutes talking to an upstream registry. If the finding's
    component version moves from 1.0 to 2.0 in that window — a reimport, an
    analyst edit — the answer coming back describes a package nobody is asking
    about any more, and the old code wrote it down anyway: the row ended up
    carrying the new identity next to a decision made against the old one.

    `identity_version` is the check's precondition. It is bumped whenever the
    identity is re-resolved from the finding, captured by the check when it
    claims the row, and re-asserted in the write that records the decision. A
    verdict reached against superseded inputs is discarded and the row is left
    due for a fresh check instead.

    Existing rows start at 0, which is correct: no identity change has yet been
    recorded under this contract, and the first re-resolution on each row
    establishes its baseline. NOT NULL with a server default, so rows written by
    code that predates the column still satisfy the constraint.

    Idempotent and non-destructive. Rollback: drop the column; checks fall back
    to having no precondition, which is the bug — roll the code back with it.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_no_fix_auto_ra'
                """)).fetchall()
            }

            if 'identity_version' not in existing:
                conn.execute(text("ALTER TABLE n_no_fix_auto_ra "
                                  "ADD COLUMN identity_version INTEGER NOT NULL DEFAULT 0"))
            conn.commit()

        logger.info("[MIGRATE] 089: Added n_no_fix_auto_ra.identity_version. Existing rows "
                    "start at 0; the first identity re-resolution sets each baseline.")


def _migrate_090_no_fix_decision_inputs(app):
    """
    Migration 090:
    - Add n_no_fix_auto_ra.decision_inputs.

    `identity_version` fenced a check against a change in the PACKAGE — name,
    ecosystem, version. That is narrower than the question it was standing in
    for. What an automatic acceptance rests on is every input the decision was
    made against: the package, the finding facts that decide eligibility (the
    mitigation text, the classification, the suppression flags, the CVE), and
    which registry answered. A mitigation edit flips eligibility without
    touching the package triple; a route change moves the authority that
    answered while the name stays identical. Both left a `confirmed_no_fix`
    standing on inputs that no longer existed.

    `decision_inputs` stores a digest of those inputs as of the check that
    established the row's evidence. A revalidation compares the digest instead
    of enumerating fields, so an input nobody thought to list still invalidates
    the decision rather than silently outliving it.

    Nullable: NULL means the row was decided before the digest was recorded.
    Such a row is treated as having unknown inputs and is re-checked rather
    than trusted — the safe reading, and the reason there is no backfill.

    Idempotent and non-destructive. Rollback: drop the column; revalidation
    falls back to comparing the package triple only, which is the bug — roll
    the code back with it.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        with engine.connect() as conn:
            existing = {
                row[0] for row in conn.execute(text("""
                    SELECT column_name FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'n_no_fix_auto_ra'
                """)).fetchall()
            }

            if 'decision_inputs' not in existing:
                conn.execute(text("ALTER TABLE n_no_fix_auto_ra "
                                  "ADD COLUMN decision_inputs TEXT"))
            conn.commit()

        logger.info("[MIGRATE] 090: Added n_no_fix_auto_ra.decision_inputs. NULL means the "
                    "row's decision inputs were never recorded; such rows are re-checked, "
                    "not trusted.")


def _migrate_092_sla_restart_anchor(app):
    """Preserve future explicit SLA restarts without inventing legacy dates."""
    from sqlalchemy import inspect, text
    with app.app_context():
        if 'sla_start_date' not in {c['name'] for c in inspect(db.engine).get_columns('n_finding')}:
            with db.engine.begin() as connection:
                connection.execute(text('ALTER TABLE n_finding ADD COLUMN sla_start_date DATE'))


def _migrate_091_ai_token_budget_and_cache(app):
    """
    Migration 091:
    - Create n_ai_token_budget and n_ai_review_cache.

    Two things the AI review path had no way to express.

    A daily token budget was a setting nobody could enforce, because enforcing
    it needs a RESERVATION and there was nowhere to hold one. A counter read,
    compared in Python and then incremented is three steps two workers can
    interleave: both see room, both spend it, and the budget is exceeded by
    whatever a concurrent burst happens to be worth. `n_ai_token_budget` holds
    the capacity so the test can live in the WHERE clause of the UPDATE that
    takes it. It also carries the call/cache/latency counters, because those
    describe the same events as the spend and keeping them in one row means
    they cannot disagree about how many calls there were.

    `n_ai_review_cache` is the answer cache AND the single-flight lease for the
    key that produces it: the first worker to claim a key calls the provider and
    the others wait rather than making the same paid call. A failed attempt
    stores no answer, so one provider hiccup cannot be cached and replayed for
    the whole TTL.

    Idempotent (CREATE TABLE IF NOT EXISTS) and additive: no existing table is
    touched and no data is rewritten. Rollback: drop both tables; budget
    enforcement and caching switch off and the review path behaves exactly as
    it did before — roll the code back with them.
    """
    with app.app_context():
        engine = db.engines.get('native') or db.engine
        big_int = 'BIGINT'
        serial = 'SERIAL PRIMARY KEY'
        with engine.connect() as conn:
            conn.execute(text(f"""
                CREATE TABLE IF NOT EXISTS n_ai_token_budget (
                    id {serial},
                    scope VARCHAR(60) NOT NULL,
                    period DATE NOT NULL,
                    reserved_tokens INTEGER NOT NULL DEFAULT 0,
                    spent_tokens INTEGER NOT NULL DEFAULT 0,
                    calls INTEGER NOT NULL DEFAULT 0,
                    cache_hits INTEGER NOT NULL DEFAULT 0,
                    cache_misses INTEGER NOT NULL DEFAULT 0,
                    needs_review INTEGER NOT NULL DEFAULT 0,
                    latency_ms_total {big_int} NOT NULL DEFAULT 0,
                    updated_at TIMESTAMP
                )
            """))
            conn.execute(text("""
                CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_budget_scope_period
                ON n_ai_token_budget (scope, period)
            """))
            conn.execute(text(f"""
                CREATE TABLE IF NOT EXISTS n_ai_review_cache (
                    id {serial},
                    cache_key VARCHAR(64) NOT NULL,
                    response_json TEXT,
                    model_used VARCHAR(200),
                    scope VARCHAR(60),
                    created_at TIMESTAMP NOT NULL,
                    expires_at TIMESTAMP,
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    claim_owner VARCHAR(80),
                    claim_expires_at TIMESTAMP
                )
            """))
            conn.execute(text("""
                CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_review_cache_key
                ON n_ai_review_cache (cache_key)
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS idx_ai_review_cache_expires
                ON n_ai_review_cache (expires_at)
            """))
            conn.commit()

        logger.info("[MIGRATE] 091: Created n_ai_token_budget and n_ai_review_cache.")


def _migrate_093_backfill_archive_named_components(app):
    """
    Migration 093:
    - Migration 046 split Dependency-Check components whose version had been
      jammed into `component_name`, but its filter was
      `component_name LIKE '%:%'` — it only ever saw the `name:version` shape.
      The other shape Dependency-Check's analyzers produce is an archive
      filename, `tomcat-embed-core-11.0.24.jar`, which contains no colon at all
      and so was never touched. Those rows kept a name with the version baked in
      and an empty `component_version`.
    - That matters because the Dependency-Check dedup identity is
      component_name + component_version + cve. A row in this shape can never
      match the same dependency parsed any other way, so the upgraded copy is
      recorded as a brand-new finding and the old one is never closed — measured
      on the dev environment 2026-09-10: 183 active findings across 28 distinct
      components sat in exactly this state.
    - The split uses `services.parsers.base.split_archive_name`, THE SAME
      function the parser now uses for new imports. If the migration split names
      its own way, it would write identities the parser can never reproduce,
      which is this defect one layer down.
    - The identity hash is recomputed for every row that changes. 046 did not do
      this, and a repaired name with a stale hash still fails to match: fixing
      the columns while leaving the hash would look like a repair and behave
      like the bug.
    """
    with app.app_context():
        from models import db
        from models.native import NativeFinding, NativeTest, NativeScanTool
        from services.dedup_service import DedupService
        from services.parsers.base import split_archive_name

        SCAN_TYPE = 'Dependency Check Scan'
        dedup = DedupService(db.session)
        batch_size = 1000
        total_fixed = 0
        last_id = 0

        while True:
            query = (
                db.session.query(NativeFinding)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
                .filter(
                    NativeScanTool.name == SCAN_TYPE,
                    db.or_(NativeFinding.component_version.is_(None),
                           NativeFinding.component_version == ''),
                    NativeFinding.id > last_id,
                )
                .order_by(NativeFinding.id.asc())
                .limit(batch_size)
            )
            # Identity restore uses the same deterministic finding-row lock.
            # Without this, migration 093 could read a stale row, wait for a
            # concurrent restore, then overwrite the restored identity using
            # the pre-restore ORM image. Locks are held through the batch
            # commit below.
            query = query.with_for_update(of=NativeFinding)

            rows = query.all()
            if not rows:
                break
            # A keyset cursor, not an offset: the rows this loop repairs stop
            # matching its own filter, so an offset would step over every row it
            # just fixed and leave a growing tail unexamined.
            last_id = rows[-1].id

            for f in rows:
                name, version = split_archive_name(f.component_name or '')
                if not version or name == (f.component_name or ''):
                    # Not an archive-shaped name. Leaving it is deliberate: a
                    # guessed version would key a real identity off a fabricated
                    # value, which is worse than an absent one.
                    continue
                f.component_name = name
                f.component_version = version
                f.hash_code = dedup.compute_hash(f, SCAN_TYPE)
                f.hash_algorithm = DedupService.HASH_ALGORITHM_VERSION
                total_fixed += 1

            db.session.commit()

        # Rows the fork already caused to be recorded twice: the repaired
        # identity now equals a row the live stream had re-imported under its
        # own id. The migration does not pick a winner — that decision belongs
        # to a scan, not to a schema change — but it must not pass over them in
        # silence either. See docs/scan-stream-identity.md.
        duplicates = db.session.execute(text("""
            SELECT COUNT(*) FROM (
                SELECT f.hash_code
                FROM n_finding f
                JOIN n_test t ON f.test_id = t.id
                JOIN n_scan_tool st ON t.scan_tool_id = st.id
                WHERE st.name = :scan_type
                  AND f.active = :active_true
                  AND f.hash_code IS NOT NULL
                GROUP BY t.environment_id, t.scan_tool_id, t.title, t.service,
                         t.branch_tag, f.hash_code
                HAVING COUNT(*) > 1
            ) AS collisions
        """), {'scan_type': SCAN_TYPE, 'active_true': True}).scalar() or 0

        logger.info(
            f"[MIGRATE] 093: Split archive-named component/version for {total_fixed} "
            f"Dependency Check finding(s) and recomputed their identity hash.")
        if duplicates:
            logger.warning(
                f"[MIGRATE] 093: {duplicates} identity(ies) are now active more than once "
                f"within a single scan stream. These are duplicates the stream fork already "
                f"created; the next scan of each stream keeps one row per identity. The copy "
                f"it closes is a reconciliation, not a fix.")


#: Every foreign key into the deletable hierarchy whose child column had no
#: index of its own, as (table, column, index name). All of these constraints
#: are ON DELETE NO ACTION, so PostgreSQL proves "nothing references this row"
#: for each deleted parent row — a sequential scan of the child table when the
#: column is unindexed. Deleting one 17k-finding product therefore read n_note
#: (78k rows) and n_finding (119k rows) end to end 17k times each and never
#: finished inside a request. Measured against the dev database 2026-09-11.
_MIGRATION_094_INDEXES = (
    ('n_finding', 'duplicate_of_id', 'ix_n_finding_duplicate_of_id'),
    ('n_note', 'finding_id', 'ix_n_note_finding_id'),
    ('n_false_positive_finding', 'finding_id', 'ix_n_false_positive_finding_finding_id'),
    ('n_risk_acceptance_finding', 'finding_id', 'ix_n_risk_acceptance_finding_finding_id'),
    ('n_finding_observation', 'test_id', 'ix_n_finding_observation_test_id'),
    ('n_pending_notification_import', 'test_import_id',
     'ix_n_pending_notification_import_test_import_id'),
    # The same defect one level up, found by the drift test rather than by
    # measurement: only one product row is deleted at a time, so these cost one
    # scan each rather than one per finding. They are here because the delete
    # also clears these tables `WHERE product_id = ?`, which the index serves.
    ('n_pending_notification', 'product_id', 'ix_n_pending_notification_product_id'),
    ('n_review_case', 'product_id', 'ix_n_review_case_product_id'),
    ('n_user_notification_pref', 'product_id', 'ix_n_user_notification_pref_product_id'),
)


def _migrate_094_index_unindexed_foreign_keys(app):
    """Index the foreign keys a delete has to check but could not look up.

    lifecycle-23 made the delete O(1) in statements; this makes each of those
    statements O(log n) in referential checks instead of O(rows). Both are
    needed — a single bulk DELETE still pays one child-table scan per deleted
    row when the referencing column is unindexed.

    Named to match what SQLAlchemy generates from the models, so a database
    built by `create_all` and one migrated here end up identical, and a
    database where these were already created by hand is left alone.
    """
    import sqlalchemy as sa
    with app.app_context():
        from models import db
        inspector = sa.inspect(db.engine)
        created = []
        for table, column, index_name in _MIGRATION_094_INDEXES:
            if not inspector.has_table(table):
                continue
            existing = {idx['name'] for idx in inspector.get_indexes(table)}
            if index_name in existing:
                continue
            with db.engine.begin() as connection:
                connection.execute(sa.text(
                    f'CREATE INDEX IF NOT EXISTS {index_name} ON {table} ({column})'))
            created.append(index_name)

        if created:
            logger.info(f"[MIGRATE] 094: Created {len(created)} foreign-key index(es): "
                        f"{', '.join(created)}.")
        else:
            logger.info("[MIGRATE] 094: All foreign-key indexes already present.")


def _migrate_095_add_product_risk_context_and_project_inheritance(app):
    """
    Migration 095:
    - Add risk context columns to n_product_type (NativeProduct):
      criticality, data_classification, compliance_scope, has_auth, external_audience, internet_accessible
    - Add inherit_risk_context column to n_product (NativeProject):
      inherit_risk_context (boolean/integer, default false/0)
    """
    import sqlalchemy as sa
    with app.app_context():
        from models import db
        inspector = sa.inspect(db.engine)

        def add_column_if_missing(table_name, col_name, col_type_sql):
            if not inspector.has_table(table_name):
                return
            existing_cols = {c['name'] for c in inspector.get_columns(table_name)}
            if col_name not in existing_cols:
                with db.engine.begin() as conn:
                    conn.execute(sa.text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type_sql}"))
                logger.info(f"[MIGRATE] 095: Added column '{col_name}' to '{table_name}'.")

        # 1. n_product_type risk context columns
        json_type = "JSON"
        bool_type = "BOOLEAN"

        add_column_if_missing("n_product_type", "criticality", "VARCHAR(50) DEFAULT NULL")
        add_column_if_missing("n_product_type", "data_classification", "VARCHAR(50) DEFAULT NULL")
        add_column_if_missing("n_product_type", "compliance_scope", f"{json_type} DEFAULT NULL")
        add_column_if_missing("n_product_type", "has_auth", f"{bool_type} DEFAULT NULL")
        add_column_if_missing("n_product_type", "external_audience", f"{bool_type} DEFAULT NULL")
        add_column_if_missing("n_product_type", "internet_accessible", f"{bool_type} DEFAULT NULL")

        # 2. n_product inherit_risk_context column
        default_val = "FALSE"
        add_column_if_missing("n_product", "inherit_risk_context", f"{bool_type} DEFAULT {default_val} NOT NULL")

        logger.info("[MIGRATE] 095: Risk context columns on n_product_type and inherit_risk_context on n_product verified.")


def _migrate_096_default_unconfigured_projects_to_risk_context_inheritance(app):
    """Make portfolio risk context the default for unconfigured projects.

    Migration 095 introduced ``inherit_risk_context`` as false for every
    existing project. That made a newly configured Product appear to have no
    effect on its existing children. Only projects carrying the historical
    default/blank context are adopted here; a project with any non-default
    local risk value remains an explicit override.

    Each project is committed together with its priority recomputation. If the
    migration is interrupted, projects not yet processed stay false and a
    retry safely resumes them instead of leaving inherited context with stale
    stored scores.

    Rollback: restore the database column default to false. Rows already
    adopted are intentionally not mass-reverted because false/default values
    cannot distinguish a historical blank from a later explicit user choice.
    They can be opted out individually in Project Settings.
    """
    import sqlalchemy as sa

    with app.app_context():
        from models import db
        from models.native import NativeProject
        from services.priority_service import recompute_findings_for_product

        with db.engine.begin() as connection:
            connection.execute(sa.text(
                'ALTER TABLE n_product ALTER COLUMN inherit_risk_context SET DEFAULT TRUE'))

        candidates = (
            db.session.query(NativeProject)
            .filter(
                NativeProject.prod_type_id.isnot(None),
                NativeProject.inherit_risk_context.is_(False),
            )
            .order_by(NativeProject.id.asc())
            .all()
        )

        adopted = 0
        recomputed = 0
        for project in candidates:
            has_non_default_context = (
                (project.criticality or 'none') != 'none' or
                (project.data_classification or 'internal') != 'internal' or
                bool(project.compliance_scope) or
                bool(project.has_auth) or
                bool(project.external_audience) or
                bool(project.internet_accessible)
            )
            if has_non_default_context:
                continue

            project.inherit_risk_context = True
            db.session.flush()
            recomputed += recompute_findings_for_product(project.id, session=db.session)
            adopted += 1

        logger.info(
            "[MIGRATE] 096: Enabled risk-context inheritance for %d unconfigured "
            "project(s) and recomputed %d finding(s).",
            adopted,
            recomputed,
        )


def _migrate_097_seed_ai_review_tiered_models(app):
    """
    Migration 097:
    - Seed default model settings for tiered AI Review:
      * AI_REVIEW_MODEL_TRIAGE: 'z-ai/glm-5.3-flash:floor' (automated verify / triage)
      * AI_REVIEW_MODEL_DECISION: 'google/gemini-3.8-flash:floor' (human review / FP / RA)
    """
    with app.app_context():
        from models import SystemSetting, db as default_db

        settings_to_seed = [
            (
                'AI_REVIEW_MODEL_TRIAGE',
                'z-ai/glm-5.3-flash:floor',
                'OpenRouter model for automated import verification & triage (default: z-ai/glm-5.3-flash:floor)',
            ),
            (
                'AI_REVIEW_MODEL_DECISION',
                'google/gemini-3.8-flash:floor',
                'OpenRouter model for FP / Risk Acceptance human decision review (default: google/gemini-3.8-flash:floor)',
            ),
        ]
        seeded = 0
        for key, val, desc in settings_to_seed:
            existing = default_db.session.get(SystemSetting, key)
            if not existing:
                env_val = os.environ.get(key)
                default_db.session.add(SystemSetting(
                    key=key,
                    value=env_val or val,
                    description=desc,
                    is_secret=False,
                ))
                seeded += 1
        if seeded:
            default_db.session.commit()
        logger.info("[MIGRATE] 097: Seeded tiered AI review model settings (triage & decision).")


def _migrate_098_seed_openrouter_max_tokens(app):
    """
    Migration 098:
    - Seed OPENROUTER_MAX_TOKENS with default '6000' in SystemSetting.
    - Seed AI_REVIEW_MAX_CONCURRENT_JOBS with default '8' in SystemSetting.
    """
    with app.app_context():
        from models import SystemSetting, db as default_db

        settings_to_seed = [
            (
                'OPENROUTER_MAX_TOKENS',
                '6000',
                'Maximum output tokens requested from OpenRouter (default: 6000; allowed: 256-65536)',
            ),
            (
                'AI_REVIEW_MAX_CONCURRENT_JOBS',
                '6',
                'Maximum concurrent AI review jobs running across the deployment (default: 6; allowed: 1-16)',
            ),
        ]
        seeded = 0
        for key, val, desc in settings_to_seed:
            existing = default_db.session.get(SystemSetting, key)
            if not existing:
                env_val = os.environ.get(key)
                default_db.session.add(SystemSetting(
                    key=key,
                    value=env_val or val,
                    description=desc,
                    is_secret=False,
                ))
                seeded += 1
            elif key == 'AI_REVIEW_MAX_CONCURRENT_JOBS' and existing.value in ('4', '8', '10', '30'):
                existing.value = '6'
                existing.description = desc
                seeded += 1
        if seeded:
            default_db.session.commit()
        logger.info("[MIGRATE] 098: Seeded AI review tokens and concurrency settings.")


def _migrate_099_default_dedup_enabled_on_n_product(app):
    """Ensure n_product.dedup_enabled defaults to TRUE in database schema."""
    import sqlalchemy as sa

    with app.app_context():
        from models import db

        with db.engine.begin() as connection:
            connection.execute(sa.text(
                'ALTER TABLE n_product ALTER COLUMN dedup_enabled SET DEFAULT TRUE'))

        logger.info("[MIGRATE] 099: Set n_product.dedup_enabled DEFAULT TRUE in schema.")


def _migrate_100_create_advisory_intel_table(app):
    """Create n_advisory_intel table and seed OSV/Advisory settings."""
    with app.app_context():
        from models import db
        from models.native import NativeAdvisoryIntel
        from models.dashboard import SystemSetting

        NativeAdvisoryIntel.__table__.create(db.engine, checkfirst=True)

        settings = [
            # Seeded off for the same reason as AI_REVIEW_ADVISORY_LOOKUP_ENABLED
            # in migration 067: the product's default posture is air-gapped, and
            # this downloads one archive per ecosystem every day. Existing
            # installations keep whatever value they hold (AIR-01).
            ('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'false',
             'Automatically sync OSV & GitHub Advisory vulnerability database daily '
             '(downloads <OSV base URL>/<ecosystem>/all.zip; requires outbound internet access)'),
            ('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'npm,pypi,maven,nuget,go',
             'Comma-separated list of ecosystems to sync from OSV (npm, pypi, maven, nuget, go)'),
        ]
        for key, val, desc in settings:
            if not db.session.get(SystemSetting, key):
                db.session.add(SystemSetting(key=key, value=val, description=desc, is_secret=False))

        db.session.commit()
        logger.info("[MIGRATE] 100: Created n_advisory_intel table and seeded advisory settings.")


def _migrate_101_rename_project_mapping_dojo_name_to_product_name(app):
    """Rename project_mapping.dojo_name column to product_name."""
    with app.app_context():
        import sqlalchemy as sa
        engine = db.engine
        inspector = sa.inspect(engine)
        if 'project_mapping' not in inspector.get_table_names():
            return

        pm_cols = [c['name'] for c in inspector.get_columns('project_mapping')]
        if 'dojo_name' in pm_cols and 'product_name' not in pm_cols:
            with engine.connect() as conn:
                try:
                    conn.execute(sa.text("ALTER TABLE project_mapping RENAME COLUMN dojo_name TO product_name"))
                    conn.commit()
                except Exception as e:
                    logger.warning(f"[MIGRATE] 101: Direct rename failed ({e}), falling back to ADD+UPDATE.")
                    conn.rollback()
                    conn.execute(sa.text("ALTER TABLE project_mapping ADD COLUMN product_name VARCHAR(255)"))
                    conn.execute(sa.text("UPDATE project_mapping SET product_name = dojo_name WHERE product_name IS NULL"))
                    conn.commit()
            logger.info("[MIGRATE] 101: Renamed project_mapping.dojo_name to product_name.")
        elif 'product_name' not in pm_cols:
            with engine.connect() as conn:
                conn.execute(sa.text("ALTER TABLE project_mapping ADD COLUMN product_name VARCHAR(255)"))
                conn.commit()
            logger.info("[MIGRATE] 101: Added product_name to project_mapping.")
        else:
            logger.info("[MIGRATE] 101: project_mapping.product_name already exists.")


def _migrate_102_seed_google_ai_studio_tiered_models(app):
    """
    Migration 102:
    - Seed default model settings for tiered Google AI Studio:
      * GOOGLE_AI_STUDIO_MODEL_TRIAGE: 'gemini-3.1-flash-lite' (automated verify / triage)
      * GOOGLE_AI_STUDIO_MODEL_DECISION: 'gemini-3.8-flash' (human review / FP / RA)
    """
    with app.app_context():
        from models import SystemSetting, db as default_db

        settings_to_seed = [
            (
                'GOOGLE_AI_STUDIO_MODEL_TRIAGE',
                'gemini-3.1-flash-lite',
                'Google AI Studio model for automated verify & triage (default: gemini-3.1-flash-lite)',
            ),
            (
                'GOOGLE_AI_STUDIO_MODEL_DECISION',
                'gemini-3.8-flash',
                'Google AI Studio model for FP / Risk Acceptance human decision review (default: gemini-3.8-flash)',
            ),
        ]
        seeded = 0
        for key, val, desc in settings_to_seed:
            existing = default_db.session.get(SystemSetting, key)
            if not existing:
                env_val = os.environ.get(key)
                default_db.session.add(SystemSetting(
                    key=key,
                    value=env_val or val,
                    description=desc,
                ))
                seeded += 1
        if seeded:
            default_db.session.commit()
            logger.info(f"[MIGRATE] 102: Seeded {seeded} Google AI Studio tiered model setting(s).")
        else:
            logger.info("[MIGRATE] 102: Google AI Studio tiered model settings already exist.")


def _migrate_103_create_taxonomy_table(app):
    """Create n_taxonomy table and seed OWASP Top 10 (2025/2021) and common CWE taxonomies."""
    with app.app_context():
        from models import db
        from models.native import NativeTaxonomy

        NativeTaxonomy.__table__.create(db.engine, checkfirst=True)

        # The OWASP rows are derived from services.standards_data, which is the
        # catalog the /standards pages render. Retyping the names and
        # descriptions here made two sources of truth, and they had already
        # drifted: this table shipped 2025's A03 and A10 as the 2021 categories.
        from services.standards_data import OWASP_TOP_10_2025, OWASP_TOP_10_2021

        seed_data = [
            ('OWASP', item['version'], item['code'], item['name'],
             item.get('summary', ''), item.get('official_url', ''))
            for catalog in (OWASP_TOP_10_2025, OWASP_TOP_10_2021)
            for item in catalog.values()
        ] + [
            # Common CWEs
            ('CWE', None, '79', 'Improper Neutralization of Input During Web Page Generation (XSS)',
             'Untrusted user input placed into output web pages without proper neutralization, leading to Cross-Site Scripting.',
             'https://cwe.mitre.org/data/definitions/79.html'),
            ('CWE', None, '89', 'Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)',
             'Untrusted user input embedded into SQL commands without parameterized queries, permitting database compromise.',
             'https://cwe.mitre.org/data/definitions/89.html'),
            ('CWE', None, '601', 'URL Redirection to Untrusted Site (Open Redirect)',
             'Application accepts untrusted input that specifies an external URL and redirects to it without validation.',
             'https://cwe.mitre.org/data/definitions/601.html'),
            ('CWE', None, '22', 'Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)',
             'External input constructs pathnames to files and directories located outside the restricted directory.',
             'https://cwe.mitre.org/data/definitions/22.html'),
            ('CWE', None, '352', 'Cross-Site Request Forgery (CSRF)',
             'Web application does not verify whether a well-formed, valid, consistent request was intentionally sent by the user.',
             'https://cwe.mitre.org/data/definitions/352.html'),
            ('CWE', None, '502', 'Deserialization of Untrusted Data',
             'Application deserializes untrusted data without verification, leading to arbitrary code execution.',
             'https://cwe.mitre.org/data/definitions/502.html'),
            ('CWE', None, '287', 'Improper Authentication',
             'Software does not properly verify actor identity before granting access.',
             'https://cwe.mitre.org/data/definitions/287.html'),
            ('CWE', None, '319', 'Cleartext Transmission of Sensitive Information',
             'Sensitive information is transmitted in cleartext over unencrypted communication channels.',
             'https://cwe.mitre.org/data/definitions/319.html'),
            ('CWE', None, '441', 'Unintended Proxy or Intermediary (Confused Deputy)',
             'Software receives a request, message, or directive from an untrusted source and acts as a proxy to perform actions.',
             'https://cwe.mitre.org/data/definitions/441.html'),
        ]

        seeded = 0
        for std, ver, code, name, desc, url in seed_data:
            existing = NativeTaxonomy.query.filter_by(standard=std, version=ver, code=code).first()
            if not existing:
                db.session.add(NativeTaxonomy(
                    standard=std,
                    version=ver,
                    code=code,
                    name=name,
                    description=desc,
                    reference_url=url,
                ))
                seeded += 1

        if seeded:
            db.session.commit()
            logger.info(f"[MIGRATE] 103: Created n_taxonomy table and seeded {seeded} taxonomy records.")
        else:
            logger.info("[MIGRATE] 103: n_taxonomy table verified, all taxonomy records already seeded.")


def _migrate_104_resync_owasp_taxonomy(app):
    """Re-sync the OWASP rows in n_taxonomy from services.standards_data.

    Migration 103 seeded these by hand and got two of the 2025 categories
    wrong: A03 was named "Software Supply Chain Failures / Injection" (Injection
    is A05) and A10 was Server-Side Request Forgery, which was folded into A01
    for 2025 — the slot belongs to Mishandling of Exceptional Conditions. 103
    only inserts rows that do not already exist, so it cannot correct an
    instance that already ran it.

    This updates in place rather than deleting and re-inserting, so the ids
    that findings and links resolve against survive.
    """
    with app.app_context():
        from models import db
        from models.native import NativeTaxonomy
        from services.standards_data import OWASP_TOP_10_2025, OWASP_TOP_10_2021

        changed = 0
        for catalog in (OWASP_TOP_10_2025, OWASP_TOP_10_2021):
            for item in catalog.values():
                row = NativeTaxonomy.query.filter_by(
                    standard='OWASP', version=item['version'], code=item['code']).first()
                desc = item.get('summary', '')
                url = item.get('official_url', '')
                if row is None:
                    db.session.add(NativeTaxonomy(
                        standard='OWASP', version=item['version'], code=item['code'],
                        name=item['name'], description=desc, reference_url=url))
                    changed += 1
                elif (row.name, row.description, row.reference_url) != (item['name'], desc, url):
                    row.name = item['name']
                    row.description = desc
                    row.reference_url = url
                    changed += 1

        if changed:
            db.session.commit()
            logger.info("[MIGRATE] 104: Re-synced %d OWASP taxonomy rows from standards_data.",
                        changed)
        else:
            logger.info("[MIGRATE] 104: OWASP taxonomy rows already match standards_data.")

        try:
            from services.taxonomy_service import TaxonomyService
            TaxonomyService.invalidate_cache()
        except Exception:
            pass


def _migrate_105_reclassify_fortify_findings_and_seed_api_taxonomy(app):
    """Reclassify Fortify findings from 'package' to 'sast' and seed OWASP API Top 10."""
    with app.app_context():
        from models import db
        from models.native import NativeFinding, NativeTest, NativeScanTool, NativeTaxonomy
        from models.dashboard import FindingClassification
        from services.standards_data import OWASP_API_TOP_10_2023
        from sqlalchemy import select

        # 1. Reclassify existing Fortify findings
        fortify_tools = db.session.query(NativeScanTool.id).filter(
            NativeScanTool.name.ilike('%fortify%')
        ).subquery()

        fortify_finding_ids = db.session.query(NativeFinding.id).join(
            NativeTest, NativeFinding.test_id == NativeTest.id
        ).filter(
            NativeTest.scan_tool_id.in_(select(fortify_tools))
        ).subquery()

        updated_count = db.session.query(FindingClassification).filter(
            FindingClassification.finding_id.in_(select(fortify_finding_ids)),
            FindingClassification.source_type == 'package'
        ).update({FindingClassification.source_type: 'sast'}, synchronize_session=False)

        # 2. Seed OWASP API Top 10 2023
        api_added = 0
        for item in OWASP_API_TOP_10_2023.values():
            row = NativeTaxonomy.query.filter_by(
                standard='OWASP', version=item['version'], code=item['code']).first()
            desc = item.get('summary', '')
            url = item.get('official_url', '')
            if row is None:
                db.session.add(NativeTaxonomy(
                    standard='OWASP', version=item['version'], code=item['code'],
                    name=item['name'], description=desc, reference_url=url))
                api_added += 1
            elif (row.name, row.description, row.reference_url) != (item['name'], desc, url):
                row.name = item['name']
                row.description = desc
                row.reference_url = url
                api_added += 1

        db.session.commit()
        logger.info("[MIGRATE] 105: Reclassified %d Fortify findings to 'sast', seeded/updated %d OWASP API taxonomy items.",
                    updated_count, api_added)

        try:
            from services.taxonomy_service import TaxonomyService
            TaxonomyService.invalidate_cache()
        except Exception:
            pass


def _migrate_106_backfill_owasp_tags_from_cwe(app):
    """Backfill OWASP Top 10 (2025 & 2021) tags onto existing NativeFinding rows based on finding.cwe."""
    with app.app_context():
        from models import db
        from models.native import NativeFinding
        from services.standards_data import get_owasp_tags_for_cwe

        batch_size = 1000
        total_updated = 0
        last_id = 0

        while True:
            rows = (
                db.session.query(NativeFinding)
                .filter(
                    NativeFinding.cwe.isnot(None),
                    NativeFinding.id > last_id
                )
                .order_by(NativeFinding.id.asc())
                .limit(batch_size)
                .all()
            )
            if not rows:
                break

            last_id = rows[-1].id
            batch_updated = 0

            for finding in rows:
                owasp_tags = get_owasp_tags_for_cwe(finding.cwe)
                if not owasp_tags:
                    continue

                current_tags = list(finding.tags or [])
                new_tags = [t for t in owasp_tags if t not in current_tags]
                if new_tags:
                    finding.tags = current_tags + new_tags
                    batch_updated += 1
                    total_updated += 1

            if batch_updated > 0:
                db.session.commit()

        db.session.commit()
        logger.info("[MIGRATE] 106: Backfilled OWASP Top 10 tags for %d finding(s).", total_updated)


def _migrate_107_reset_misrouted_maven_prefix_nofix(app):
    """Invalidate unresolved decisions produced by Maven prefix expansion.

    Before migration 107, a Maven prefix route ending in ``:`` could turn any
    bare artifact into a fabricated coordinate.  Discover the affected
    namespaces from configured routes rather than baking one customer's group
    ID into application code.  Only rows without an acceptance are reset:
    changing an active acceptance requires evidence and must not be smuggled
    into a data-cleanup migration.

    Clearing the pinned profile, evidence, retry schedule, and decision-input
    fingerprint is as important as changing the package name.  Otherwise the
    next sweep can remain pinned to the same private registry or trust evidence
    gathered for the fabricated identity.
    """
    with app.app_context():
        from models import db
        from models.native import NativeNoFixAutoRA, NativePackageRegistryRoute

        routes = (
            db.session.query(NativePackageRegistryRoute)
            .filter(
                NativePackageRegistryRoute.ecosystem == 'maven',
                NativePackageRegistryRoute.match_type == 'prefix',
            )
            .all()
        )
        prefix_routes = [
            ((route.pattern or '').strip(), route.registry_id)
            for route in routes
            if (route.pattern or '').strip().endswith(':')
        ]
        if not prefix_routes:
            logger.info("[MIGRATE] 107: No Maven namespace prefix routes found.")
            return

        registry_ids = {registry_id for _prefix, registry_id in prefix_routes}
        rows = (
            db.session.query(NativeNoFixAutoRA)
            .filter(
                NativeNoFixAutoRA.ecosystem == 'maven',
                NativeNoFixAutoRA.status.in_(('check_failed', 'pending')),
                NativeNoFixAutoRA.risk_acceptance_id.is_(None),
                db.or_(
                    NativeNoFixAutoRA.registry_profile_id.is_(None),
                    NativeNoFixAutoRA.registry_profile_id.in_(registry_ids),
                ),
            )
            .all()
        )
        count = 0
        for row in rows:
            matching = [
                prefix for prefix, registry_id in prefix_routes
                if (row.registry_profile_id is None
                    or registry_id == row.registry_profile_id)
                and (row.package_name or '').startswith(prefix)
                and len(row.package_name or '') > len(prefix)
            ]
            if not matching:
                continue

            # Prefer the most specific namespace if routes overlap.
            prefix = max(matching, key=len)
            bare_artifact = row.package_name[len(prefix):]
            row.package_name = bare_artifact
            row.ecosystem = 'unknown'
            row.status = 'pending'
            row.registry_profile_id = None
            row.outcome = None
            row.outcome_reason = None
            row.outcome_evidence = None
            row.decision_inputs = None
            row.last_success_at = None
            row.next_check_at = None
            row.failure_streak = 0
            row.revalidation_passes = 0
            row.skip_reason = None
            row.last_check_error = None
            row.identity_version = (row.identity_version or 0) + 1
            count += 1

        db.session.commit()
        logger.info(
            "[MIGRATE] 107: Reset %d unresolved Maven-prefix No-Fix Auto RA row(s) "
            "to pending/unknown for re-resolution.",
            count,
        )


def _migrate_108_create_manual_scan_tables(app):
    """Create the manual-scan tables and seed their settings.

    The tables are the Phase 01 contract of the manual scan feature: a durable
    job/task/report/receipt model whose callback identity is explicit rather
    than inferred, an active-slot table that makes "one active job per
    Environment" a database guarantee instead of a check-then-insert race, and
    a job-scoped callback credential that is deliberately separate from
    `api_token`.

    `MANUAL_SCAN_ENABLED` is seeded false: the feature is inert until a
    deployment turns it on, which is the rollout contract in the plan
    (01-04 acceptance first, then a limited set of projects).
    """
    with app.app_context():
        from models import db
        from models.dashboard import SystemSetting
        from models.manual_scan import (
            ManualScanJob, ManualScanTask, ManualScanReport,
            ManualScanCredential, ManualScanActiveSlot,
        )

        for model in (ManualScanJob, ManualScanTask, ManualScanReport,
                      ManualScanCredential, ManualScanActiveSlot):
            model.__table__.create(db.engine, checkfirst=True)

        settings = [
            ('MANUAL_SCAN_ENABLED', 'false',
             'Enable manual (on-demand) scans from the Environment list. Off by default; '
             'turning it off stops new enqueues and dispatches, it does not stop running jobs.'),
            # MANUAL_SCAN_NAMESPACE is not seeded (OSS-01 P4h): a fresh installation names its runner namespace in
            # Settings, and until it does manual scans report not ready. A database that already applied this
            # migration keeps the row it was given; nothing here touches it.
            ('MANUAL_SCAN_MAX_CONCURRENT_JOBS', '2',
             'Maximum number of manual scan Jobs dispatched at the same time across all Environments.'),
            ('MANUAL_SCAN_QUEUE_LIMIT', '20',
             'Maximum number of queued (not yet dispatched) manual scan jobs before enqueue is refused.'),
            ('MANUAL_SCAN_JOB_TIMEOUT_MINUTES', '60',
             'Wall-clock budget for one manual scan job; the Kubernetes Job activeDeadlineSeconds and the '
             'DB deadline are both derived from it.'),
            ('MANUAL_SCAN_CALLBACK_GRACE_MINUTES', '10',
             'How long after the runner pod is gone a missing report is still given a chance to arrive '
             'before the job is declared failed.'),
            ('MANUAL_SCAN_REPORT_MAX_BYTES', '67108864',
             'Maximum accepted size of one uploaded scan report (bytes).'),
            ('MANUAL_SCAN_REPORT_RETENTION_DAYS', '30',
             'How long received report receipts and their provenance are retained for auditing.'),
            ('MANUAL_SCAN_MAX_ATTEMPTS', '2',
             'Bounded retry budget for one manual scan job (1 = no retry).'),
            ('MANUAL_SCAN_LEASE_SECONDS', '300',
             'Dispatch lease duration; a worker that dies without releasing it loses the job to reconcile.'),
            ('MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS', '120',
             'How often the reconcile sweep looks for jobs to adopt, time out or clean up.'),
            ('MANUAL_SCAN_SCANNERS', 'Trivy',
             'Comma-separated list of scanners a manual scan may run.'),
            ('MANUAL_SCAN_SERVICE_TAG', 'manual-scan',
             'Value of the `service` stream field for manual scans; keeps the manual scan stream '
             'distinct from any CI stream for the same environment and scanner.'),
        ]
        for key, val, desc in settings:
            if not db.session.get(SystemSetting, key):
                db.session.add(SystemSetting(key=key, value=val, description=desc,
                                             is_secret=False))

        db.session.commit()
        logger.info("[MIGRATE] 108: Created manual scan tables and seeded manual scan settings.")


def _migrate_109_requeue_scanner_version_fp_reviews(app):
    """Re-evaluate FP reviews blocked only by a missing advisory identity.

    Before the scanner-version evidence fix, a strict structured AI verdict
    could correctly reject an SCA false positive from ``installed < fixed``
    and still be downgraded to manual review solely because GitHub's advisory
    API had not identified the package ecosystem. Those jobs are terminal, so
    fixing the guard alone would never revisit them. Requeue only that narrow
    shape; malformed/model-uncertain reviews and Security Admin decisions stay
    untouched.
    """
    with app.app_context():
        from datetime import datetime, timezone
        from models import db
        from models.dashboard import AIReview, AIReviewJob
        from models.native import NativeFinding
        from services.ai_review_service import _scanner_fix_evidence_confirms_affected_version

        rows = (
            db.session.query(AIReview, AIReviewJob, NativeFinding)
            .join(AIReviewJob, AIReviewJob.review_id == AIReview.id)
            .join(NativeFinding, NativeFinding.id == AIReview.finding_id)
            .filter(
                AIReview.status_type == 'false_p',
                AIReview.verdict == 'needs_review',
                AIReview.parse_mode == 'strict_json',
                AIReview.confidence.isnot(None),
                AIReview.confidence >= 0.95,
                AIReview.evidence_quality.in_(['authoritative', 'corroborated']),
                AIReview.missing_evidence_json.like(
                    '%dependency package was not matched by a reviewed advisory%'),
                AIReviewJob.status == AIReviewJob.STATUS_MANUAL_REVIEW,
                AIReviewJob.is_sec_admin.is_(False),
                NativeFinding.false_p.is_(True),
            )
            .all()
        )
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        requeued = 0
        for review, job, finding in rows:
            if not _scanner_fix_evidence_confirms_affected_version(finding):
                continue
            # Preserve the old needs_review row as audit history. The job owns
            # a fresh placeholder, just like an explicit UI retry does.
            replacement = AIReview(
                finding_id=review.finding_id,
                status_type=review.status_type,
                user_email=review.user_email,
                user_name=review.user_name,
                verdict='pending',
                reasoning=(
                    'Re-evaluating the False Positive decision with the scanner-provided '
                    'installed and fixed versions.'),
                reverted=False,
                created_at=now,
            )
            db.session.add(replacement)
            db.session.flush()

            job.review_id = replacement.id
            job.status = AIReviewJob.STATUS_QUEUED
            job.attempts = 0
            job.next_attempt_at = now
            job.lease_owner = None
            job.lease_expires_at = None
            job.last_error = None
            job.finished_at = None
            job.updated_at = now
            requeued += 1

        db.session.commit()
        logger.info(
            '[MIGRATE] 109: Requeued %d scanner-version-backed FP review(s).',
            requeued,
        )


def _migrate_110_add_manual_scan_report_artifact(app):
    """Add artifact_data column to manual_scan_report table."""
    with app.app_context():
        engine = db.engine
        with engine.begin() as conn:
            conn.execute(db.text(
                "ALTER TABLE manual_scan_report ADD COLUMN IF NOT EXISTS artifact_data TEXT;"
            ))
        logger.info('[MIGRATE] 110: Added artifact_data to manual_scan_report table.')


def _migrate_111_restore_indexes_missing_on_upgraded_schemas(app):
    """Create two indexes that only ever existed on freshly installed schemas.

    Found by the DB-01 upgrade rehearsal: installing an old release and running
    the migration chain forward produces a schema whose columns match a fresh
    install exactly, but whose indexes do not. `ix_n_no_fix_auto_ra_next_check_at`
    and `ix_n_test_import_artifact_hash` come from the model definitions, so
    `create_all()` builds them on a new database, while the migrations that added
    those columns used a bare ADD COLUMN and never created the index. Every
    installation upgraded from an older release is therefore missing both, and
    both columns sit on query paths.

    Indexes only. The same comparison found two missing foreign keys
    (`n_false_positive.retired_by_id` and `n_finding.verified_by_id`, both to
    `n_app_user.id`) and they are deliberately NOT added here: putting a
    constraint on an existing table requires an orphan-row scan against real
    data first, and if orphans exist that is a data decision, not a migration.

    IF NOT EXISTS makes this a no-op on a fresh install and on re-runs. Plain
    CREATE INDEX rather than CONCURRENTLY, because the migration runner holds a
    transaction; the tables are small enough (tens of thousands of rows) that
    the write lock is brief.
    """
    with app.app_context():
        engine = db.engine
        with engine.begin() as conn:
            conn.execute(db.text(
                "CREATE INDEX IF NOT EXISTS ix_n_no_fix_auto_ra_next_check_at "
                "ON n_no_fix_auto_ra (next_check_at);"
            ))
            conn.execute(db.text(
                "CREATE INDEX IF NOT EXISTS ix_n_test_import_artifact_hash "
                "ON n_test_import (artifact_hash);"
            ))
        logger.info('[MIGRATE] 111: Ensured indexes that upgraded schemas were missing.')


def _migrate_112_restore_foreign_keys_missing_on_upgraded_schemas(app):
    """Add the two foreign keys that only exist on freshly installed schemas.

    Counterpart to migration 111. The DB-01 upgrade rehearsal compared a schema
    built from release 7e216a2 and brought forward against a fresh install: the
    columns matched exactly, but `n_false_positive.retired_by_id` and
    `n_finding.verified_by_id` had no foreign key to `n_app_user.id`. Both come
    from the model definitions, so `create_all()` builds them on a new database,
    while the migrations that added the columns used a bare ADD COLUMN.

    Orphan rows were measured on two independent installations before this was
    written -- a local one at migration level 110 with 88,791 findings, and the
    production cluster with 120,248 -- and both reported zero. In both, the
    columns are almost entirely NULL, so the constraint is preventive: it stops
    a future write from pointing at a user that does not exist.

    Because production may differ from both, this does NOT assume the scan
    result. It re-counts orphans first and, if it finds any, leaves the table
    alone and logs what it found. A migration must not be the place where
    someone's data gets deleted or a deploy dies; that is a decision for a human
    looking at the rows.
    """
    targets = (
        ('n_false_positive', 'retired_by_id',
         'fk_n_false_positive_retired_by_id_n_app_user'),
        ('n_finding', 'verified_by_id',
         'fk_n_finding_verified_by_id_n_app_user'),
    )
    with app.app_context():
        engine = db.engine
        for table, column, constraint in targets:
            with engine.begin() as conn:
                exists = conn.execute(db.text(
                    "SELECT count(*) FROM information_schema.columns "
                    "WHERE table_schema = current_schema() "
                    "AND table_name = :t AND column_name = :c"),
                    {'t': table, 'c': column}).scalar()
                if not exists:
                    logger.info(f'[MIGRATE] 112: {table}.{column} yok, atlandi.')
                    continue

                already = conn.execute(db.text(
                    "SELECT count(*) FROM information_schema.table_constraints tc "
                    "JOIN information_schema.key_column_usage k "
                    "  ON tc.constraint_name = k.constraint_name "
                    " AND tc.table_schema = k.table_schema "
                    "WHERE tc.table_schema = current_schema() "
                    "AND tc.constraint_type = 'FOREIGN KEY' "
                    "AND k.table_name = :t AND k.column_name = :c"),
                    {'t': table, 'c': column}).scalar()
                if already:
                    logger.info(f'[MIGRATE] 112: {table}.{column} zaten FK tutuyor.')
                    continue

                orphans = conn.execute(db.text(
                    f'SELECT count(*) FROM "{table}" c '
                    f'WHERE c."{column}" IS NOT NULL AND NOT EXISTS '
                    f'(SELECT 1 FROM n_app_user p WHERE p.id = c."{column}")')).scalar()
                if orphans:
                    logger.warning(
                        f'[MIGRATE] 112: {table}.{column} icin {orphans} yetim satir '
                        f'bulundu; foreign key EKLENMEDI. Bu bir veri karari: satirlar '
                        f'temizlenip migration yeniden kosulmali.')
                    continue

                conn.execute(db.text(
                    f'ALTER TABLE "{table}" ADD CONSTRAINT {constraint} '
                    f'FOREIGN KEY ("{column}") REFERENCES n_app_user (id)'))
                logger.info(f'[MIGRATE] 112: {table}.{column} -> n_app_user.id eklendi.')


def _migrate_113_create_manual_scan_log_archive(app):
    """Create the bounded, masked runner log archive table."""
    with app.app_context():
        from models.manual_scan import ManualScanLogArchive
        from models.dashboard import SystemSetting
        ManualScanLogArchive.__table__.create(db.engine, checkfirst=True)
        if not db.session.get(SystemSetting, 'MANUAL_SCAN_LOG_RETENTION_DAYS'):
            db.session.add(SystemSetting(
                key='MANUAL_SCAN_LOG_RETENTION_DAYS', value='30', is_secret=False,
                description='Retention period for masked runner log archives.'))
        db.session.commit()
        logger.info('[MIGRATE] 113: Created manual_scan_log_archive.')


def _migrate_114_create_scan_schedule(app):
    """Create project-level recurring scan definitions."""
    with app.app_context():
        from models.manual_scan import ScanSchedule
        ScanSchedule.__table__.create(db.engine, checkfirst=True)
        logger.info('[MIGRATE] 114: Created scan_schedule.')


def _migrate_115_add_manual_scan_report_reactivated_count(app):
    """Add findings_reactivated to manual_scan_report.

    The Scan detail finding summary reads it from the receipt (the same
    place findings_new/findings_closed already come from), but only those
    two were ever added to the table -- the route crashed with
    AttributeError on every job detail page the moment it shipped.
    """
    with app.app_context():
        engine = db.engine
        with engine.begin() as conn:
            conn.execute(db.text(
                "ALTER TABLE manual_scan_report ADD COLUMN IF NOT EXISTS findings_reactivated INTEGER;"
            ))
        logger.info('[MIGRATE] 115: Added findings_reactivated to manual_scan_report table.')


def _migrate_116_expand_ai_review_flow_for_ra_precheck(app):
    """Make room for the explicit ``risk_accepted_precheck`` flow name."""
    with app.app_context():
        engine = db.engine
        with engine.begin() as conn:
            conn.execute(db.text(
                "ALTER TABLE ai_review ALTER COLUMN status_type TYPE VARCHAR(40);"
            ))
            conn.execute(db.text(
                "ALTER TABLE ai_review_job ALTER COLUMN flow TYPE VARCHAR(40);"
            ))
        logger.info('[MIGRATE] 116: Expanded AI review flow columns for RA prechecks.')


def _migrate_117_drop_unsupported_owasp_edition_tags(app):
    """Remove OWASP tags for editions this application has no catalog for.

    OWASP renumbers its categories between editions: 2017's A01 is Injection,
    2021's and 2025's A01 is Broken Access Control. Semgrep tags a rule with
    every edition it knows, so findings arrived carrying OWASP-A01:2017
    alongside the correct OWASP-A03:2021/OWASP-A05:2025 -- and the category
    pages matched on `OWASP-<code>:%` without the edition, which filed 58
    active findings under a category that means something else entirely (SQL
    Injection counted on the Broken Access Control page).

    The query is fixed separately; this removes the unusable tags themselves
    so a future edition-blind match cannot reintroduce the same fault. Nothing
    is lost: the same rules already wrote the correct current-edition tags.
    `tags` is not part of any dedup hash field list, so rewriting it cannot
    fork a finding on reimport.
    """
    with app.app_context():
        from models.native import NativeFinding
        from services.standards_data import is_supported_owasp_tag

        batch_size = 1000
        last_id = 0
        total_findings = 0
        total_tags = 0

        while True:
            rows = (
                db.session.query(NativeFinding)
                .filter(NativeFinding.id > last_id)
                .filter(NativeFinding.tags.cast(db.String).ilike('%OWASP-%'))
                .order_by(NativeFinding.id.asc())
                .limit(batch_size)
                .all()
            )
            if not rows:
                break
            last_id = rows[-1].id

            changed = 0
            for finding in rows:
                current = list(finding.tags or [])
                kept = [t for t in current
                        if 'OWASP-' not in str(t).upper() or is_supported_owasp_tag(t)]
                if len(kept) != len(current):
                    total_tags += len(current) - len(kept)
                    finding.tags = kept
                    changed += 1
                    total_findings += 1
            if changed:
                db.session.commit()

        db.session.commit()
        logger.info('[MIGRATE] 117: Dropped %d unsupported-edition OWASP tag(s) from %d finding(s).',
                    total_tags, total_findings)


def _migrate_118_backfill_owasp_tags_from_cwe(app):
    """Backfill missing curated OWASP Top 10 (2025 & 2021) tags onto existing NativeFinding rows based on finding.cwe."""
    with app.app_context():
        from models.native import NativeFinding
        from services.standards_data import get_owasp_tags_for_cwe

        batch_size = 1000
        total_updated = 0
        last_id = 0

        while True:
            rows = (
                db.session.query(NativeFinding)
                .filter(
                    NativeFinding.cwe.isnot(None),
                    NativeFinding.id > last_id
                )
                .order_by(NativeFinding.id.asc())
                .limit(batch_size)
                .all()
            )
            if not rows:
                break

            last_id = rows[-1].id
            batch_updated = 0

            for finding in rows:
                owasp_tags = get_owasp_tags_for_cwe(finding.cwe)
                if not owasp_tags:
                    continue

                current_tags = list(finding.tags or [])
                new_tags = [t for t in owasp_tags if t not in current_tags]
                if new_tags:
                    finding.tags = current_tags + new_tags
                    batch_updated += 1
                    total_updated += 1

            if batch_updated > 0:
                db.session.commit()

        db.session.commit()
        logger.info("[MIGRATE] 118: Backfilled missing curated OWASP tags for %d finding(s).", total_updated)


def _migrate_119_add_audit_actor_type(app):
    """Separate principal type from a human's authorization role.

    Historical rows are classified only from facts already stored on the
    audit row. In particular, an ``unknown`` review-case actor stays anonymous;
    the migration does not guess an identity or project today's role backward.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            columns = {column['name'] for column in inspect(conn).get_columns('audit_log')}
            if 'actor_type' not in columns:
                conn.execute(text(
                    "ALTER TABLE audit_log ADD COLUMN actor_type VARCHAR(20)"
                ))
            conn.execute(text("""
                UPDATE audit_log
                   SET actor_type = CASE
                       WHEN user_role = 'api_token' THEN 'api_token'
                       WHEN user_role = 'system' THEN 'system'
                       WHEN user_id IS NOT NULL THEN 'human'
                       ELSE 'anonymous'
                   END
                 WHERE actor_type IS NULL OR actor_type = ''
            """))
            conn.execute(text(
                "ALTER TABLE audit_log ALTER COLUMN actor_type SET DEFAULT 'anonymous'"
            ))
            conn.execute(text(
                "ALTER TABLE audit_log ALTER COLUMN actor_type SET NOT NULL"
            ))
        logger.info('[MIGRATE] 119: Added and backfilled audit_log.actor_type.')


def _migrate_120_add_import_actor_provenance(app):
    """Persist safe actor snapshots for audit events and scan imports.

    Existing rows deliberately remain NULL: token identity cannot be recovered
    from an artifact hash, client label or current token inventory without
    inventing history. Token hashes and raw credentials are never copied.
    """
    columns = {
        'audit_log': {
            'api_token_id': 'INTEGER',
            'api_token_prefix': 'VARCHAR(12)',
        },
        'n_test_import': {
            'import_channel': 'VARCHAR(40)',
            'initiator_type': 'VARCHAR(20)',
            'initiator_user_id': 'VARCHAR(100)',
            'initiator_name': 'VARCHAR(255)',
            'initiator_email': 'VARCHAR(255)',
            'api_token_id': 'INTEGER',
            'api_token_prefix': 'VARCHAR(12)',
            'executor_name': 'VARCHAR(100)',
        },
        'manual_scan_job': {
            'requested_by_role': 'VARCHAR(20)',
            'requested_by_actor_type': 'VARCHAR(20)',
            'requested_by_token_id': 'INTEGER',
            'requested_by_token_prefix': 'VARCHAR(12)',
        },
    }
    with app.app_context():
        with db.engine.begin() as conn:
            inspector = inspect(conn)
            for table_name, additions in columns.items():
                existing = {
                    column['name']
                    for column in inspector.get_columns(table_name)
                }
                for column_name, column_type in additions.items():
                    if column_name not in existing:
                        conn.execute(text(
                            f'ALTER TABLE {table_name} '
                            f'ADD COLUMN {column_name} {column_type}'
                        ))
        logger.info('[MIGRATE] 120: Added nullable scan-import actor provenance.')


def _migrate_121_add_audit_write_failure_health(app):
    """Make loss of best-effort audit events visible to operators."""
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS audit_write_failure (
                    id SERIAL PRIMARY KEY,
                    occurred_at TIMESTAMP NOT NULL,
                    action VARCHAR(100) NOT NULL,
                    target_type VARCHAR(100),
                    target_id VARCHAR(255),
                    actor_type VARCHAR(20) NOT NULL DEFAULT 'anonymous',
                    error TEXT NOT NULL
                )
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS ix_audit_write_failure_occurred_at
                    ON audit_write_failure (occurred_at)
            """))
        logger.info('[MIGRATE] 121: Added audit write failure health telemetry.')


def _migrate_122_canonicalize_advisory_ecosystems(app):
    """ADV-01: rewrite GitHub ecosystem aliases in n_advisory_intel to OSV's names.

    Rows from live GitHub lookups were stored as `pip`/`composer`/`rust`/...,
    rows from the OSV sync as `pypi`/`packagist`/`crates.io`/..., and readers
    now ask only for the canonical name. For each alias: where the canonical
    twin already exists (same advisory, CVE, package) the alias row is deleted
    -- updating it would violate uq_advisory_cve_package -- otherwise it is
    renamed. `cve` is nullable and NULLs never collide in a unique index, so the
    twin test uses IS NOT DISTINCT FROM or it would miss CVE-less duplicates.

    Safe to run again: it only touches rows still spelled with an alias, and
    since this change the writer never produces one.
    """
    from services.advisory_ecosystems import github_aliases
    with app.app_context():
        with db.engine.begin() as conn:
            if not inspect(conn).has_table('n_advisory_intel'):
                return
            deleted = renamed = 0
            for alias, canonical in github_aliases():
                deleted += conn.execute(text("""
                    DELETE FROM n_advisory_intel a
                    WHERE a.ecosystem = :alias
                      AND EXISTS (
                        SELECT 1 FROM n_advisory_intel c
                        WHERE c.ecosystem = :canonical
                          AND c.advisory_id = a.advisory_id
                          AND c.cve IS NOT DISTINCT FROM a.cve
                          AND c.package_name = a.package_name)
                """), {'alias': alias, 'canonical': canonical}).rowcount
                renamed += conn.execute(text(
                    "UPDATE n_advisory_intel SET ecosystem = :canonical WHERE ecosystem = :alias"
                ), {'alias': alias, 'canonical': canonical}).rowcount
        logger.info('[MIGRATE] 122: advisory ecosystems canonical -- %s alias duplicate(s) removed, '
                    '%s row(s) renamed.', deleted, renamed)


def _migrate_123_add_audit_log_query_indexes(app):
    """Indexes for the audit log list, its filters and the CSV export (AUDIT-06).

    Chosen from EXPLAIN ANALYZE on 25,000 synthetic rows
    (internal review evidence AUDIT-06):
    - (timestamp DESC, id DESC) serves the default page and every filter that
      keeps many rows: the planner walks it and stops after 100. It chose this
      index even for the action and actor_type filters, so those two columns
      get no index of their own; they would only add write cost to every audit
      insert.
    - api_token_id, partial: most rows have no token.
    - (target_type, target_id) for "everything about this object".

    Plain CREATE INDEX, not CONCURRENTLY: the runner holds its advisory-lock
    connection open, and CONCURRENTLY waits for every older transaction, so it
    could wait on the runner itself. The lock this takes blocks audit writes
    for the build; lock_timeout bounds how long it may queue behind a long
    transaction first. If it times out, the migration is not recorded and runs
    again on the next boot. IF NOT EXISTS makes a re-run a no-op.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS ix_audit_log_timestamp_id
                    ON audit_log (timestamp DESC, id DESC)
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS ix_audit_log_api_token_id
                    ON audit_log (api_token_id) WHERE api_token_id IS NOT NULL
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS ix_audit_log_target
                    ON audit_log (target_type, target_id)
            """))
        logger.info('[MIGRATE] 123: Added audit log timestamp, token and target indexes.')


def _migrate_124_create_finding_advisory_verdict(app):
    """Create n_finding_advisory_verdict table for deterministic package identity verdicts."""
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_finding_advisory_verdict (
                    finding_id INTEGER PRIMARY KEY REFERENCES n_finding(id) ON DELETE CASCADE,
                    ecosystem VARCHAR(50),
                    package_name VARCHAR(255),
                    cve VARCHAR(50),
                    verdict VARCHAR(50) NOT NULL,
                    advisory_ids JSON,
                    advisory_packages JSON,
                    relocated_to_finding_ids JSON,
                    advisory_data_as_of TIMESTAMP,
                    computed_at TIMESTAMP NOT NULL DEFAULT (NOW() AT TIME ZONE 'utc'),
                    human_action VARCHAR(50),
                    human_action_by_id VARCHAR(100),
                    human_action_at TIMESTAMP,
                    human_action_notes TEXT
                )
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS ix_finding_adv_verdict_cve
                    ON n_finding_advisory_verdict (cve)
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS ix_finding_adv_verdict_verdict
                    ON n_finding_advisory_verdict (verdict)
            """))
            conn.execute(text("""
                CREATE INDEX IF NOT EXISTS ix_finding_adv_verdict_eco
                    ON n_finding_advisory_verdict (ecosystem)
            """))
        logger.info('[MIGRATE] 124: Created n_finding_advisory_verdict table and indexes.')


def _migrate_125_correct_unverified_authoritative_mismatch_labels(app):
    """Downgrade ai_review rows the model labeled 'authoritative' without our backing.

    services/ai_review_service.py::_apply_structured_result persisted
    evidence_quality/reason_code straight from the model's structured output,
    with no check against the advisory evidence actually supplied to it. The
    model can (and did, 378 times as of 2026-09-25 -- finding #160315 is the
    one that surfaced it) claim evidence_quality='authoritative' for
    reason_code='advisory_package_mismatch' from its own general-knowledge
    reasoning even when advisory_evidence['machine_verified_package_mismatch']
    was false -- the prompt tells it not to invent facts in that case, but
    nothing enforced it. 'authoritative' for this reason_code is a claim about
    OUR local advisory database, not the model's own knowledge.

    The code now refuses to persist that combination going forward (see the
    guard added next to `review.machine_verified` there); this corrects the
    rows written before that fix. WHERE targets exactly the bug's signature —
    the fixed code can never produce this combination again, so a second run
    finds zero rows and is a no-op.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            result = conn.execute(text("""
                UPDATE ai_review
                   SET evidence_quality = 'inferred'
                 WHERE reason_code = 'advisory_package_mismatch'
                   AND evidence_quality = 'authoritative'
                   AND machine_verified = false
            """))
        logger.info('[MIGRATE] 125: Downgraded %d ai_review row(s) claiming an unverified '
                    'authoritative advisory package mismatch.', result.rowcount)


def _migrate_126_create_sla_outcome_freeze(app):
    """Create the frozen SLA outcome table and its watermark (MTQ-06).

    Schema only, no backfill: the first run of the daily freeze job records
    past deadlines and marks them ``reconstructed``. Safe to run again.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_sla_outcome (
                    id SERIAL PRIMARY KEY,
                    finding_id INTEGER NOT NULL REFERENCES n_finding(id) ON DELETE CASCADE,
                    deadline DATE NOT NULL,
                    severity VARCHAR(20) NOT NULL,
                    project_id INTEGER NOT NULL,
                    environment_id INTEGER NOT NULL,
                    met BOOLEAN NOT NULL,
                    source VARCHAR(20) NOT NULL DEFAULT 'frozen',
                    frozen_at TIMESTAMP NOT NULL DEFAULT (NOW() AT TIME ZONE 'utc'),
                    CONSTRAINT uq_sla_outcome_finding_deadline UNIQUE (finding_id, deadline)
                )
            """))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_sla_outcome_deadline ON n_sla_outcome (deadline)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_sla_outcome_project_id ON n_sla_outcome (project_id)"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_sla_outcome_watermark (
                    id INTEGER PRIMARY KEY,
                    frozen_through DATE NOT NULL,
                    first_frozen_on DATE NOT NULL,
                    updated_at TIMESTAMP NOT NULL DEFAULT (NOW() AT TIME ZONE 'utc')
                )
            """))
        logger.info('[MIGRATE] 126: Created n_sla_outcome and n_sla_outcome_watermark.')


def _migrate_127_reclassify_dast_and_secret_findings(app):
    """Reclassify stored findings for DAST, secret, and license scanners (FDI-01).

    Prior to FDI-01, FindingClassification only knew 'os', 'package', and 'sast'.
    ZAP, Burp, Nikto, Nuclei, secret scanners and tagged Trivy results fell into
    an older class. This reclassifies auto-classified rows using the same
    DAST -> secret -> license precedence as the runtime classifier, excluding
    any rows explicitly manually classified via
    audit_log (action = 'classify_finding').
    Safe to re-run (idempotent).
    """
    with app.app_context():
        with db.engine.begin() as conn:
            # Reclassify DAST scanners or URL paths
            conn.execute(text("""
                UPDATE finding_classification fc
                   SET source_type = 'dast'
                  FROM n_finding f
                  JOIN n_test t ON f.test_id = t.id
                  JOIN n_scan_tool st ON t.scan_tool_id = st.id
                 WHERE fc.finding_id = f.id
                   AND fc.source_type IN ('os', 'package')
                   AND (
                       LOWER(st.name) ~ '(zap|dast|burp|nikto|nuclei)'
                       OR LOWER(COALESCE(f.file_path, '')) LIKE 'http://%'
                       OR LOWER(COALESCE(f.file_path, '')) LIKE 'https://%'
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM audit_log a
                        WHERE a.action = 'classify_finding'
                          AND a.target_id = f.id::text
                   )
            """))
            # Reclassify Secret scanners or findings carrying a secret tag.
            conn.execute(text("""
                UPDATE finding_classification fc
                   SET source_type = 'secret'
                  FROM n_finding f
                  JOIN n_test t ON f.test_id = t.id
                  JOIN n_scan_tool st ON t.scan_tool_id = st.id
                 WHERE fc.finding_id = f.id
                   AND fc.source_type IN ('os', 'package', 'sast')
                   AND (
                       LOWER(st.name) ~ '(gitleaks|trufflehog|secret)'
                       OR EXISTS (
                           SELECT 1
                             FROM jsonb_array_elements_text(COALESCE(f.tags::jsonb, '[]'::jsonb)) AS tag(value)
                            WHERE LOWER(tag.value) IN ('secret', 'secrets', 'gitleaks', 'trufflehog')
                       )
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM audit_log a
                        WHERE a.action = 'classify_finding'
                          AND a.target_id = f.id::text
                   )
            """))
            # License is last only because the runtime precedence has already
            # given DAST/secret their stronger interpretation. Exclude those
            # signals here so a mixed tag set resolves identically at runtime.
            conn.execute(text("""
                UPDATE finding_classification fc
                   SET source_type = 'license'
                  FROM n_finding f
                  JOIN n_test t ON f.test_id = t.id
                  JOIN n_scan_tool st ON t.scan_tool_id = st.id
                 WHERE fc.finding_id = f.id
                   AND fc.source_type IN ('os', 'package', 'sast', 'license')
                   AND (
                       LOWER(st.name) LIKE '%license%'
                       OR EXISTS (
                           SELECT 1
                             FROM jsonb_array_elements_text(COALESCE(f.tags::jsonb, '[]'::jsonb)) AS tag(value)
                            WHERE LOWER(tag.value) IN ('license', 'trivy-license')
                       )
                   )
                   AND LOWER(st.name) !~ '(zap|dast|burp|nikto|nuclei|gitleaks|trufflehog|secret)'
                   AND NOT EXISTS (
                       SELECT 1
                         FROM jsonb_array_elements_text(COALESCE(f.tags::jsonb, '[]'::jsonb)) AS tag(value)
                        WHERE LOWER(tag.value) IN (
                            'dast', 'zap', 'burp', 'nikto', 'nuclei',
                            'secret', 'secrets', 'gitleaks', 'trufflehog'
                        )
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM audit_log a
                        WHERE a.action = 'classify_finding'
                          AND a.target_id = f.id::text
                   )
            """))
        logger.info('[MIGRATE] 127: Reclassified DAST, Secret and License findings in finding_classification.')


def _migrate_128_add_finding_license_columns(app):
    """Licence findings store Trivy's own category and confidence (FDI-08).

    `ADD COLUMN IF NOT EXISTS` is what makes the whole migration idempotent, and
    every migration must be: a rolling deploy can re-run it (the 034 incident).
    There is deliberately no backfill — the values come from the
    scan, no stored row has ever had them, and conditioning an UPDATE on live
    business state is exactly what approved a live risk acceptance in 034.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS license_category VARCHAR(20)"
            ))
            conn.execute(text(
                "ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS license_confidence DOUBLE PRECISION"
            ))
        logger.info('[MIGRATE] 128: Ensured n_finding.license_category / license_confidence.')


def _migrate_135_add_user_locale(app):
    """I18N-01: per-user interface language. Schema only, safe to run again.

    No backfill: NULL means "follow DEFAULT_LOCALE", which is every existing
    user's current behaviour. (134 and 136 are the CVE detail page board's.)
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE dashboard_user ADD COLUMN IF NOT EXISTS locale VARCHAR(10)"))
        logger.info('[MIGRATE] 135: Ensured dashboard_user.locale.')


def _migrate_160_add_user_whats_new_dismissed_version(app):
    """WN-01: the release whose "what's new" window the user dismissed. Schema only, safe to run again.

    No backfill: NULL means "never dismissed", and such a user sees only the current release's entries. Numbered 160
    because the multitenancy branch owns 138-142 and 144-159.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE dashboard_user ADD COLUMN IF NOT EXISTS whats_new_dismissed_version VARCHAR(32)"))
        logger.info('[MIGRATE] 160: Ensured dashboard_user.whats_new_dismissed_version.')


def _migrate_161_add_user_hints(app):
    """WN-06: hint preferences on dashboard_user and the hints each user has seen. Schema only, safe to run again.

    No backfill: NULL preferences mean "no choice made" (hints on, the admin's default frequency, every kind), and a
    user with no dashboard_user_hint rows has seen nothing yet. The table has a model (models.dashboard.UserHint).
    """
    with app.app_context():
        with db.engine.begin() as conn:
            for column, kind in (('hints_enabled', 'BOOLEAN'), ('hints_frequency', 'VARCHAR(16)'),
                                 ('hints_kinds', 'VARCHAR(64)'), ('hints_last_shown_at', 'TIMESTAMP')):
                conn.execute(text(f"ALTER TABLE dashboard_user ADD COLUMN IF NOT EXISTS {column} {kind}"))
            conn.execute(text(
                "CREATE TABLE IF NOT EXISTS dashboard_user_hint ("
                " user_id VARCHAR(100) NOT NULL REFERENCES dashboard_user(id) ON DELETE CASCADE,"
                " hint_key VARCHAR(64) NOT NULL,"
                " shown_at TIMESTAMP NOT NULL,"
                " dismissed BOOLEAN NOT NULL DEFAULT false,"
                " PRIMARY KEY (user_id, hint_key))"))
        logger.info('[MIGRATE] 161: Ensured dashboard_user hint columns and dashboard_user_hint.')


def _migrate_162_add_finding_advisory_identity(app):
    """ADV-12: n_finding.advisory_id (the scanner's GHSA id) and resolved_cve (the CVE our advisory table names for
    it). Schema only, safe to run again.

    `cve` stays the scanner's value (user decision b); `resolved_cve` is derived and set only while `cve` is blank.
    Both partial indexes hold only the few thousand rows that have a value, and serve "findings of this CVE" (the CVE
    page, the list filter, the intel-change rescoring) and the advisory sync's re-resolution. Plain CREATE INDEX for
    the reason 134 gives; lock_timeout bounds the wait.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS advisory_id VARCHAR(50)"))
            conn.execute(text("ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS resolved_cve VARCHAR(50)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_finding_advisory_id ON n_finding (advisory_id) "
                              "WHERE advisory_id IS NOT NULL"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_finding_resolved_cve ON n_finding (resolved_cve) "
                              "WHERE resolved_cve IS NOT NULL"))
        logger.info('[MIGRATE] 162: Ensured n_finding.advisory_id, resolved_cve and their indexes.')


def _migrate_165_add_import_parser_health(app):
    """PARSE-06: parser health columns on n_test_import. Schema only, safe to run again.

    No backfill: NULL means "not counted then", which is true of every earlier import. 164 belongs to
    SCANS-10 (n_upload_rejection).
    """
    with app.app_context():
        with db.engine.begin() as conn:
            for column, kind in (('severity_unrecognised', 'INTEGER'), ('severity_unrecognised_words', 'JSON'),
                                 ('findings_parsed', 'INTEGER')):
                conn.execute(text(f"ALTER TABLE n_test_import ADD COLUMN IF NOT EXISTS {column} {kind}"))
        logger.info('[MIGRATE] 165: Ensured n_test_import parser health columns.')


def _migrate_163_backfill_finding_advisory_identity(app):
    """ADV-12: fill advisory_id / resolved_cve for findings imported before 162, and rescore those it resolved.

    Scoped to rows with advisory_id AND resolved_cve NULL, a blank scanner cve, not manual: a row it fills leaves the
    scope, so a second run touches nothing it already did (the 2026-09-24 rule; it never reads a business state).
    The GHSA id comes from the fields the parser built (the uid segment, else the title); production (2026-09-29):
    3,274 findings, the id title-only in 1,772, uid and title never disagreeing. The CVE comes from the same resolver
    the import and the advisory sync use, and only when the advisory names exactly one. Rescoring is the intel-change
    path, in batches of 500, for the resolved rows only; it writes no notification.
    """
    with app.app_context():
        from services.advisory_identity import backfill
        summary = backfill(db.session)
        logger.info('[MIGRATE] 163: advisory identity backfill: %s.', summary)


def _migrate_167_advisory_content_check(app):
    """ADV-13: the artifact content index, the content result on the advisory verdict, and its two switches.

    - `n_artifact_content_index`: one row per (ecosystem, artifact, version) with its code paths, gzipped. The
      artifact itself is never stored.
    - `n_finding_advisory_verdict` gains the content result, its evidence and the fingerprint of the advisory data it
      was checked against, and `auto_action*`, which records what automation did apart from `human_action` (ADV-06
      precision counts people only).
    - `n_advisory_content_run`: the dry-run numbers each sweep leaves behind for the page.
    - Both switches are seeded off: the check downloads from Maven Central, PyPI and npm (or the configured registry
      profiles), and the product's default posture is air-gapped (AIR-01); closing findings on its result is a
      separate decision (ADV-06, 2026-09-29, item 8). An installation that already holds a row keeps its value.

    Schema statements only, safe to run again; lock_timeout bounds the wait on the verdict table.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_artifact_content_index (
                    id SERIAL PRIMARY KEY,
                    ecosystem VARCHAR(20) NOT NULL,
                    artifact VARCHAR(300) NOT NULL,
                    version VARCHAR(100) NOT NULL,
                    status VARCHAR(20) NOT NULL,
                    entry_count INTEGER,
                    paths_gz BYTEA,
                    source VARCHAR(160),
                    error TEXT,
                    fetched_at TIMESTAMP NOT NULL,
                    CONSTRAINT uq_artifact_content_index UNIQUE (ecosystem, artifact, version)
                )
            """))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_advisory_content_run (
                    id SERIAL PRIMARY KEY,
                    computed_at TIMESTAMP NOT NULL,
                    trigger VARCHAR(20) NOT NULL DEFAULT 'sweep',
                    summary JSON NOT NULL
                )
            """))
            for column, ddl in (('content_result', 'VARCHAR(20)'), ('content_evidence', 'JSON'),
                                ('content_checked_at', 'TIMESTAMP'), ('content_advisory_as_of', 'TIMESTAMP'),
                                ('content_advisory_fingerprint', 'VARCHAR(64)'),
                                ('auto_action', 'VARCHAR(30)'), ('auto_action_at', 'TIMESTAMP'),
                                ('auto_action_detail', 'TEXT')):
                conn.execute(text(f"ALTER TABLE n_finding_advisory_verdict ADD COLUMN IF NOT EXISTS {column} {ddl}"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_finding_adv_verdict_auto_action "
                              "ON n_finding_advisory_verdict (auto_action) WHERE auto_action IS NOT NULL"))

        from models import SystemSetting, db as default_db
        defaults = [
            ('ADV_CONTENT_CHECK_ENABLED', 'false',
             'Check whether a finding\'s artifact carries the advisory package\'s code, by downloading both from '
             'Maven Central, PyPI and npm or the configured registry profiles (requires outbound access)'),
            ('ADV_CONTENT_AUTO_DISMISS_ENABLED', 'false',
             'Mark a finding false positive when the content check shows its artifact carries none of the '
             'advisory package\'s code (never KEV or urgent, never against a person\'s decision)'),
        ]
        for key, value, description in defaults:
            if not default_db.session.get(SystemSetting, key):
                default_db.session.add(SystemSetting(key=key, value=value, description=description, is_secret=False))
        default_db.session.commit()
        logger.info('[MIGRATE] 167: Ensured the artifact content index, the verdict content columns and the '
                    'ADV_CONTENT_* settings.')
def _migrate_172_add_scan_error_i18n(app):
    """I18N-09 A2: a stored scan error's msgid and values next to its English text, so a page can show it in the
    viewer's language. Schema only, nullable, safe to run again; no backfill: an older row has only its English
    text, which the page shows as before (utils/stored_text.i18n_text)."""
    with app.app_context():
        with db.engine.begin() as conn:
            for table, column in (('manual_scan_job', 'error_i18n'), ('manual_scan_task', 'error_i18n'),
                                  ('manual_scan_report', 'error_i18n'), ('scan_schedule', 'last_error_i18n')):
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} JSON"))
        logger.info('[MIGRATE] 172: scan error msgid columns ready.')
def _migrate_173_create_dast_route(app):
    """DAST-01: routing rules for DAST findings, and where each finding and import was routed. Schema only, safe to
    run again; no backfill (production has no DAST data, 2026-09-29).

    - n_dast_route: a Product's "host + path prefix -> Project" rule (NativeDastRoute).
    - n_finding.dast_route_state / dast_route_id / dast_unrouted_reason: routed, unrouted and why.
    - n_test_import.routing / parent_import_id: the request's routing summary (returned on a retry) and the link
      from each routed part to it.
    Partial indexes: deleting a rule or an import sets these references NULL, which must not scan every finding.
    Rollback: DROP the table and the five columns; nothing else reads them.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_dast_route (
                    id SERIAL PRIMARY KEY,
                    product_id INTEGER NOT NULL REFERENCES n_product_type(id) ON DELETE CASCADE,
                    host VARCHAR(255) NOT NULL,
                    path_prefix VARCHAR(1024) NOT NULL DEFAULT '',
                    target_project_id INTEGER NOT NULL REFERENCES n_product(id) ON DELETE CASCADE,
                    enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    created_by VARCHAR(255),
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    CONSTRAINT uq_n_dast_route_product_host_prefix UNIQUE (product_id, host, path_prefix)
                )"""))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_dast_route_product_id ON n_dast_route (product_id)"))
            # Deleting a Project cascades here (LIFECYCLE-24: every foreign key into the hierarchy has an index).
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_dast_route_target_project_id "
                              "ON n_dast_route (target_project_id)"))
            conn.execute(text("""
                ALTER TABLE n_finding
                    ADD COLUMN IF NOT EXISTS dast_route_state VARCHAR(20),
                    ADD COLUMN IF NOT EXISTS dast_route_id INTEGER REFERENCES n_dast_route(id) ON DELETE SET NULL,
                    ADD COLUMN IF NOT EXISTS dast_unrouted_reason VARCHAR(40)"""))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_finding_dast_route_id ON n_finding (dast_route_id) "
                              "WHERE dast_route_id IS NOT NULL"))
            conn.execute(text("""
                ALTER TABLE n_test_import
                    ADD COLUMN IF NOT EXISTS routing JSON,
                    ADD COLUMN IF NOT EXISTS parent_import_id INTEGER REFERENCES n_test_import(id) ON DELETE SET NULL"""))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_test_import_parent_import_id ON n_test_import "
                              "(parent_import_id) WHERE parent_import_id IS NOT NULL"))
        logger.info('[MIGRATE] 173: n_dast_route and the DAST routing columns ready.')


def _migrate_179_create_dast_route_move(app):
    """DAST-02 part 3: the record of a "move the findings this rule covers now", so it can be undone (K6a).

    - n_dast_route_move: one move (rule, target Project, who, when, how many; undone when and by whom).
    - n_dast_route_move_item: one finding of it (the test it left, the twin test it went to, its earlier marks).
    Schema only, safe to run again. Every foreign key has an index (LIFECYCLE-24). A deleted test sets the item's
    reference NULL and undo is then refused; a deleted finding, Project or Product takes its rows with it.
    Rollback: DROP both tables; nothing else reads them.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_dast_route_move (
                    id SERIAL PRIMARY KEY,
                    product_id INTEGER NOT NULL REFERENCES n_product_type(id) ON DELETE CASCADE,
                    route_id INTEGER REFERENCES n_dast_route(id) ON DELETE SET NULL,
                    rule_label VARCHAR(1300) NOT NULL,
                    target_project_id INTEGER NOT NULL REFERENCES n_product(id) ON DELETE CASCADE,
                    finding_count INTEGER NOT NULL DEFAULT 0,
                    collisions INTEGER NOT NULL DEFAULT 0,
                    created_by VARCHAR(255),
                    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    undone_at TIMESTAMP,
                    undone_by VARCHAR(255)
                )"""))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_dast_route_move_item (
                    id SERIAL PRIMARY KEY,
                    move_id INTEGER NOT NULL REFERENCES n_dast_route_move(id) ON DELETE CASCADE,
                    finding_id INTEGER NOT NULL REFERENCES n_finding(id) ON DELETE CASCADE,
                    source_test_id INTEGER REFERENCES n_test(id) ON DELETE SET NULL,
                    twin_test_id INTEGER REFERENCES n_test(id) ON DELETE SET NULL,
                    prev_state VARCHAR(20),
                    prev_route_id INTEGER,
                    prev_reason VARCHAR(40)
                )"""))
            for table, column in (('n_dast_route_move', 'product_id'), ('n_dast_route_move', 'route_id'),
                                  ('n_dast_route_move', 'target_project_id'), ('n_dast_route_move_item', 'move_id'),
                                  ('n_dast_route_move_item', 'finding_id'),
                                  ('n_dast_route_move_item', 'source_test_id'),
                                  ('n_dast_route_move_item', 'twin_test_id')):
                conn.execute(text(f"CREATE INDEX IF NOT EXISTS ix_{table}_{column} ON {table} ({column})"))
        logger.info('[MIGRATE] 179: n_dast_route_move and n_dast_route_move_item ready.')


def _migrate_175_mail_server_explicit(app):
    """AIR-01 part 5: an empty MAIL_SERVER no longer means smtp.gmail.com; it means mail is not configured.

    An installation that relied on that fallback -- no server set (database or environment) but a username, so it
    really sent through it -- gets MAIL_SERVER=smtp.gmail.com written explicitly, and MAIL_PORT=587 when the port is
    empty too, so its mail keeps going where it went. Anything else is left alone: without a username the fallback
    never delivered anything. Safe to run again (a written server is no longer empty). Logs how many rows it wrote.
    """
    from services.settings_service import SettingsService
    with app.app_context():
        settings = SettingsService()
        written = 0
        server = str(settings.get('MAIL_SERVER') or '').strip()
        username = str(settings.get('MAIL_USERNAME') or '').strip()
        if not server and username:
            settings.set('MAIL_SERVER', 'smtp.gmail.com',
                         description='SMTP server (written by migration 175: the address this installation used '
                                     'while MAIL_SERVER was empty)')
            written += 1
            if not str(settings.get('MAIL_PORT') or '').strip():
                settings.set('MAIL_PORT', '587', description='SMTP port (written by migration 175)')
                written += 1
        logger.info('[MIGRATE] 175: mail server made explicit; wrote %d setting row(s).', written)




def _migrate_176_create_retro_run(app):
    """RETRO-01: retro_run / retro_run_item (models/retro.py). Schema only, safe to run again.

    uq_retro_run_active_kind is the claim: at most one run per kind may be applying or undoing, whichever worker or
    pod starts it. retro_run_item.finding_id has no foreign key on purpose: a deleted finding keeps the run's history.
    Rollback: DROP both tables; nothing else reads them.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS retro_run (
                    id SERIAL PRIMARY KEY,
                    kind VARCHAR(40) NOT NULL,
                    status VARCHAR(20) NOT NULL DEFAULT 'previewed',
                    settings_fingerprint VARCHAR(64) NOT NULL,
                    settings_snapshot_json TEXT,
                    previewed_at TIMESTAMP NOT NULL DEFAULT NOW(),
                    previewed_by_id VARCHAR(100),
                    previewed_by_email VARCHAR(255),
                    candidate_count INTEGER NOT NULL DEFAULT 0,
                    eligible_count INTEGER NOT NULL DEFAULT 0,
                    reasons_json TEXT,
                    sample_json TEXT,
                    applied_at TIMESTAMP,
                    applied_by_id VARCHAR(100),
                    applied_by_email VARCHAR(255),
                    applied_count INTEGER NOT NULL DEFAULT 0,
                    skipped_count INTEGER NOT NULL DEFAULT 0,
                    failed_count INTEGER NOT NULL DEFAULT 0,
                    finished_at TIMESTAMP,
                    lease_expires_at TIMESTAMP,
                    undone_at TIMESTAMP,
                    undone_by_id VARCHAR(100),
                    undone_by_email VARCHAR(255),
                    undone_count INTEGER NOT NULL DEFAULT 0,
                    undo_skipped_count INTEGER NOT NULL DEFAULT 0,
                    error TEXT
                )"""))
            conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_retro_run_active_kind ON retro_run (kind) "
                              "WHERE status IN ('applying', 'undoing')"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_retro_run_kind_previewed ON retro_run "
                              "(kind, previewed_at)"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS retro_run_item (
                    id SERIAL PRIMARY KEY,
                    run_id INTEGER NOT NULL REFERENCES retro_run(id) ON DELETE CASCADE,
                    finding_id INTEGER NOT NULL,
                    state VARCHAR(20) NOT NULL DEFAULT 'previewed',
                    created_ref VARCHAR(60),
                    reason_code VARCHAR(60),
                    applied_at TIMESTAMP,
                    undone_at TIMESTAMP,
                    CONSTRAINT uq_retro_run_item_finding UNIQUE (run_id, finding_id)
                )"""))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_retro_run_item_run_state ON retro_run_item "
                              "(run_id, state)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_retro_run_item_finding_id ON retro_run_item "
                              "(finding_id)"))
        logger.info('[MIGRATE] 176: retro_run and retro_run_item ready.')


def _migrate_178_add_retro_run_metrics(app):
    """RETRO-01 part 5: retro_run.metrics_json, a kind's own preview figures (e.g. how many findings a longer SLA
    policy takes out of breach). Schema only, safe to run again. Rollback: DROP COLUMN; nothing else reads it."""
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE retro_run ADD COLUMN IF NOT EXISTS metrics_json TEXT"))
        logger.info('[MIGRATE] 178: retro_run.metrics_json ready.')
def _migrate_177_split_adv_content_public_download(app):
    """ADV-15 step (a): the public download gets its own switch, `ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED`.

    `ADV_CONTENT_CHECK_ENABLED` used to mean "check, downloading from the public registries"; it now means the local
    check (stored index, registry profiles). An installation where it is on (production) gets the new switch written
    on too, so it keeps downloading as before (user decision K1 = A). Anywhere else nothing is written: the new switch
    stays at its default, off (K1b: no local check or download switched on by a migration). A row that already exists
    is left alone, so this is safe to run again.
    """
    from models import SystemSetting
    from services.settings_service import SettingsService, parse_bool
    with app.app_context():
        settings = SettingsService()
        written = 0
        exists = db.session.get(SystemSetting, 'ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED') is not None
        if not exists and parse_bool(settings.get('ADV_CONTENT_CHECK_ENABLED'), False,
                                     key='ADV_CONTENT_CHECK_ENABLED'):
            settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'true',
                         description='Download packages from Maven Central, PyPI and npm for the content check '
                                     '(written by migration 177: the content check was on)')
            written = 1
        logger.info('[MIGRATE] 177: public download switch split from the content check; wrote %d row(s).', written)


def _migrate_182_create_scanner_suppression(app):
    """PARSE-08: `n_scanner_suppression`, the findings an import made false positives because the scanner reported
    them suppressed (SARIF `suppressions`), and whether that was later undone. Schema only, safe to run again.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_scanner_suppression (
                    finding_id INTEGER PRIMARY KEY REFERENCES n_finding(id) ON DELETE CASCADE,
                    state VARCHAR(20) NOT NULL,
                    kinds JSON,
                    statuses JSON,
                    justification TEXT,
                    guid VARCHAR(100),
                    false_positive_id INTEGER REFERENCES n_false_positive(id) ON DELETE SET NULL,
                    test_import_id INTEGER,
                    applied_at TIMESTAMP NOT NULL,
                    reopened_at TIMESTAMP,
                    human_reopened_at TIMESTAMP
                )
            """))
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_n_scanner_suppression_state ON n_scanner_suppression (state)"))
        logger.info('[MIGRATE] 182: Ensured n_scanner_suppression.')


def _migrate_180_create_package_versions(app):
    """ADV-15 step (b): published version lists from the content index package, and the artifact digest.

    - `n_package_versions`: one row per (ecosystem, package) with the versions the registry lists, so the content
      check chooses the advisory version without asking a registry.
    - `n_artifact_content_index.sha256`: the published artifact's digest when the package gives one, for telling a
      rebuilt artifact from the published one later (plan, item 5).

    Schema statements only, safe to run again.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_package_versions (
                    id SERIAL PRIMARY KEY,
                    ecosystem VARCHAR(20) NOT NULL,
                    package VARCHAR(300) NOT NULL,
                    versions JSON NOT NULL,
                    source VARCHAR(160) NOT NULL,
                    as_of TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL,
                    CONSTRAINT uq_package_versions UNIQUE (ecosystem, package)
                )
            """))
            conn.execute(text("ALTER TABLE n_artifact_content_index ADD COLUMN IF NOT EXISTS sha256 VARCHAR(64)"))
        logger.info('[MIGRATE] 180: Ensured n_package_versions and n_artifact_content_index.sha256.')


def _migrate_181_create_intel_feed_apply(app):
    """INT-02: `n_intel_feed_apply` (NativeIntelFeedApply), one row per attempt to apply an intel feed package.

    Additive, schema only, safe to run again. Its one foreign key (the uploading user) has an index (LIFECYCLE-24)
    and is SET NULL when that user row goes, so the history stays. The index names are the model's, so a table that
    `create_all()` built first is left as it is. Rollback: DROP TABLE; nothing else reads it.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_intel_feed_apply (
                    id SERIAL PRIMARY KEY,
                    sequence INTEGER,
                    kind VARCHAR(20),
                    base_sequence INTEGER,
                    created_at TIMESTAMP,
                    not_after TIMESTAMP,
                    key_id VARCHAR(16),
                    source VARCHAR(20) NOT NULL,
                    forced BOOLEAN NOT NULL DEFAULT FALSE,
                    started_at TIMESTAMP NOT NULL,
                    finished_at TIMESTAMP,
                    status VARCHAR(20) NOT NULL,
                    sections JSON,
                    manifest JSON,
                    attribution JSON,
                    uploaded_by_id INTEGER REFERENCES n_app_user(id) ON DELETE SET NULL,
                    error TEXT,
                    error_i18n JSON
                )
            """))
            for column in ('sequence', 'started_at', 'uploaded_by_id'):
                conn.execute(text(f"CREATE INDEX IF NOT EXISTS ix_n_intel_feed_apply_{column} "
                                  f"ON n_intel_feed_apply ({column})"))
        logger.info('[MIGRATE] 181: n_intel_feed_apply ready.')


def _migrate_185_create_intel_feed_fetch(app):
    """INT-03 part 4: `n_intel_feed_fetch` (NativeIntelFeedFetch), one row per download run of the intel feed
    client.

    Additive, schema only, safe to run again, and safe under a rolling update: nothing that runs today reads or
    writes the table, so a pod on the release before this one is not affected. Its one foreign key (the admin who
    pressed "Check now") has an index (LIFECYCLE-24) and is SET NULL when that user row goes, so the history stays.
    The index names are the model's, so a table that `create_all()` built first is left as it is. Rollback: DROP
    TABLE; nothing else reads it.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_intel_feed_fetch (
                    id SERIAL PRIMARY KEY,
                    trigger VARCHAR(20) NOT NULL,
                    started_at TIMESTAMP NOT NULL,
                    finished_at TIMESTAMP,
                    status VARCHAR(20) NOT NULL,
                    reason VARCHAR(40),
                    http_status INTEGER,
                    latest_sequence INTEGER,
                    applies JSON,
                    bytes_downloaded BIGINT,
                    licence_id VARCHAR(64),
                    customer_id VARCHAR(64),
                    service_verdict JSON,
                    requested_by_id INTEGER REFERENCES n_app_user(id) ON DELETE SET NULL,
                    error TEXT,
                    error_i18n JSON
                )
            """))
            for column in ('started_at', 'requested_by_id'):
                conn.execute(text(f"CREATE INDEX IF NOT EXISTS ix_n_intel_feed_fetch_{column} "
                                  f"ON n_intel_feed_fetch ({column})"))
        logger.info('[MIGRATE] 185: n_intel_feed_fetch ready.')


def _migrate_186_create_scan_artifact_content(app):
    """ADV-15 step (c): `n_scan_artifact_content` (NativeScanArtifactContent), the content index a scan upload carries
    (API v3 `content_index`): one row per artifact version per test, read only for that test's findings.

    Additive, schema only, safe to run again, and safe under a rolling update: a pod of the release before this one
    never reads or writes the table, and when it deletes a test, the foreign key's ON DELETE CASCADE removes that
    test's rows whoever issues the delete. The unique constraint leads with `test_id`, so the cascade and a lookup
    within one test are index scans (LIFECYCLE-24). Its names are the model's, so a table `create_all()` built first
    is left as it is. The foreign key briefly takes a SHARE ROW EXCLUSIVE lock on n_test; lock_timeout bounds the wait
    behind an import that is writing tests, and on a timeout the migration stays unrecorded and runs again on the next
    boot. Rollback: DROP TABLE; nothing else reads it.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_scan_artifact_content (
                    id SERIAL PRIMARY KEY,
                    test_id INTEGER NOT NULL REFERENCES n_test(id) ON DELETE CASCADE,
                    test_import_id INTEGER NOT NULL,
                    ecosystem VARCHAR(20) NOT NULL,
                    package VARCHAR(300) NOT NULL,
                    version VARCHAR(100) NOT NULL,
                    sha256 VARCHAR(64),
                    entry_count INTEGER NOT NULL,
                    paths_gz BYTEA NOT NULL,
                    CONSTRAINT uq_scan_artifact_content UNIQUE (test_id, ecosystem, package, version)
                )
            """))
        logger.info('[MIGRATE] 186: n_scan_artifact_content ready.')


def _migrate_187_issue_link_claim_columns(app):
    """INTG-02 part A: `issue_link.link_state` and `issue_link.tracker_issue_id`. Schema only, safe to run again.

    `link_state` is the claim that makes "one finding, one issue" true in the tracker as well as in the table:
    `issue_creation_service` inserts the link as `creating` before it calls the tracker, and completes it to
    `linked` after. Every row that exists before this migration was written after its tracker call, so the default
    `linked` is the truth for all of them (production: 14 rows, all GitLab, 2026-10-01); nothing is backfilled.
    `tracker_issue_id` is the tracker's own stable id of the issue (R12), filled for links created from now on.

    Additive, and safe under RollingUpdate: a pod of the previous release inserts without the column and gets the
    default, `linked`, which is right, since it inserts only after the tracker answered; it never reads the column.
    A constant default on a new column is a catalog change on PostgreSQL, not a rewrite, so the ACCESS EXCLUSIVE
    lock is short; lock_timeout keeps it from queueing behind a long transaction, and a timeout leaves the migration
    unrecorded for the next boot. Rollback: DROP COLUMN both; the release before this one reads neither.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("ALTER TABLE issue_link ADD COLUMN IF NOT EXISTS link_state VARCHAR(20) "
                              "NOT NULL DEFAULT 'linked'"))
            conn.execute(text("ALTER TABLE issue_link ADD COLUMN IF NOT EXISTS tracker_issue_id VARCHAR(50)"))
        logger.info('[MIGRATE] 187: issue_link.link_state and issue_link.tracker_issue_id ready.')


def _migrate_189_outbox_destination_index(app):
    """INTG-02 part B: `idx_outbox_destination_ready` on n_lifecycle_outbox (destination, status, next_attempt_at).
    Schema only, safe to run again; the model declares the same index, so a table `create_all()` built has it.

    A consumer claims the due rows of its own destination (`outbox_service.claim_batch(destination=...)`, ordered by
    `next_attempt_at`). The existing `idx_outbox_ready` (status, next_attempt_at) walked every pending row of every
    destination in time order until it had found its own: the lifecycle producers have staged `email`, `chat` and
    `issue` rows since LIFECYCLE-11 and nothing consumed them, so those sat ahead of every claim. The issue delivery
    (a claim a minute, two destinations) and the SIEM worker (one poll per gunicorn worker) now read an index that
    leads with the destination; the issue delivery's retirement of the unlinked `issue` rows uses the same prefix.

    Additive and safe under RollingUpdate: an index is invisible to a pod of the previous release. A plain CREATE
    INDEX (not CONCURRENTLY: it cannot run in this transaction, and a failed concurrent build leaves an INVALID index
    that IF NOT EXISTS would take for done on the next boot; see 183) holds a SHARE lock on the table for the build,
    blocking writes, not reads, for the seconds a table of this size takes; lock_timeout keeps it from queueing
    behind an open transaction that wrote to the table, and on a timeout the migration stays unrecorded and runs
    again on the next boot. Rollback: DROP INDEX; the claims are correct without it, only slower.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_outbox_destination_ready "
                              "ON n_lifecycle_outbox (destination, status, next_attempt_at)"))
        logger.info('[MIGRATE] 189: idx_outbox_destination_ready on n_lifecycle_outbox ready.')


#: PERF-02 (migration 190): (index name, table, column list) of the three indexes it builds.
M190_INDEXES = (
    ('ix_scheduled_job_run_job_started', 'scheduled_job_run', 'job_name, started_at DESC'),
    ('ix_scheduled_job_run_started_at', 'scheduled_job_run', 'started_at'),
    ('ix_n_finding_created', 'n_finding', 'created'),
)


#: Migration 201's columns on issue_link, in the order they are added.
_M201_COLUMNS = (
    ('tracker_state', 'VARCHAR(20)'),
    ('tracker_state_at', 'TIMESTAMP'),
    ('last_error_class', 'VARCHAR(30)'),
    ('last_error', 'VARCHAR(500)'),
    ('last_error_at', 'TIMESTAMP'),
)


def _migrate_201_issue_link_tracker_state_and_errors(app):
    """INTG-02 part C: five nullable columns on `issue_link`. Schema only, safe to run again.

    `tracker_state` / `tracker_state_at` hold what the drift sweep last read from the tracker (K8 a: a person's close
    or reopen there is shown on the finding, never applied to it); `last_error_class` / `last_error` /
    `last_error_at` the last failed call about the link, so the finding page and the sweep can tell a deleted issue
    from a lost permission. The new `orphaned` value of `link_state` needs no schema: the column is VARCHAR(20).

    Nullable with no default: a catalog change, not a rewrite. `ADD COLUMN IF NOT EXISTS` takes its ACCESS EXCLUSIVE
    lock before it looks, so the catalog is read first and only a missing column is added (191's pattern); a re-run
    takes no lock. lock_timeout keeps the ALTER from queueing behind a long transaction, and a timeout leaves the
    migration unrecorded for the next boot. Nothing is backfilled. Additive and safe under RollingUpdate: a pod of
    the previous release neither reads nor writes these columns; it reads an `orphaned` row as not linked (no sync,
    "Creating issue…" on the finding page) until it is replaced. Rollback: DROP COLUMN the five; set any `orphaned`
    row back to `linked` first if the previous release is to sync it again.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('issue_link') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            missing = [(name, kind) for name, kind in _M201_COLUMNS if name not in present]
            if not missing:
                logger.info('[MIGRATE] 201: issue_link tracker state and error columns already exist.')
                return
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            for name, kind in missing:
                conn.execute(text(f"ALTER TABLE issue_link ADD COLUMN IF NOT EXISTS {name} {kind}"))
        logger.info('[MIGRATE] 201: issue_link tracker state and error columns ready (%s added).',
                    ', '.join(name for name, _kind in missing))


def _migrate_190_perf02_job_run_and_finding_created_indexes(app):
    """PERF-02: three indexes, built CONCURRENTLY. Schema only, safe to run again.

    - `scheduled_job_run (job_name, started_at DESC)`: Job Health's "latest runs of this job" (`ORDER BY started_at
      DESC LIMIT`, once per job) and the retention prune; the table has 1.06 million rows in production, 893k of them
      one job's, and only `job_name` was indexed, so each of those reads sorted the job's rows (101 ms each on a
      production-size copy, 0.07 ms with the index).
    - `scheduled_job_run (started_at)`: the panel's 7-day and 24-hour windows (74 ms -> 1.7 ms).
    - `n_finding (created)`: the AI review catch-up sweep's `created >= now() - 3 days`, once a minute, was a full
      scan of `n_finding` (308 MB in production, bigger than `shared_buffers`) every minute: the source of most of
      the table's 114k sequential scans (about 4 a minute) since the stats were last reset.

    CONCURRENTLY, so the build takes no lock that blocks the writers of these tables (the 5-second notification job
    writes `scheduled_job_run`; an import writes `n_finding`) for the two scans a concurrent build makes of a table
    this size. It cannot run inside a transaction, hence the AUTOCOMMIT connection (as 045). Two things make a re-run
    safe, which the plain `IF NOT EXISTS` of 045 did not: a concurrent build that was interrupted leaves an INVALID
    index that `IF NOT EXISTS` would take for done on every later boot, so each name is checked in `pg_index` first
    (`to_regclass`, so the check follows `search_path` like the build) and an invalid leftover is dropped before the
    build; and a failure is not swallowed, so the migration stays unrecorded and runs again on the next boot. The
    runner's advisory lock sits on a connection whose transaction holds no snapshot between statements, so the
    build does not wait on the runner. MIG-03: the AUTOCOMMIT connection comes from `_bounded_autocommit()`, so a wait
    behind an old transaction ends at the MIG-01 lock bound and takes the retry instead of lasting without limit.
    Rollback: DROP INDEX; every reader is correct without them, only slower.
    """
    with app.app_context():
        with _bounded_autocommit() as conn:
            for name, table, columns in M190_INDEXES:
                valid = conn.execute(
                    text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                    {'name': name}).scalar()
                if valid is False:
                    logger.warning(f'[MIGRATE] 190: {name} exists but is INVALID (an interrupted build); rebuilding.')
                    conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {name}'))
                conn.execute(text(f'CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON {table} ({columns})'))
        logger.info('[MIGRATE] 190: scheduled_job_run and n_finding (created) indexes ready.')
def _migrate_191_finding_scanner_evidence(app):
    """CPE-02 part 3: `n_finding.scanner_evidence`, JSONB, NULL. Schema only, safe to run again.

    How the scanner matched each finding (Dependency-Check's CPEs, the NVD entries it flagged, the vulnerability's
    source, an OSS Index claim, file digests), written by the import from now on; nothing is backfilled: a finding
    gets it on its project's next Dependency-Check import.

    A nullable column with no default is a catalog change on PostgreSQL, not a rewrite of `n_finding` (the biggest
    table). It still takes an ACCESS EXCLUSIVE lock for that moment, and `ADD COLUMN IF NOT EXISTS` takes the lock
    before it looks, so a re-run would queue behind every open reader of the table for nothing: the catalog is read
    first (`to_regclass`, so it follows `search_path` like the statement) and the ALTER runs only for a missing
    column. lock_timeout keeps it from waiting behind a long transaction; a timeout leaves the migration unrecorded
    for the next boot. Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes
    the column. Rollback: DROP COLUMN; nothing else depends on it.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            present = conn.execute(text(
                "SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('n_finding') "
                "AND attname = 'scanner_evidence' AND NOT attisdropped")).first() is not None
            if present:
                logger.info('[MIGRATE] 191: n_finding.scanner_evidence already exists.')
                return
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS scanner_evidence JSONB"))
        logger.info('[MIGRATE] 191: n_finding.scanner_evidence ready.')


def _migrate_192_create_nvd_cve(app):
    """CPE-02 part 4: `n_nvd_cve`, what NVD says each CVE applies to (`models.native.NativeNvdCve`). Schema only.

    A new table, empty: the NVD sync (off by default), an NVD file upload and the Dependency-Check import's scanner
    fallback fill it. Safe to run again: `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS` on a table no
    one else has locked, so nothing waits. Additive and safe under RollingUpdate: a pod of the previous release
    never reads it. Rollback: DROP TABLE; nothing references it.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_nvd_cve (
                    cve VARCHAR(50) PRIMARY KEY,
                    source VARCHAR(60) NOT NULL,
                    vuln_status VARCHAR(40),
                    published_at TIMESTAMP,
                    last_modified_at TIMESTAMP,
                    app_matches JSONB,
                    truncated BOOLEAN NOT NULL DEFAULT false,
                    app_products JSONB,
                    app_product_count INTEGER NOT NULL DEFAULT 0,
                    has_non_app_cpe BOOLEAN,
                    patch_repos JSONB,
                    ref_repos JSONB,
                    cna_packages JSONB,
                    record_sha256 VARCHAR(64),
                    fetched_at TIMESTAMP NOT NULL DEFAULT now(),
                    checked_at TIMESTAMP NOT NULL DEFAULT now(),
                    error VARCHAR(60)
                )"""))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_nvd_cve_last_modified_at "
                              "ON n_nvd_cve (last_modified_at)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_nvd_cve_checked_at ON n_nvd_cve (checked_at)"))
        logger.info('[MIGRATE] 192: n_nvd_cve ready.')


def _migrate_193_create_artifact_release_digest(app):
    """CPE-02 part 5: `n_artifact_release_digest`, the entry table of the package releases the CPE check compares
    (`models.native.NativeArtifactReleaseDigest`). Schema only.

    A new, empty table: the CPE check's nightly sweep fills it, only while CPE_CHECK_ENABLED is on and only through a
    registry profile or, with ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED, the public registries (K6 = a). Safe to run again:
    `CREATE TABLE IF NOT EXISTS` on a table no one else has locked, with lock_timeout so it never queues; the unique
    constraint comes with the table. Additive and safe under RollingUpdate: a pod of the previous release never reads
    it. Rollback: DROP TABLE; nothing references it.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_artifact_release_digest (
                    id SERIAL PRIMARY KEY,
                    ecosystem VARCHAR(20) NOT NULL,
                    artifact VARCHAR(300) NOT NULL,
                    version VARCHAR(100) NOT NULL,
                    status VARCHAR(30) NOT NULL,
                    source VARCHAR(160),
                    error TEXT,
                    fetched_at TIMESTAMP NOT NULL DEFAULT now(),
                    artifact_sha1 VARCHAR(40),
                    artifact_sha256 VARCHAR(64),
                    entry_count INTEGER,
                    entries_gz BYTEA,
                    manifest JSONB,
                    dependencies JSONB,
                    deps_observable BOOLEAN,
                    deps_reason VARCHAR(60),
                    source_repos JSONB,
                    payload JSONB,
                    distributions JSONB,
                    versions JSONB,
                    CONSTRAINT uq_artifact_release_digest UNIQUE (ecosystem, artifact, version)
                )"""))
        logger.info('[MIGRATE] 193: n_artifact_release_digest ready.')


#: Migration 194: the CPE check's columns on n_finding_advisory_verdict, in the order they are added.
M194_COLUMNS = (
    ('cpe_result', 'VARCHAR(20)'),
    ('cpe_basis', 'JSONB'),
    ('cpe_evidence', 'JSONB'),
    ('cpe_checked_at', 'TIMESTAMP'),
    ('cpe_inputs_fingerprint', 'VARCHAR(64)'),
    ('cpe_nvd_as_of', 'TIMESTAMP'),
    ('cpe_human_action', 'VARCHAR(30)'),
    ('cpe_human_action_by_id', 'VARCHAR(100)'),
    ('cpe_human_action_at', 'TIMESTAMP'),
    ('cpe_human_action_notes', 'TEXT'),
    ('cpe_auto_action', 'VARCHAR(30)'),
    ('cpe_auto_action_at', 'TIMESTAMP'),
    ('cpe_auto_action_detail', 'TEXT'),
)
M194_INDEX = 'ix_finding_adv_verdict_cpe_result'


def _migrate_194_cpe_check_columns(app):
    """CPE-02 part 7: the CPE check's result, human and automation columns on n_finding_advisory_verdict, and an index
    on `cpe_result`. Schema only, safe to run again.

    Every column is nullable with no default, so each ADD COLUMN is a catalog change, not a rewrite. The catalog is
    read first and one ALTER adds only the columns that are missing (`ADD COLUMN IF NOT EXISTS` would take the
    table's ACCESS EXCLUSIVE lock on every boot); lock_timeout keeps it from queueing behind the advisory sweep's
    upserts, and a timeout leaves the migration unrecorded for the next boot. The index is built like 199:
    CONCURRENTLY on an AUTOCOMMIT connection, an INVALID leftover of an interrupted build dropped and built again.

    Nothing is backfilled: every row's result is NULL ("not checked") until the CPE check, off by default, runs.
    Additive and safe under RollingUpdate: the name verdict's upsert names its columns, so neither release's writer
    touches these, and the model defers them, so a pod that reads verdict rows does not select them. Rollback: DROP
    INDEX, then DROP COLUMN each; the release before this one never reads them.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            present = {name for (name,) in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_finding_advisory_verdict') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            missing = [(name, kind) for name, kind in M194_COLUMNS if name not in present]
            if missing:
                conn.execute(text("SET LOCAL lock_timeout = '5s'"))
                conn.execute(text('ALTER TABLE n_finding_advisory_verdict '
                                  + ', '.join(f'ADD COLUMN IF NOT EXISTS {name} {kind}' for name, kind in missing)))
                logger.info('[MIGRATE] 194: added %s.', ', '.join(name for name, _ in missing))
        with _bounded_autocommit() as conn:
            valid = conn.execute(text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                                 {'name': M194_INDEX}).scalar()
            if valid is False:
                logger.warning(f'[MIGRATE] 194: {M194_INDEX} exists but is INVALID (an interrupted build); rebuilding.')
                conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {M194_INDEX}'))
            conn.execute(text(f'CREATE INDEX CONCURRENTLY IF NOT EXISTS {M194_INDEX} '
                              f'ON n_finding_advisory_verdict (cpe_result)'))
        logger.info('[MIGRATE] 194: the CPE check columns and %s ready.', M194_INDEX)


def _migrate_195_cpe_package_mapping(app):
    """CPE-02 part 14 (K3 = a): `n_cpe_package_mapping`, the administrator-approved package-to-CPE-product mappings
    the CPE check reads (`models.native.NativeCpePackageMapping`). Schema only, safe to run again.

    A new, empty table: no mapping exists until a sec_admin adds one on Settings, Advisory. `CREATE TABLE IF NOT
    EXISTS` on a table no one else has locked, with lock_timeout so it never queues; the unique constraint comes with
    the table, and an index on `active` is not needed (the table holds a handful of rows, read whole). Nothing
    references it and it references nothing (the actors are stored as text), so it needs no entry in the finding
    deletion plan. Additive and safe under RollingUpdate: a pod of the previous release never reads it. Rollback:
    DROP TABLE.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_cpe_package_mapping (
                    id SERIAL PRIMARY KEY,
                    ecosystem VARCHAR(20) NOT NULL,
                    package_pattern VARCHAR(300) NOT NULL,
                    cpe_vendor VARCHAR(100) NOT NULL,
                    cpe_product VARCHAR(100) NOT NULL,
                    evidence_url VARCHAR(1000) NOT NULL,
                    note TEXT,
                    active BOOLEAN NOT NULL DEFAULT true,
                    created_by VARCHAR(100) NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT now(),
                    reviewed_by VARCHAR(100) NOT NULL,
                    reviewed_at TIMESTAMP NOT NULL DEFAULT now(),
                    CONSTRAINT uq_cpe_package_mapping UNIQUE (ecosystem, package_pattern, cpe_vendor, cpe_product)
                )"""))
        logger.info('[MIGRATE] 195: n_cpe_package_mapping ready.')


def _migrate_196_widen_advisory_ecosystems_default(app):
    """ADV-20: `VULN_INTEL_ADVISORY_ECOSYSTEMS` moves to the new default, but only from the old default.

    The default grew from npm, PyPI, Maven, NuGet, Go to those plus crates.io, RubyGems and Packagist
    (`services/advisory_ecosystems.OSV_ECOSYSTEMS`), so the OSV sync downloads the ecosystems the package identity
    decides. Migration 100 seeded the old five (lowercase) into every installation, so a code default alone changes
    nothing for them.

    The stored value is compared as a set of canonical names (case, order, spaces and empty entries ignored).
    Only a set equal to the old default is replaced. Anything else -- an admin's narrower list, a wider one, one of
    the new ecosystems already ticked -- is left alone and logged. A missing row is left alone too: the code default
    applies to it. Data only, no schema change, and a pod of the previous release reads the longer list as well as
    it read the short one.

    Safe to run again: after it ran the value is no longer the old set, so a second run changes nothing; and a name
    already in `migration_history` makes it return before it looks, so a runner that re-ran everything (the
    2026-09-24 incident) cannot widen a list an admin narrowed back to the old five afterwards.
    """
    with app.app_context():
        from models.dashboard import SystemSetting
        from services.advisory_ecosystems import OSV_ECOSYSTEMS, PREVIOUS_DEFAULT_ECOSYSTEMS, canonical_set

        name = '196_widen_advisory_ecosystems_default'
        if name in _applied_migrations():
            logger.info('[MIGRATE] 196: already recorded; left VULN_INTEL_ADVISORY_ECOSYSTEMS alone.')
            return

        key = 'VULN_INTEL_ADVISORY_ECOSYSTEMS'
        row = db.session.get(SystemSetting, key)
        if row is None:
            logger.info('[MIGRATE] 196: %s has no stored value; the code default applies.', key)
            return
        stored = row.value
        if canonical_set(stored) != PREVIOUS_DEFAULT_ECOSYSTEMS:
            logger.info('[MIGRATE] 196: %s is %r, not the old default; left alone.', key, stored)
            return
        row.value = ','.join(OSV_ECOSYSTEMS)
        db.session.commit()
        logger.info('[MIGRATE] 196: %s widened from %r to %r.', key, stored, row.value)


#: Migration 197's backfill: rows per UPDATE transaction.
M197_BATCH = 500


def _migrate_197_finding_os_identity(app):
    """ADV-23: n_finding.os_family, os_release and vendor_fix_status, and the OS of the OS-package findings already
    stored. Safe to run again.

    Schema: three nullable columns with no default, so each ADD COLUMN is a catalog change only (no rewrite of the
    308 MB table); `IF NOT EXISTS` and lock_timeout as 162, and only for a column the table does not have yet (the
    ALTER's lock is taken even when IF NOT EXISTS then finds it). A lock timeout fails the migration unrecorded, and
    the next boot runs it again. A pod of the previous release neither reads nor writes
    them (RollingUpdate), and the resolver reads the target text itself for a row it wrote meanwhile.

    Backfill, only what the stored text honestly says: for a finding tagged `os-package` whose `os_family` is NULL,
    the family and release from its Trivy target (`file_path`: `image (debian 12.4)`), else from its description's
    context line (`Scanned target (type: debian): image (debian 10.4).` of a `trivy k8s` finding, `Operating system:
    debian 12.1` of GitLab Container Scanning), with `services/os_identity.py`, the parsers' own reader. A row whose
    text names no system stays NULL. `vendor_fix_status` is not backfilled: Trivy's `Status` was never stored, so it
    stays NULL until the next import of that stream writes it (`import_service._apply_os_state`).

    Re-run: only NULL `os_family` rows are read, ordered by id in batches of `M197_BATCH`, each batch its own
    transaction, so an interrupted run resumes where it stopped and a second run writes nothing it wrote before. A row
    that names no system is read again on a re-run and stays NULL. The candidate scan is one sequential read of the
    table (the tag filter cannot use an index); the batches themselves go by primary key.
    """
    from services.os_identity import finding_os
    with app.app_context():
        wanted = (('os_family', 'VARCHAR(40)'), ('os_release', 'VARCHAR(60)'), ('vendor_fix_status', 'VARCHAR(30)'))
        present = {column['name'] for column in inspect(db.engine).get_columns('n_finding')}
        missing = [(name, kind) for name, kind in wanted if name not in present]
        if missing:
            # ALTER TABLE takes its ACCESS EXCLUSIVE lock even when IF NOT EXISTS then finds the column, so a re-run
            # (or a database create_all() already built) skips it and never queues behind the readers of n_finding.
            with db.engine.begin() as conn:
                conn.execute(text("SET LOCAL lock_timeout = '5s'"))
                for name, kind in missing:
                    conn.execute(text(f"ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS {name} {kind}"))

        with db.engine.connect() as conn:
            ids = [row[0] for row in conn.execute(text(
                "SELECT id FROM n_finding WHERE os_family IS NULL "
                "AND CAST(tags AS TEXT) LIKE '%\"os-package\"%' ORDER BY id"))]
        filled = 0
        for start in range(0, len(ids), M197_BATCH):
            batch = ids[start:start + M197_BATCH]
            with db.engine.begin() as conn:
                rows = conn.execute(text(
                    "SELECT id, file_path, description FROM n_finding "
                    "WHERE id = ANY(:ids) AND os_family IS NULL"), {'ids': batch}).all()
                for finding_id, file_path, description in rows:
                    family, release = finding_os(_M197Row(file_path, description))
                    if not family:
                        continue
                    conn.execute(text(
                        "UPDATE n_finding SET os_family = :family, os_release = :release "
                        "WHERE id = :id AND os_family IS NULL"),
                        {'family': family, 'release': release, 'id': finding_id})
                    filled += 1
        logger.info('[MIGRATE] 197: n_finding OS columns ready; %d of %d OS-package findings without a stored '
                    'system got one from their target text.', filled, len(ids))


class _M197Row:
    """The two columns `os_identity.finding_os` reads, for a row read with plain SQL (no stored OS yet)."""
    os_family = None
    os_release = None

    def __init__(self, file_path, description):
        self.file_path = file_path
        self.description = description
#: Migration 198: its columns, and how long its ALTER may queue for the lock of n_finding.
_M198_COLUMNS = (('derived_kind', 'VARCHAR(40)'), ('derived_from_finding_ids', 'JSON'))
M198_LOCK_TIMEOUT = '5s'


def _migrate_198_add_finding_derived_columns(app):
    """ADV-14 phase 3: `n_finding.derived_kind` and `n_finding.derived_from_finding_ids`. Schema only, safe to run again.

    A derived finding is one the application opens itself on the package an advisory names, when the scanner put the
    CVE on another package of the same scan (services/derived_finding_service.py). `derived_kind` says why
    ('advisory_relocation'); `derived_from_finding_ids` lists the scanner findings it came from. Both NULL on every
    existing row, which is the truth: nothing derived exists before this migration, and nothing is backfilled.

    Metadata only: two nullable columns with no default are a catalog change on PostgreSQL, not a table rewrite, so
    the ACCESS EXCLUSIVE lock on n_finding is held only for the catalog update. lock_timeout keeps it from queueing
    behind a long transaction (an import); a timeout leaves the migration unrecorded, and the runner retries it
    (MIG-01). `ADD COLUMN IF NOT EXISTS` takes that lock before it looks, so the catalog is read first and only a
    missing column is added (191's and 201's pattern, MIG-01): a second run, or a schema `create_all()` already built
    from the model, takes no lock at all. Safe under RollingUpdate: a pod of the previous release neither reads nor
    writes the columns, and its inserts leave them NULL, which is right for a scanner finding. Rollback: DROP COLUMN
    both; the release before this one reads neither.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_finding') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            missing = [(name, kind) for name, kind in _M198_COLUMNS if name not in present]
            if not missing:
                logger.info('[MIGRATE] 198: n_finding.derived_kind and n_finding.derived_from_finding_ids already '
                            'exist.')
                return
            conn.execute(text(f"SET LOCAL lock_timeout = '{M198_LOCK_TIMEOUT}'"))
            for name, kind in missing:
                conn.execute(text(f"ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS {name} {kind}"))
        logger.info('[MIGRATE] 198: n_finding.derived_kind and n_finding.derived_from_finding_ids ready (%s added).',
                    ', '.join(name for name, _kind in missing))


#: ADV-14 phase 5 (migration 199): the partial unique index every derived-finding creator relies on.
M199_INDEX = 'uq_n_finding_derived_uid'
#: How many duplicate groups migration 199's refusal names in the log line; the count it gives is always complete.
_M199_LOGGED_GROUPS = 50


def _migrate_199_derived_finding_unique_index(app):
    """ADV-14 phase 5: `uq_n_finding_derived_uid`, a partial unique index on n_finding (test_id, unique_id_from_tool)
    WHERE derived_kind IS NOT NULL. Schema only, safe to run again; the model declares the same index.

    Three paths create derived findings (the RETRO apply, the nightly `advisory_derived_sweep`, an import's trigger),
    and they may run at once on different workers. They serialize on an advisory lock per environment
    (`derived_finding_service.open_target`); the index is what holds whoever writes without it: a second row with the
    same uid in the same derived test is refused, and the writer reuses the row that is there. Scanner findings
    (`derived_kind` NULL) are outside the predicate, so no import is affected.

    Built like 190: CONCURRENTLY on an AUTOCOMMIT connection, so no lock blocks the writers of n_finding (an import)
    for the scans the build makes; an INVALID leftover of an interrupted build is dropped and built again (`IF NOT
    EXISTS` alone would take it for done on every later boot); a failure is not swallowed, so the migration stays
    unrecorded and runs again on the next boot. Duplicates would make the build fail and leave an invalid index: they
    are looked for first, and when there are any the groups are logged and `MigrationRefused` is raised, leaving which
    row survives to a person. None can exist before this release (nothing called the write path), and the switch that
    lets anything create them is off by default. Safe under RollingUpdate: a pod of the previous release never writes
    a derived finding. Rollback: DROP INDEX; the advisory lock still serializes this release's creators.
    """
    with app.app_context():
        with _bounded_autocommit() as conn:
            groups = conn.execute(text(
                "SELECT test_id, unique_id_from_tool, array_agg(id ORDER BY id) FROM n_finding "
                "WHERE derived_kind IS NOT NULL GROUP BY test_id, unique_id_from_tool HAVING count(*) > 1 "
                "ORDER BY test_id, unique_id_from_tool")).all()
            if groups:
                shown = '; '.join(f'test {test_id} uid {uid}: findings {ids}'
                                  for test_id, uid, ids in groups[:_M199_LOGGED_GROUPS])
                logger.error(f'[MIGRATE] 199: {len(groups)} derived uid(s) appear more than once in one test; the '
                             f'index is not built. Withdraw or delete the extra rows, then restart: {shown}')
                raise MigrationRefused(f'199: {len(groups)} duplicate derived finding uid group(s)')
            valid = conn.execute(text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                                 {'name': M199_INDEX}).scalar()
            if valid is False:
                logger.warning(f'[MIGRATE] 199: {M199_INDEX} exists but is INVALID (an interrupted build); rebuilding.')
                conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {M199_INDEX}'))
            conn.execute(text(f'CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS {M199_INDEX} '
                              f'ON n_finding (test_id, unique_id_from_tool) WHERE derived_kind IS NOT NULL'))
        logger.info(f'[MIGRATE] 199: {M199_INDEX} on n_finding ready.')
#: Migration 200: how long the ALTER may queue for its lock before it gives up (the next boot runs it again).
M200_LOCK_TIMEOUT = '5s'


def _migrate_200_scheduled_job_run_host(app):
    """OPS-03 (K11 a): `scheduled_job_run.host`, the `<host>:<pid>` of the process that ran the job (in Kubernetes the
    host is the pod's name). Schema only, safe to run again.

    Job Health shows it next to each job's last run, and a double-fire mark names the processes involved: after the
    scheduler moves to its own Deployment, every run should come from that pod.

    The column is looked up first and the ALTER runs only when it is missing: `ADD COLUMN IF NOT EXISTS` would still
    take the table's ACCESS EXCLUSIVE lock on every run. A nullable column without a default is a catalog change on
    PostgreSQL, no rewrite, so the lock is short; lock_timeout keeps it from queueing behind a long transaction on the
    table (a job writing its run), and a timeout leaves the migration unrecorded for the next boot.

    Additive, safe under RollingUpdate: a pod of the previous release neither reads nor writes the column and its rows
    keep it NULL, which the panel shows as nothing. Rollback: DROP COLUMN; the release before this one never reads it.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            present = conn.execute(text(
                "SELECT 1 FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = 'scheduled_job_run' AND column_name = 'host'"
            )).first()
            if present:
                logger.info('[MIGRATE] 200: scheduled_job_run.host already exists.')
                return
            conn.execute(text(f"SET LOCAL lock_timeout = '{M200_LOCK_TIMEOUT}'"))
            conn.execute(text("ALTER TABLE scheduled_job_run ADD COLUMN IF NOT EXISTS host VARCHAR(255)"))
        logger.info('[MIGRATE] 200: scheduled_job_run.host added.')


#: How many duplicate pairs migration 183's refusal names in the log line; the count it gives is always complete.
_M183_LOGGED_PAIRS = 50


def _migrate_183_unique_environment_name_per_project(app):
    """DAST-02 follow-up: a unique index on n_environment (product_id, name). Schema only, safe to run again.

    One environment per name in a Project. `scan_stream_service.get_or_create_environment` creates environments
    under a name lock, but a lock only orders the writers that take it; the index makes a second row impossible
    whoever writes it, a pod of the previous release during the rolling update included.

    Refuses rather than merges. Two environments with one name in one Project each carry tests, findings, streams,
    manual scan jobs and name history; which one survives is a person's decision, not a migration's. The duplicates
    are looked for under the table's SHARE lock (the lock CREATE INDEX takes anyway), so none can appear between the
    check and the build. When there are any, every pair is logged (Project, name, environment ids) and
    `MigrationRefused` is raised: nothing is built, the migration is not recorded, and the next boot runs it again.
    Production had no such pair when this was written (organizer's read-only check, 2026-09-30).

    Additive, so safe under RollingUpdate: old pods keep working. What changes for them is only that an environment
    they create without the name lock, at the same moment as another writer creates it, now fails with a unique
    violation instead of becoming a second row.

    Plain CREATE UNIQUE INDEX in the check's transaction, not CONCURRENTLY. The reason is not the runner's lock
    connection, which 123 gives: that connection sits idle in transaction under READ COMMITTED with no snapshot
    (backend_xmin NULL), and a concurrent build does not wait for it (measured on PostgreSQL 18). The reasons are
    that CONCURRENTLY cannot run inside a transaction, so the check could not hold the build's lock, and that a
    failed concurrent build (lock_timeout behind an open writer or an old snapshot, or a duplicate inserted
    mid-build) leaves an INVALID index of this name behind, which IF NOT EXISTS would take for done on the next
    boot. The plain build is all or nothing. Its SHARE lock blocks writes to n_environment, not reads, for the check
    and the build of a small table; lock_timeout bounds how long it queues behind an open transaction that wrote to
    the table (an import that created or updated an environment). On a timeout the migration is not recorded and runs
    again on the next boot.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            present = conn.execute(text(
                "SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() "
                "AND tablename = 'n_environment' AND indexname = 'uq_n_environment_product_name'")).first()
            if present:
                logger.info('[MIGRATE] 183: uq_n_environment_product_name already exists.')
                return
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("LOCK TABLE n_environment IN SHARE MODE"))
            duplicates = conn.execute(text("""
                SELECT e.product_id, p.name AS project, e.name, array_agg(e.id ORDER BY e.id) AS ids
                  FROM n_environment e
                  LEFT JOIN n_product p ON p.id = e.product_id
                 WHERE e.product_id IS NOT NULL AND e.name IS NOT NULL
                 GROUP BY e.product_id, p.name, e.name
                HAVING count(*) > 1
                 ORDER BY e.product_id, e.name
            """)).all()
            if duplicates:
                pairs = [f"project {row.product_id} ({row.project!r}) environment {row.name!r}: ids {list(row.ids)}"
                         for row in duplicates]
                shown = pairs[:_M183_LOGGED_PAIRS]
                more = len(pairs) - len(shown)
                msg = (f"[MIGRATE] 183: REFUSED. n_environment has {len(pairs)} (project, name) pair(s) with more "
                       f"than one environment, so the unique index on (product_id, name) cannot be built. Decide "
                       f"which environment of each pair keeps the name, rename or delete the other on the project's "
                       f"Environments page, and restart: this migration runs again on every boot until it applies. "
                       f"Pairs: " + '; '.join(shown) + (f"; and {more} more" if more else ''))
                logger.error(msg); print(msg)
                raise MigrationRefused(f'{len(pairs)} duplicate (project, environment name) pair(s) in '
                                       f'n_environment; the log line before this one names them')
            conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_n_environment_product_name "
                              "ON n_environment (product_id, name)"))
        logger.info('[MIGRATE] 183: Created uq_n_environment_product_name on n_environment (product_id, name).')


def _migrate_171_drop_scanner_offline_switches(app):
    """AIR-06: delete the MANUAL_SCAN_TRIVY_OFFLINE / MANUAL_SCAN_OSV_OFFLINE rows. Safe to run again.

    Nothing reads them now: `MANUAL_SCAN_SCANNER_DB_VOLUME` (a claim with the databases) is the offline switch. The
    old switches had no database behind them, so "on" could only fail a scan -- but an installation that did switch
    one on meant "no network". Deleting that row while no volume is set would silently turn it back online, so then
    an "on" row stops the migration (logged, not marked applied). The switches are gone from the settings page; the
    way forward is the volume on Settings -> Scans -> Runner, after which the next start deletes the rows.
    """
    keys = ('MANUAL_SCAN_TRIVY_OFFLINE', 'MANUAL_SCAN_OSV_OFFLINE')
    with app.app_context():
        with db.engine.begin() as conn:
            rows = conn.execute(text("SELECT key, value FROM system_setting WHERE key IN (:trivy, :osv)"),
                                {'trivy': keys[0], 'osv': keys[1]}).all()
            on = sorted(key for key, value in rows
                        if str(value or '').strip().lower() in ('1', 'true', 'yes', 'on'))
            volume = conn.execute(text("SELECT value FROM system_setting WHERE key = 'MANUAL_SCAN_SCANNER_DB_VOLUME'"
                                       )).scalar() or os.environ.get('MANUAL_SCAN_SCANNER_DB_VOLUME')
            if on and not str(volume or '').strip():
                msg = (f"[MIGRATE] 171: ABORTED. {', '.join(on)} is on and MANUAL_SCAN_SCANNER_DB_VOLUME is empty; "
                       f"deleting it would switch the scanner back online. Set MANUAL_SCAN_SCANNER_DB_VOLUME "
                       f"(pvc/<name>, Settings -> Scans -> Runner) and restart.")
                logger.error(msg)
                raise RuntimeError(msg)
            deleted = conn.execute(text("DELETE FROM system_setting WHERE key IN (:trivy, :osv)"),
                                   {'trivy': keys[0], 'osv': keys[1]}).rowcount
        logger.info(f'[MIGRATE] 171: Deleted {deleted} scanner offline switch row(s).')


def _migrate_170_add_finding_sast_relocation_blocked(app):
    """SAST-05 part 2: n_finding.sast_relocation_blocked, the identity under which a person rejected an import's move
    of the finding. Schema only, safe to run again; no index (read only for rows the import already loaded)."""
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS sast_relocation_blocked VARCHAR(64)"))
        logger.info('[MIGRATE] 170: n_finding.sast_relocation_blocked ready.')


def _migrate_169_add_finding_sast_identity(app):
    """SAST-05: n_finding.sast_identity, the line-independent identity of a SAST finding. Schema only, safe to run
    again.

    No backfill: the identity needs the flagged line's text, which only a report carries. A finding gets it on its
    first import after this (matched by the tool's id or the hash as before); a line that moves before that opens
    a new finding once more. The index name matches the model's, so a column `create_all()` made is left alone.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS sast_identity VARCHAR(64)"))
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_n_finding_sast_identity ON n_finding (sast_identity)"))
        logger.info('[MIGRATE] 169: n_finding.sast_identity ready.')
#: TOK-01 K2 (the user's decision, pending): whether a token that exists before migration 174 keeps reading,
#: importing and gating every project (True, now as a visible "all projects" token) or stops until an administrator
#: gives it projects (False). Either way `scan`/`scan_logs` need project rows (api_token_service.PROJECT_SCOPED_ONLY).
EXISTING_TOKENS_ALL_PROJECTS_174 = True

#: TOK-01 K5: what an existing token's `admin` scope becomes. Never `scan`/`scan_logs`: scanning is granted only
#: explicitly, with projects (K2).
_ADMIN_SCOPE_EXPANDS_TO_174 = ('read', 'import', 'gate')


def _migrate_174_api_token_scope(app):
    """TOK-01 part 1: `api_token_scope` (a token's projects or portfolios) and `api_token.all_projects`.

    Schema is `IF NOT EXISTS`. The existing tokens are marked with EXISTING_TOKENS_ALL_PROJECTS_174 only in the run
    that adds the column, so running again never undoes an administrator's later choice. An `admin` scope, no longer
    a super-scope (K5), is rewritten to read,import,gate plus whatever else the token listed; the count is logged.
    """
    from sqlalchemy import inspect as sa_inspect
    with app.app_context():
        with db.engine.begin() as conn:
            had_column = 'all_projects' in {c['name'] for c in sa_inspect(conn).get_columns('api_token')}
            conn.execute(text(
                "ALTER TABLE api_token ADD COLUMN IF NOT EXISTS all_projects BOOLEAN NOT NULL DEFAULT false"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS api_token_scope (
                    id SERIAL PRIMARY KEY,
                    api_token_id INTEGER NOT NULL REFERENCES api_token(id) ON DELETE CASCADE,
                    project_id INTEGER REFERENCES n_product(id) ON DELETE CASCADE,
                    portfolio_id INTEGER REFERENCES n_product_type(id) ON DELETE CASCADE,
                    created_at TIMESTAMP NOT NULL DEFAULT now(),
                    created_by_email VARCHAR(200),
                    CONSTRAINT ck_api_token_scope_one_target CHECK ((project_id IS NULL) <> (portfolio_id IS NULL)),
                    CONSTRAINT uq_api_token_scope_project UNIQUE (api_token_id, project_id),
                    CONSTRAINT uq_api_token_scope_portfolio UNIQUE (api_token_id, portfolio_id)
                )"""))
            for column in ('api_token_id', 'project_id', 'portfolio_id'):
                conn.execute(text(f"CREATE INDEX IF NOT EXISTS ix_api_token_scope_{column} "
                                  f"ON api_token_scope ({column})"))
            if not had_column:
                conn.execute(text("UPDATE api_token SET all_projects = :value"),
                             {'value': EXISTING_TOKENS_ALL_PROJECTS_174})
            rewritten = 0
            rows = conn.execute(text("SELECT id, scopes FROM api_token")).fetchall()
            for token_id, scopes in rows:
                names = [n.strip() for n in (scopes or '').split(',') if n.strip()]
                if 'admin' not in names:
                    continue
                expanded = []
                for name in list(_ADMIN_SCOPE_EXPANDS_TO_174) + [n for n in names if n != 'admin']:
                    if name not in expanded:
                        expanded.append(name)
                conn.execute(text("UPDATE api_token SET scopes = :s WHERE id = :i"),
                             {'s': ','.join(expanded), 'i': token_id})
                rewritten += 1
        logger.info('[MIGRATE] 174: api_token_scope ready; all_projects %s; admin scope rewritten on %d token(s).',
                    'set on existing tokens to %s' % EXISTING_TOKENS_ALL_PROJECTS_174 if not had_column
                    else 'already present', rewritten)


def _migrate_168_drop_adv_content_max_artifact_mb(app):
    """ADV-13 follow-up: the artifact size cap is a constant again; delete its setting row. Safe to run again.

    167 seeded `ADV_CONTENT_MAX_ARTIFACT_MB` ('100'); nothing reads it now (user, 2026-09-29: no config nobody
    needs). Only this key is deleted.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            deleted = conn.execute(text("DELETE FROM system_setting WHERE key = :key"),
                                   {'key': 'ADV_CONTENT_MAX_ARTIFACT_MB'}).rowcount
        logger.info(f'[MIGRATE] 168: Deleted {deleted} ADV_CONTENT_MAX_ARTIFACT_MB setting row(s).')


def _migrate_224_drop_ai_review_advisory_lookup_setting(app):
    """INT-09 part 8: the live GitHub Advisory lookup is gone; delete its setting row. Safe to run again.

    067 seeded `AI_REVIEW_ADVISORY_LOOKUP_ENABLED` ('0'), and an operator may have switched it on. Nothing reads the key
    now. Only that key is deleted, so a re-run (or a boot where 067 seeded it again before this one) ends the same way.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            deleted = conn.execute(text("DELETE FROM system_setting WHERE key = :key"),
                                   {'key': 'AI_REVIEW_ADVISORY_LOOKUP_ENABLED'}).rowcount
        logger.info(f'[MIGRATE] 224: Deleted {deleted} AI_REVIEW_ADVISORY_LOOKUP_ENABLED setting row(s).')


def _migrate_231_seed_excluded_types_default(app):
    """DASH-01: keep the one Product the code used to hide by name excluded, now as a stored setting. Safe to run again.

    Until now `EXCLUDED_TYPES` had a code default naming one Product, so an installation without the setting row hid it.
    The default is an empty list from this release on (no Product name is built into the code). To keep that
    installation as it was, this seeds the setting with the name it used to hide, and only when:
      * there is no `system_setting` row for `EXCLUDED_TYPES` at all (a saved value, even a changed one, is never
        touched, so a re-run cannot overwrite what an administrator saved later), and
      * a Product (`n_product_type`) with exactly that name exists (an installation that never had it gets no setting), and
      * the `EXCLUDED_TYPES` environment variable is not set: a setting row is read before the variable, so seeding one
        over a variable that was in force would change what the installation hides.
    One INSERT ... SELECT with `ON CONFLICT DO NOTHING` decides both and loses a race quietly; it takes the same
    transaction-scoped policy lock as `SettingsService.set` for this key. The stored form is the comma-separated text
    the settings page writes for a list. The name is the value this migration preserves and appears nowhere else.
    """
    # The historical code default. Do not read this constant from anywhere else: it is the one place the name is kept.
    preserved_name = 'Research and Development'
    if (os.environ.get('EXCLUDED_TYPES') or '').strip():
        logger.info('[MIGRATE] 231: EXCLUDED_TYPES comes from the environment; nothing seeded.')
        return
    with app.app_context():
        with db.engine.begin() as conn:
            from services.project_policy_service import ProjectPolicyService
            ProjectPolicyService.acquire_policy_mutation_lock(conn)
            seeded = conn.execute(text(
                "INSERT INTO system_setting (key, value, description, is_secret, updated_at) "
                "SELECT 'EXCLUDED_TYPES', :name, 'Excluded Product Types (Comma-separated)', false, "
                "       (now() AT TIME ZONE 'utc') "
                " WHERE NOT EXISTS (SELECT 1 FROM system_setting WHERE key = 'EXCLUDED_TYPES') "
                "   AND EXISTS (SELECT 1 FROM n_product_type WHERE name = :name) "
                "ON CONFLICT (key) DO NOTHING"), {'name': preserved_name}).rowcount
        logger.info(f'[MIGRATE] 231: Seeded {seeded} EXCLUDED_TYPES setting row(s).')


def _migrate_164_add_upload_rejection(app):
    """SCANS-10: n_upload_rejection, the import/preflight calls the API refused. Schema only, safe to run again.

    No backfill: refusals were never stored before. The table has a model
    (models.dashboard.UploadRejection); the constraint and index names match it,
    so a table `create_all()` already made is left as it is. Numbered 164:
    162/163 belong to ADV-12.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text(
                "CREATE TABLE IF NOT EXISTS n_upload_rejection ("
                " id SERIAL PRIMARY KEY,"
                " bucket_start TIMESTAMP NOT NULL,"
                " fingerprint VARCHAR(64) NOT NULL,"
                " first_at TIMESTAMP NOT NULL,"
                " last_at TIMESTAMP NOT NULL,"
                " occurrences INTEGER NOT NULL DEFAULT 1,"
                " api_version VARCHAR(4) NOT NULL,"
                " endpoint VARCHAR(20) NOT NULL,"
                " http_status SMALLINT NOT NULL,"
                " error_code VARCHAR(64) NOT NULL,"
                " detail VARCHAR(500),"
                " correlation_id VARCHAR(16),"
                " api_token_id INTEGER,"
                " api_token_prefix VARCHAR(16),"
                " auth_presented BOOLEAN NOT NULL DEFAULT false,"
                " product_name VARCHAR(255),"
                " project_name VARCHAR(255),"
                " environment VARCHAR(255),"
                " test_title VARCHAR(255),"
                " service VARCHAR(255),"
                " scan_type VARCHAR(100),"
                " project_id INTEGER,"
                " environment_id INTEGER,"
                " CONSTRAINT uq_n_upload_rejection_bucket_fp UNIQUE (bucket_start, fingerprint))"))
            for name, columns in (('ix_n_upload_rejection_project_last', 'project_id, last_at'),
                                  ('ix_n_upload_rejection_token_last', 'api_token_id, last_at'),
                                  ('ix_n_upload_rejection_last', 'last_at')):
                conn.execute(text(f"CREATE INDEX IF NOT EXISTS {name} ON n_upload_rejection ({columns})"))
        logger.info('[MIGRATE] 164: Ensured n_upload_rejection.')
def _migrate_166_rekey_embedded_archive_components(app):
    """PARSE-07: re-key Dependency-Check findings stored with an embedded-archive name split at its last colon.

    Dependency-Check names a file it extracted from an archive `"<outer>: <inner>"`. Without a package URL the parser
    split that at the last colon, so `adapter.ear: dom4j-2.1.1.jar` was stored as component `adapter.ear`, version
    `" dom4j-2.1.1.jar"` (production 2026-09-29: 146 findings, 138 open). The leading space marks exactly these rows:
    no other shape the parser writes starts a version with one.

    - The file name is rebuilt as `component_name + ':' + component_version` (the split was `rpartition(':')`, so this
      is exact) and read by `resolve_embedded_component`, THE SAME function the parser now uses, from nothing but the
      name and the path a stored row still has. Rows it refuses (shaded names) stay as they are.
    - The identity hash is recomputed (093's lesson: fixed columns under a stale hash behave like the bug). The uid
      (`filePath|advisory`), the title and everything hanging off the finding id stay: history, notes, risk
      acceptances, AI reviews. A verification's evidence fingerprint includes the component, so it reads as changed
      once, as after BUG-06 (organizer decision D4).
    - A finding with a No-Fix tracking row is revalidated here: that only ever happens on an event, and without one the
      decision would keep resting on the old identity. The call does not commit; the batch commit covers it.
    - Two rows that now share an identity within one scan stream (one jar in two archives) are counted, not merged:
      their uids differ, so each import keeps matching its own row, and picking a winner is a scan's job.
    - Inactive rows are repaired too. A second run finds nothing: a repaired version no longer starts with a space.
    """
    with app.app_context():
        from models.native import NativeFinding, NativeTest, NativeScanTool, NativeNoFixAutoRA
        from services.dedup_service import DedupService
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        from services.parsers.owasp_dep_check import resolve_embedded_component

        SCAN_TYPE = 'Dependency Check Scan'
        dedup = DedupService(db.session)
        batch_size = 1000
        rekeyed_ids = []
        revalidated = 0
        last_id = 0

        # Only the columns this migration reads and writes (the identity hash reads component, version, cve and uid).
        # The whole row would be the CURRENT model's: a database restored from before 169 has no
        # n_finding.sast_identity yet, and the query failed there (FDI-07 B2).
        from sqlalchemy.orm import load_only
        columns = load_only(NativeFinding.id, NativeFinding.component_name, NativeFinding.component_version,
                            NativeFinding.file_path, NativeFinding.cve, NativeFinding.unique_id_from_tool,
                            NativeFinding.hash_code, NativeFinding.hash_algorithm)
        while True:
            rows = (
                db.session.query(NativeFinding)
                .options(columns)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
                .filter(
                    db.or_(NativeScanTool.name == SCAN_TYPE, NativeScanTool.parser_key == SCAN_TYPE),
                    NativeFinding.component_version.like(' %'),
                    NativeFinding.id > last_id,
                )
                .order_by(NativeFinding.id.asc())
                .limit(batch_size)
                # The same deterministic row lock 093 takes, held through the batch commit.
                .with_for_update(of=NativeFinding)
                .all()
            )
            if not rows:
                break
            # Keyset, not offset: repaired rows leave the filter (see 093).
            last_id = rows[-1].id

            for f in rows:
                resolved = resolve_embedded_component(f'{f.component_name or ""}:{f.component_version}',
                                                      f.file_path or '')
                if resolved is None:
                    continue
                f.component_name, f.component_version = resolved
                f.hash_code = dedup.compute_hash(f, SCAN_TYPE)
                f.hash_algorithm = DedupService.HASH_ALGORITHM_VERSION
                rekeyed_ids.append(f.id)
                if db.session.query(NativeNoFixAutoRA.id).filter_by(finding_id=f.id).first() is not None:
                    revalidate_tracking_for_finding(db.session, f.id, reason='PARSE-07: component re-keyed')
                    revalidated += 1

            db.session.commit()

        logger.info(
            f"[MIGRATE] 166: Re-keyed {len(rekeyed_ids)} Dependency-Check finding(s) stored with an embedded-archive "
            f"name split at its last colon; {revalidated} No-Fix decision(s) sent back for re-checking.")
        if not rekeyed_ids:
            return

        # Active rows that now share an identity within one scan stream (093's stream definition), counted only where
        # a re-keyed row is involved.
        duplicates = db.session.execute(text("""
            SELECT COUNT(*) FROM (
                SELECT f.hash_code
                FROM n_finding f
                JOIN n_test t ON f.test_id = t.id
                WHERE t.scan_tool_id IN (SELECT t2.scan_tool_id FROM n_finding f2
                                         JOIN n_test t2 ON f2.test_id = t2.id WHERE f2.id = ANY(:ids))
                  AND f.hash_code IN (SELECT hash_code FROM n_finding WHERE id = ANY(:ids))
                  AND f.active = :active_true
                GROUP BY t.environment_id, t.scan_tool_id, t.title, t.service, t.branch_tag, f.hash_code
                HAVING COUNT(*) > 1
            ) AS collisions
        """), {'ids': rekeyed_ids, 'active_true': True}).scalar() or 0
        if duplicates:
            logger.warning(
                f"[MIGRATE] 166: {duplicates} identity(ies) are now active more than once within a single scan "
                f"stream: the same file in several archives. Not merged: their uids differ, so each import keeps "
                f"matching its own row.")


# The 2021 pages that 104 wrote into eight OWASP Top 10:2025 rows (standards_data
# had them at the time). A10 and A03 were already correct.
_OWASP_2025_ROWS_WITH_2021_URLS = {
    'A01': 'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
    'A02': 'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/',
    'A04': 'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
    'A05': 'https://owasp.org/Top10/A03_2021-Injection/',
    'A06': 'https://owasp.org/Top10/A04_2021-Insecure_Design/',
    'A07': 'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/',
    'A08': 'https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/',
    'A09': 'https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/',
}


def _migrate_143_owasp_2025_official_urls(app):
    """Point the OWASP Top 10:2025 rows of n_taxonomy at the 2025 pages. Safe to run again.

    The finding page's "OWASP Docs" link reads n_taxonomy.reference_url. 104
    copied it from standards_data, which then held the 2021 pages for eight of
    the ten 2025 categories, and 104 does not run again. A row is updated only
    while it still holds exactly the 2021 URL 104 wrote, so a second run
    changes nothing and a URL set any other way is left alone. The 2021 rows
    keep their 2021 pages.

    Numbered 143 because the multitenancy branch already uses 138-142.
    """
    with app.app_context():
        from services.standards_data import OWASP_TOP_10_2025
        changed = 0
        with db.engine.begin() as conn:
            if not inspect(conn).has_table('n_taxonomy'):
                return
            for code, old_url in _OWASP_2025_ROWS_WITH_2021_URLS.items():
                changed += conn.execute(text(
                    "UPDATE n_taxonomy SET reference_url = :new "
                    "WHERE standard = 'OWASP' AND version = '2025' AND code = :code AND reference_url = :old"),
                    {'new': OWASP_TOP_10_2025[code]['official_url'], 'code': code, 'old': old_url}).rowcount
        logger.info('[MIGRATE] 143: %d OWASP Top 10:2025 taxonomy rows now link to the 2025 pages.', changed)
        try:
            from services.taxonomy_service import TaxonomyService
            TaxonomyService.invalidate_cache()
        except Exception:
            pass


def _migrate_137_advisory_intel_unique_per_range(app):
    """ADV-10: n_advisory_intel is unique per vulnerable interval, not per package. Schema only, safe to run again.

    A package vulnerable on several release lines (Tomcat 9.0.116, 10.1.53 and
    11.0.20, fixed in 9.0.117, 10.1.54 and 11.0.21) needs one row per line.
    The old key (advisory, cve, ecosystem, package) held one, so the feed kept
    the first fixed version and no range, and a 10.1.53 install was compared
    with 9.0.117 alone. The new key adds vulnerable_version_range, with NULLS
    NOT DISTINCT so a range-less row is still unique (PostgreSQL 15+).

    No data change: the existing rows are unique under the old key, so they are
    unique under the new one. The next advisory sync writes one row per
    interval and deletes the range-less row it replaces. The new constraint is
    added before the old one is dropped, in one transaction, so the table is
    never without a unique key; lock_timeout bounds the wait for the lock.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            if not inspect(conn).has_table('n_advisory_intel'):
                return
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            names = {row[0] for row in conn.execute(text(
                "SELECT conname FROM pg_constraint WHERE conrelid = 'n_advisory_intel'::regclass"))}
            if 'uq_advisory_cve_package_range' not in names:
                conn.execute(text(
                    "ALTER TABLE n_advisory_intel ADD CONSTRAINT uq_advisory_cve_package_range "
                    "UNIQUE NULLS NOT DISTINCT (advisory_id, cve, ecosystem, package_name, vulnerable_version_range)"))
            if 'uq_advisory_cve_package' in names:
                conn.execute(text("ALTER TABLE n_advisory_intel DROP CONSTRAINT uq_advisory_cve_package"))
        logger.info('[MIGRATE] 137: n_advisory_intel is unique per (advisory, cve, package, range).')


def _migrate_136_create_cve_source_record(app):
    """CVP-03: n_cve_source_record, one row per (cve, source), and its advisory backfill.

    Safe to run again. The table is `IF NOT EXISTS`; the backfill is
    `ON CONFLICT (cve, source) DO NOTHING`, so a second run inserts only
    advisory pairs that have no row yet and never changes an existing row --
    including one a later ingest has enriched (CVP-05). It reads only
    n_advisory_intel, a feed table: no row is ever derived from a finding,
    whose description and refs are user-editable (CVP-01 review, F1).

    Source name: `advisory:<advisory_id>`, whichever feed brought the advisory
    (OSV or GitHub Advisory mirror the same GHSA ids); the feed is kept in
    `extra.feed`. One row per (cve, advisory_id): the newest of that pair's
    per-package rows.

    One set-based INSERT ... SELECT; on the 2026-09-26 dump (284,702 advisory
    rows, ~36k CVE pairs) see the CVP-03 plan for the measured time.
    lock_timeout bounds how long it may queue behind a long transaction; on a
    timeout the migration is not recorded and runs again on the next boot.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("""
                CREATE TABLE IF NOT EXISTS n_cve_source_record (
                    id SERIAL PRIMARY KEY,
                    cve VARCHAR(50) NOT NULL,
                    source VARCHAR(100) NOT NULL,
                    title TEXT,
                    description TEXT,
                    published_at TIMESTAMP,
                    modified_at TIMESTAMP,
                    cvss JSONB,
                    cwe_ids JSONB,
                    reference_links JSONB,
                    extra JSONB,
                    seen_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
                    updated_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
                    CONSTRAINT uq_cve_source_record UNIQUE (cve, source)
                )
            """))
            result = conn.execute(text("""
                INSERT INTO n_cve_source_record (cve, source, title, reference_links, extra, seen_at, updated_at)
                SELECT DISTINCT ON (a.cve, a.advisory_id)
                       a.cve,
                       'advisory:' || a.advisory_id,
                       NULLIF(btrim(a.summary), ''),
                       CASE WHEN a.advisory_url ~ '^https?://'
                            THEN jsonb_build_array(jsonb_build_object('url', a.advisory_url, 'type', 'ADVISORY'))
                       END,
                       jsonb_build_object('feed', a.source),
                       COALESCE(a.updated_at, a.created_at, now() AT TIME ZONE 'utc'),
                       now() AT TIME ZONE 'utc'
                  FROM n_advisory_intel a
                 WHERE a.cve LIKE 'CVE-%' AND a.advisory_id IS NOT NULL AND a.advisory_id <> ''
                 ORDER BY a.cve, a.advisory_id, a.updated_at DESC NULLS LAST, a.id DESC
                ON CONFLICT (cve, source) DO NOTHING
            """))
        logger.info('[MIGRATE] 136: Ensured n_cve_source_record; backfilled %s advisory rows.', result.rowcount)


def _migrate_134_add_finding_cve_index(app):
    """CVP-01: full index on n_finding.cve for the CVE page. Schema only, safe to run again.

    The page reads the CVE's own content (description, CVSS, CWE, references)
    from every finding of the CVE, open or closed; ix_n_finding_cve_open (130)
    holds only open ones, so without this the read is a sequential scan of the
    table (122-218 ms per page view on the 2026-09-26 dump, 119k rows, and
    growing with it). With it the same read takes under 1 ms. The build took
    about 1 s on that dump and the index is about 1 MB.

    Plain CREATE INDEX, not CONCURRENTLY, as in 123: the runner holds its
    advisory-lock connection open, and CONCURRENTLY waits for every older
    transaction, so it could wait on the runner itself. The lock this takes
    blocks finding writes for the build; lock_timeout bounds how long it may
    queue behind a long transaction first. If it times out, the migration is
    not recorded and runs again on the next boot. IF NOT EXISTS makes a re-run
    a no-op.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_finding_cve ON n_finding (cve)"))
        logger.info('[MIGRATE] 134: Ensured ix_n_finding_cve.')


def _migrate_133_add_advisory_named_package_status(app):
    """ADV-09: where a mismatch's CVE lives in the same test. Schema only, safe to run again.

    No backfill: the daily advisory verdict sweep recomputes every active CVE
    finding, and a row it has not reached yet is evaluated live.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE n_finding_advisory_verdict ADD COLUMN IF NOT EXISTS named_package_status JSON"))
        logger.info('[MIGRATE] 133: Ensured n_finding_advisory_verdict.named_package_status.')


def _migrate_132_add_test_import_close_skip_reason(app):
    """IAV-02: why an import closed nothing. Schema only, safe to run again."""
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE n_test_import ADD COLUMN IF NOT EXISTS close_skip_reason VARCHAR(500)"))
        logger.info('[MIGRATE] 132: Ensured n_test_import.close_skip_reason.')


def _migrate_131_add_scanner_catalog(app):
    """IAV-01: scanner catalog columns on n_scan_tool. Schema only.

    Safe to run again (`IF NOT EXISTS`). The default scanners are deliberately
    NOT seeded here: `scanner_catalog_service.ensure_defaults()` writes them on
    first use. Inserting rows at migration time put a "Trivy Scan" row into every
    freshly migrated database, and ~100 test fixtures that create that row
    themselves after `run_migrations()` failed with a unique violation.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            for ddl in (
                "ALTER TABLE n_scan_tool ADD COLUMN IF NOT EXISTS import_enabled BOOLEAN NOT NULL DEFAULT false",
                "ALTER TABLE n_scan_tool ADD COLUMN IF NOT EXISTS parser_key VARCHAR(100)",
                "ALTER TABLE n_scan_tool ADD COLUMN IF NOT EXISTS parser_definition_id INTEGER "
                "REFERENCES n_parser_definition(id)",
                "ALTER TABLE n_scan_tool ADD COLUMN IF NOT EXISTS category VARCHAR(20)",
                "ALTER TABLE n_scan_tool ADD COLUMN IF NOT EXISTS aliases JSON NOT NULL DEFAULT '[]'::json",
                "ALTER TABLE n_scan_tool ADD COLUMN IF NOT EXISTS sarif_drivers JSON NOT NULL DEFAULT '[]'::json",
                "ALTER TABLE n_scan_tool ADD COLUMN IF NOT EXISTS is_default BOOLEAN NOT NULL DEFAULT false",
            ):
                conn.execute(text(ddl))
        logger.info('[MIGRATE] 131: Ensured scanner catalog columns on n_scan_tool.')


def _migrate_130_add_finding_open_cve_index(app):
    """FDI-11: partial index for the finding page's portfolio-reach count.

    Schema only, no data: safe to run again (`IF NOT EXISTS`). The predicate is
    the robust-active filter, so the index holds just the rows that count as
    open risk and the count is an index scan on one CVE.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_n_finding_cve_open ON n_finding (cve) "
                "WHERE cve IS NOT NULL AND cve <> '' AND active AND mitigated IS NULL "
                "AND NOT false_p AND NOT duplicate AND NOT out_of_scope AND NOT risk_accepted"
            ))
        logger.info('[MIGRATE] 130: Ensured ix_n_finding_cve_open.')


def _migrate_129_add_finding_dast_evidence(app):
    """Persist bounded, structured DAST request evidence on native findings."""
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text(
                "ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS dast_evidence JSONB"
            ))
        logger.info('[MIGRATE] 129: Ensured n_finding.dast_evidence.')


#: INTG-03 part B (migrations 202 and 203): how long an ALTER or CREATE may wait for its lock before it gives up and
#: leaves the migration unrecorded for the next boot.
M202_LOCK_TIMEOUT = '5s'


def _migrate_202_create_integration_connection(app):
    """INTG-03 part B: `n_integration_connection`, the integration connections (`models.native.NativeIntegrationConnection`).
    Schema only, safe to run again.

    The table is created from the model (`__table__.create`), so its columns, defaults and unique constraints are the
    model's; a fresh database gets the same table from `create_all()` at boot, and this migration then finds it. The
    catalog is read first (`to_regclass`, which follows `search_path` like the statement) and nothing else runs when
    the table exists, so a re-run takes no lock at all. A new, empty table needs no CONCURRENTLY for its unique
    indexes: that rule is there not to lock a table in use. lock_timeout keeps the CREATE from queueing; a timeout
    leaves the migration unrecorded for the next boot.

    Additive and safe under RollingUpdate: a pod of the previous release never reads the table. Nothing is seeded:
    the legacy GitLab settings keep working as a virtual connection until an administrator saves a real one.
    Rollback: DROP TABLE (after 203's foreign key is dropped).
    """
    from models.native import NativeIntegrationConnection
    with app.app_context():
        with db.engine.begin() as conn:
            present = conn.execute(text("SELECT to_regclass('n_integration_connection')")).scalar()
            if present is not None:
                logger.info('[MIGRATE] 202: n_integration_connection already exists.')
                return
            conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
            NativeIntegrationConnection.__table__.create(bind=conn, checkfirst=True)
        logger.info('[MIGRATE] 202: n_integration_connection ready.')


#: Migration 203's columns: (table, column, type), in the order they are added.
_M203_COLUMNS = (
    ('issue_link', 'connection_id', 'INTEGER'),
    ('n_environment', 'scm_repository_id', 'VARCHAR(100)'),
)
M203_FK_NAME = 'fk_issue_link_connection'


def _migrate_203_issue_link_connection_and_environment_repository_id(app):
    """INTG-03 part B: `issue_link.connection_id` (with its foreign key to `n_integration_connection`, ON DELETE SET
    NULL) and `n_environment.scm_repository_id`. Schema only, safe to run again.

    `connection_id` names the connection an issue was opened through (NULL: the legacy rule, the tracker type's one
    connection); `scm_repository_id` will hold the source code host's own id of the repository (D11). Part C2 writes
    both; nothing reads them in this release.

    Three steps, each in its own transaction under lock_timeout, and each skipped when the catalog says it is done, so
    a re-run takes no lock:
    1. the missing columns (nullable, no default: a catalog change, not a rewrite; `ADD COLUMN IF NOT EXISTS` would
       take its ACCESS EXCLUSIVE lock before it looks, hence 191's catalog read first);
    2. the foreign key `NOT VALID` when `pg_constraint` does not have it: a short lock, no scan of `issue_link`;
    3. `VALIDATE CONSTRAINT` when `pg_constraint` says it is not validated yet: it scans `issue_link` under a lock that
       lets readers and writers go on (every value is NULL here, so nothing can fail).
    A timeout in any step leaves the migration unrecorded; the next boot resumes from the step that is missing.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the columns, and
    its inserts leave `connection_id` NULL, which is the legacy rule. Rollback: `ALTER TABLE issue_link DROP
    CONSTRAINT fk_issue_link_connection`, then DROP COLUMN both.
    """
    def columns(conn, table):
        return {row[0] for row in conn.execute(text(
            "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
            "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()}

    def constraint(conn):
        """None when the foreign key is missing, else whether it is validated."""
        row = conn.execute(text(
            "SELECT convalidated FROM pg_constraint WHERE conname = :name "
            "AND conrelid = to_regclass('issue_link')"), {'name': M203_FK_NAME}).first()
        return None if row is None else bool(row[0])

    with app.app_context():
        with db.engine.begin() as conn:
            missing = [(table, name, kind) for table, name, kind in _M203_COLUMNS
                       if name not in columns(conn, table)]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for table, name, kind in missing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {kind}"))
        with db.engine.begin() as conn:
            validated = constraint(conn)
            if validated is None:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(
                    f"ALTER TABLE issue_link ADD CONSTRAINT {M203_FK_NAME} FOREIGN KEY (connection_id) "
                    "REFERENCES n_integration_connection (id) ON DELETE SET NULL NOT VALID"))
                validated = False
        if not validated:
            with db.engine.begin() as conn:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(f"ALTER TABLE issue_link VALIDATE CONSTRAINT {M203_FK_NAME}"))
        logger.info('[MIGRATE] 203: issue_link.connection_id (%s) and n_environment.scm_repository_id ready%s.',
                    M203_FK_NAME, f" ({', '.join(f'{t}.{n}' for t, n, _k in missing)} added)" if missing else '')


#: Migration 205's columns: (table, column, type), in the order they are added.
_M205_COLUMNS = (
    ('n_integration_connection', 'app_id', 'VARCHAR(100)'),
    ('n_integration_connection', 'installation_id', 'BIGINT'),
    ('n_environment', 'scm_repository_private', 'BOOLEAN'),
)


def _migrate_205_github_app_columns_and_repository_visibility(app):
    """INTG-04 part A: `n_integration_connection.app_id` and `.installation_id` (a GitHub App connection's App ID or
    Client ID, and its Installation ID) and `n_environment.scm_repository_private` (whether the repository is private,
    written by discovery from INTG-04 part B on). Schema only, safe to run again.

    The catalog is read first (203's pattern) and only the missing columns are added, in one transaction under
    lock_timeout: nullable, no default, so each is a catalog change and not a table rewrite. A run that finds every
    column takes no lock at all; a timeout leaves the migration unrecorded for the next boot.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the columns.
    Rollback: DROP COLUMN the three.
    """
    def columns(conn, table):
        return {row[0] for row in conn.execute(text(
            "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
            "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()}

    with app.app_context():
        with db.engine.begin() as conn:
            present = {table: columns(conn, table) for table in {t for t, _n, _k in _M205_COLUMNS}}
            missing = [(table, name, kind) for table, name, kind in _M205_COLUMNS if name not in present[table]]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for table, name, kind in missing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {kind}"))
        logger.info('[MIGRATE] 205: GitHub App columns and n_environment.scm_repository_private ready%s.',
                    f" ({', '.join(f'{t}.{n}' for t, n, _k in missing)} added)" if missing else '')


def _migrate_206_create_issue_tracker_binding(app):
    """INTG-05 part A: `n_issue_tracker_binding`, where a Project's issues are opened
    (`models.native.NativeIssueTrackerBinding`). Schema only, safe to run again.

    202's pattern: the catalog is read first (`to_regclass`) and nothing else runs when the table exists, so a re-run
    takes no lock at all; otherwise the table is created from the model (columns, defaults, the unique `project_id`,
    the foreign keys to `n_product` ON DELETE CASCADE and to `n_integration_connection` ON DELETE RESTRICT, the index
    on `connection_id`) under lock_timeout. Creating the foreign keys takes a short lock on the two referenced tables;
    a timeout leaves the migration unrecorded for the next boot. A new, empty table needs no CONCURRENTLY.

    The foreign key to `n_integration_connection` needs 202's table, so this runs after 202 (the list is ordered).
    Nothing is copied from `project_mapping` (D2): converting a mapping is an action on the pages.
    Additive and safe under RollingUpdate: a pod of the previous release never reads the table.
    Rollback: DROP TABLE n_issue_tracker_binding.
    """
    from models.native import NativeIssueTrackerBinding
    with app.app_context():
        with db.engine.begin() as conn:
            present = conn.execute(text("SELECT to_regclass('n_issue_tracker_binding')")).scalar()
            if present is not None:
                logger.info('[MIGRATE] 206: n_issue_tracker_binding already exists.')
                return
            conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
            NativeIssueTrackerBinding.__table__.create(bind=conn, checkfirst=True)
        logger.info('[MIGRATE] 206: n_issue_tracker_binding ready.')


#: Migration 208's columns: (table, column, type), in the order they are added.
_M208_COLUMNS = (
    ('n_integration_connection', 'tenant_id', 'VARCHAR(100)'),
    ('n_integration_connection', 'api_version', 'VARCHAR(20)'),
)


def _migrate_208_azure_devops_tenant_and_api_version(app):
    """INTG-07 part A: `n_integration_connection.tenant_id` (an Azure DevOps Microsoft Entra connection's directory)
    and `.api_version` (an Azure DevOps Server connection's REST version). Schema only, safe to run again.

    205's pattern: the catalog is read first and only the missing columns are added, in one transaction under
    lock_timeout: nullable, no default, so each is a catalog change and not a table rewrite. A run that finds both
    columns takes no lock at all; a timeout leaves the migration unrecorded for the next boot (MIG-01).

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the columns, and
    its connections (GitLab, GitHub) leave them NULL. Rollback: DROP COLUMN the two.
    """
    def columns(conn, table):
        return {row[0] for row in conn.execute(text(
            "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
            "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()}

    with app.app_context():
        with db.engine.begin() as conn:
            present = {table: columns(conn, table) for table in {t for t, _n, _k in _M208_COLUMNS}}
            missing = [(table, name, kind) for table, name, kind in _M208_COLUMNS if name not in present[table]]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for table, name, kind in missing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {kind}"))
        logger.info('[MIGRATE] 208: Azure DevOps tenant_id and api_version columns ready%s.',
                    f" ({', '.join(f'{t}.{n}' for t, n, _k in missing)} added)" if missing else '')


def _migrate_209_create_dast_route_suggestion_tables(app):
    """DAST-04 part 1: `n_dast_route_source` (the rows extracted from a source of routing suggestions; written from
    part 2 on) and `n_dast_route_suggestion_dismissal` (a dismissed host and path prefix, K6 a), from their models
    (`models.native.NativeDastRouteSource`, `NativeDastRouteSuggestionDismissal`). Schema only, safe to run again.

    206's pattern, per table: the catalog is read first (`to_regclass`) and a table that exists is left alone, so a
    re-run that finds both takes no lock at all; a missing one is created from the model (columns, defaults, the
    dismissal's unique (product_id, host, path_prefix), the foreign keys to `n_product_type` ON DELETE CASCADE and,
    for the source's `project_id`, to `n_product` ON DELETE SET NULL, the indexes) under lock_timeout. Creating a
    foreign key takes a short lock on the referenced table; a timeout leaves the migration unrecorded for the next
    boot (MIG-01). A new, empty table needs no CONCURRENTLY.

    Additive and safe under RollingUpdate: a pod of the previous release never reads either table.
    Rollback: DROP TABLE n_dast_route_source, n_dast_route_suggestion_dismissal.
    """
    from models.native import NativeDastRouteSource, NativeDastRouteSuggestionDismissal
    created = []
    with app.app_context():
        with db.engine.begin() as conn:
            for model in (NativeDastRouteSource, NativeDastRouteSuggestionDismissal):
                name = model.__tablename__
                if conn.execute(text('SELECT to_regclass(:name)'), {'name': name}).scalar() is not None:
                    continue
                if not created:
                    conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                model.__table__.create(bind=conn, checkfirst=True)
                created.append(name)
        logger.info('[MIGRATE] 209: DAST route suggestion tables ready%s.',
                    f" ({', '.join(created)} created)" if created else '')

#: Migration 207's columns on `n_environment`: (column, type), in the order they are added.
_M207_COLUMNS = (
    ('proposed_scm_uri', 'VARCHAR(500)'),
    ('proposed_scm_uri_at', 'TIMESTAMP'),
    ('proposed_scm_uri_source', 'VARCHAR(255)'),
)


def _migrate_207_environment_scm_proposal(app):
    """SEC-14: `n_environment.proposed_scm_uri`, `.proposed_scm_uri_at` and `.proposed_scm_uri_source`, all nullable.
    Schema only, safe to run again.

    A CI upload no longer changes an Environment's existing, different repository address; it leaves the address it
    sent in these columns as a proposal (when, and which principal sent it) for the Project's owner, an admin or a
    sec_admin to accept or dismiss on the project page. Nothing is backfilled: existing addresses stay as they are.

    205's pattern: the catalog is read first and only the missing columns are added, in one transaction under
    lock_timeout. Nullable with no default, so each is a catalog change and not a rewrite of `n_environment`. A run
    that finds all three takes no lock at all; a timeout leaves the migration unrecorded for the next boot.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the columns (it
    still overwrites an address on a v2 upload until it is replaced, as before). Rollback: DROP COLUMN the three.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_environment') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            missing = [(name, kind) for name, kind in _M207_COLUMNS if name not in present]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for name, kind in missing:
                    conn.execute(text(f"ALTER TABLE n_environment ADD COLUMN IF NOT EXISTS {name} {kind}"))
        logger.info('[MIGRATE] 207: n_environment repository address proposal columns ready%s.',
                    f" ({', '.join(name for name, _kind in missing)} added)" if missing else '')


#: Migration 211's columns: (table, column, type), in the order they are added. A NOT NULL column with a constant
#: DEFAULT is a catalog change on PostgreSQL 11 and later (the default is stored, not written into every row).
_M211_COLUMNS = (
    ('n_integration_connection', 'poll_enabled', 'BOOLEAN NOT NULL DEFAULT true'),
    ('n_integration_connection', 'poll_cursor_at', 'TIMESTAMP'),
    ('n_integration_connection', 'poll_last_at', 'TIMESTAMP'),
    ('n_integration_connection', 'poll_last_status', 'VARCHAR(20)'),
    ('n_integration_connection', 'poll_last_error_class', 'VARCHAR(30)'),
    ('n_integration_connection', 'poll_last_error', 'VARCHAR(500)'),
    ('n_integration_connection', 'poll_last_links', 'INTEGER'),
    ('n_integration_connection', 'poll_last_requests', 'INTEGER'),
    ('n_integration_connection', 'poll_paused_until', 'TIMESTAMP'),
    ('n_integration_connection', 'poll_hour_started_at', 'TIMESTAMP'),
    ('n_integration_connection', 'poll_hour_requests', 'INTEGER NOT NULL DEFAULT 0'),
    ('issue_link', 'tracker_state_detail', 'VARCHAR(100)'),
    ('issue_link', 'tracker_state_changed_at', 'TIMESTAMP'),
    ('issue_link', 'tracker_state_source', 'VARCHAR(20)'),
)
#: Migration 211's index: (name, table, columns). The poll gathers a connection's linked and orphaned links by it.
M211_INDEX = ('idx_issue_link_connection_state', 'issue_link', 'connection_id, link_state')


def _migrate_211_tracker_poll_columns_and_index(app):
    """INTG-09 part A1: the tracker poll's columns on `n_integration_connection` (`poll_enabled`, `poll_cursor_at`,
    the last poll's summary, `poll_paused_until`, the hourly request window), three read-back detail columns on
    `issue_link` (`tracker_state_detail`, `tracker_state_changed_at`, `tracker_state_source`) and the index
    `idx_issue_link_connection_state (connection_id, link_state)`. Schema only, safe to run again.

    Two steps, each skipped when the catalog says it is done, so a re-run takes no lock:
    1. the missing columns (208's pattern: `pg_attribute` is read first, then `ADD COLUMN IF NOT EXISTS` under
       lock_timeout in one transaction). `poll_enabled BOOLEAN NOT NULL DEFAULT true` and `poll_hour_requests INTEGER
       NOT NULL DEFAULT 0` are catalog changes too on PostgreSQL 11+ (a constant default is not written into the rows);
       the rest are nullable with no default. A timeout leaves the migration unrecorded for the next boot (MIG-01).
    2. the index, `CREATE INDEX CONCURRENTLY IF NOT EXISTS` on an AUTOCOMMIT connection (190's pattern): no lock that
       blocks the writers of `issue_link`, and an INVALID leftover of an interrupted build is dropped and rebuilt
       instead of being taken for done.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes these columns; its
    inserts take the defaults. Rollback: DROP INDEX idx_issue_link_connection_state; DROP COLUMN the fourteen.
    """
    def columns(conn, table):
        return {row[0] for row in conn.execute(text(
            "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
            "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()}

    name, table, index_columns = M211_INDEX
    with app.app_context():
        with db.engine.begin() as conn:
            present = {t: columns(conn, t) for t in {t for t, _n, _k in _M211_COLUMNS}}
            missing = [(t, n, k) for t, n, k in _M211_COLUMNS if n not in present[t]]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for t, n, k in missing:
                    conn.execute(text(f"ALTER TABLE {t} ADD COLUMN IF NOT EXISTS {n} {k}"))
        with _bounded_autocommit() as conn:
            valid = conn.execute(text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                                 {'name': name}).scalar()
            if valid is False:
                logger.warning(f'[MIGRATE] 211: {name} exists but is INVALID (an interrupted build); rebuilding.')
                conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {name}'))
            if valid is not True:
                conn.execute(text(f'CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON {table} ({index_columns})'))
        logger.info('[MIGRATE] 211: tracker poll columns and %s ready%s.', name,
                    f" ({', '.join(f'{t}.{n}' for t, n, _k in missing)} added)" if missing else '')


#: Migration 212's columns on `n_integration_connection`: (column, type), in the order they are added. The NOT NULL
#: DEFAULT columns are catalog changes on PostgreSQL 11 and later (a constant default is stored, not written per row).
_M212_COLUMNS = (
    ('webhook_enabled', 'BOOLEAN NOT NULL DEFAULT false'),
    ('webhook_public_id', 'VARCHAR(32)'),
    ('webhook_secret_setting_key', 'VARCHAR(160)'),
    ('webhook_secret_rotated_at', 'TIMESTAMP'),
    ('webhook_scan_trigger', 'BOOLEAN NOT NULL DEFAULT false'),
    ('webhook_last_at', 'TIMESTAMP'),
    ('webhook_last_event', 'VARCHAR(60)'),
    ('webhook_last_outcome', 'VARCHAR(20)'),
    ('webhook_last_detail', 'VARCHAR(300)'),
    ('webhook_rejected_at', 'TIMESTAMP'),
    ('webhook_rejected_reason', 'VARCHAR(100)'),
    ('webhook_day_started_at', 'TIMESTAMP'),
    ('webhook_day_processed', 'INTEGER NOT NULL DEFAULT 0'),
    ('webhook_day_ignored', 'INTEGER NOT NULL DEFAULT 0'),
    ('webhook_day_rejected', 'INTEGER NOT NULL DEFAULT 0'),
    ('webhook_hour_started_at', 'TIMESTAMP'),
    ('webhook_hour_scans', 'INTEGER NOT NULL DEFAULT 0'),
)
#: Migration 212's unique indexes: (name, column). The names are the model's `__table_args__` names, so a fresh
#: schema and a migrated one agree. The public id is looked up on every delivery; the secret key is one per row.
M212_INDEXES = (
    ('uq_n_integration_connection_webhook_public_id', 'webhook_public_id'),
    ('uq_n_integration_connection_webhook_secret_key', 'webhook_secret_setting_key'),
)


def _migrate_212_webhook_columns(app):
    """INTG-09 part D: the inbound webhook's columns on `n_integration_connection` (the connection's switch, its random
    public id, the name of its write-only secret setting, the scan trigger switch, the last delivery, the last
    rejection, the UTC day's counters and part E's hourly scan window) and the two unique indexes on
    `webhook_public_id` and `webhook_secret_setting_key`. Schema only, safe to run again; 211's shape.

    Two steps, each skipped when the catalog says it is done, so a re-run takes no lock:
    1. the missing columns (`pg_attribute` is read first, then `ADD COLUMN IF NOT EXISTS` under lock_timeout in one
       transaction). The NOT NULL DEFAULT columns are catalog changes on PostgreSQL 11+. A timeout leaves the
       migration unrecorded for the next boot (MIG-01).
    2. the indexes, `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS` on an AUTOCOMMIT connection (190's pattern): no
       lock that blocks the writers of the table, and an INVALID leftover of an interrupted build is dropped and
       rebuilt instead of being taken for done. NULLs (connections without a hook) repeat freely.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes these columns; its
    inserts take the defaults (`webhook_enabled` false: no connection accepts a delivery until an administrator turns
    it on). Rollback: DROP INDEX the two; DROP COLUMN the seventeen.
    """
    table = 'n_integration_connection'

    def columns(conn):
        return {row[0] for row in conn.execute(text(
            "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
            "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()}

    with app.app_context():
        with db.engine.begin() as conn:
            present = columns(conn)
            missing = [(n, k) for n, k in _M212_COLUMNS if n not in present]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for n, k in missing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {n} {k}"))
        with _bounded_autocommit() as conn:
            for name, column in M212_INDEXES:
                valid = conn.execute(text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                                     {'name': name}).scalar()
                if valid is False:
                    logger.warning(f'[MIGRATE] 212: {name} exists but is INVALID (an interrupted build); rebuilding.')
                    conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {name}'))
                if valid is not True:
                    conn.execute(text(f'CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS {name} ON {table} ({column})'))
        logger.info('[MIGRATE] 212: webhook columns and unique indexes ready%s.',
                    f" ({', '.join(n for n, _k in missing)} added)" if missing else '')


def _migrate_213_dashboard_user_keycloak_subject(app):
    """LOGIN-06: `dashboard_user.keycloak_subject VARCHAR(100) NULL`, the Keycloak subject a row is linked to when it
    is not the row's `id`. The sign-in and the Keycloak sync used to rewrite the primary key instead (and failed on the
    foreign keys of `audit_log`, `dashboard_user_hint` and `auto_risk_acceptance_rule`). Schema only, no backfill (NULL
    means "the id is the subject"), safe to run again; 212's shape: `pg_attribute` is read first and the column is
    added under lock_timeout only when it is missing, so a re-run takes no lock. A timeout leaves the migration
    unrecorded for the next boot (MIG-01).

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the column. Rollback:
    DROP COLUMN.
    """
    table = 'dashboard_user'
    with app.app_context():
        with db.engine.begin() as conn:
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
                "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()}
            added = 'keycloak_subject' not in present
            if added:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS keycloak_subject VARCHAR(100)"))
        logger.info('[MIGRATE] 213: dashboard_user.keycloak_subject ready%s.', ' (added)' if added else '')


#: Migration 214's columns on `n_parser_definition`: (column, type), in the order they are added.
_M214_COLUMNS = (
    ('schema_version', 'INTEGER NOT NULL DEFAULT 1'),
    ('definition', 'JSON'),
    ('revision', 'INTEGER NOT NULL DEFAULT 1'),
    ('origin', 'VARCHAR(20)'),
    ('updated_at', 'TIMESTAMP'),
    ('updated_by', 'VARCHAR(200)'),
)


def _migrate_214_parser_definition_v2_and_revisions(app):
    """PARSE-14 part 1: the custom-parser definition's v2 columns on `n_parser_definition` (`schema_version`, the v2
    `definition` document, `revision`, `origin`, `updated_at`, `updated_by`) and the table of saved versions,
    `n_parser_definition_revision`, from its model (`models.native.NativeParserDefinitionRevision`). Schema only,
    safe to run again, no backfill: an existing row is a v1 definition by the column default and gets no revision
    row (its first one is written when it is saved again).

    Two steps, each skipped when the catalog says it is done, so a re-run takes no lock:
    1. the missing columns (`pg_attribute` is read first, then `ADD COLUMN IF NOT EXISTS` under lock_timeout in
       one transaction; 212's shape). The NOT NULL DEFAULT columns are catalog changes on PostgreSQL 11+.
    2. the table (`to_regclass` first, then created from the model under lock_timeout: columns, the unique
       (definition_id, revision), the foreign key to `n_parser_definition` ON DELETE CASCADE, the index on
       `definition_id`; 209's shape). A new, empty table needs no CONCURRENTLY.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes these columns or
    the table; its inserts take the defaults (`schema_version` 1, `revision` 1), which the new code reads as a v1
    definition. Rollback: DROP TABLE n_parser_definition_revision; DROP COLUMN the six.
    """
    from models.native import NativeParserDefinitionRevision
    table = 'n_parser_definition'

    def columns(conn):
        return {row[0] for row in conn.execute(text(
            "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
            "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()}

    created = False
    with app.app_context():
        with db.engine.begin() as conn:
            present = columns(conn)
            missing = [(n, k) for n, k in _M214_COLUMNS if n not in present]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for n, k in missing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {n} {k}"))
        with db.engine.begin() as conn:
            name = NativeParserDefinitionRevision.__tablename__
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': name}).scalar() is None:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                NativeParserDefinitionRevision.__table__.create(bind=conn, checkfirst=True)
                created = True
        logger.info('[MIGRATE] 214: parser definition v2 columns and revision table ready%s%s.',
                    f" ({', '.join(n for n, _k in missing)} added)" if missing else '',
                    ' (n_parser_definition_revision created)' if created else '')


def _migrate_215_scan_report_metadata_and_table(app):
    """RPT-01 part 1: `n_test_import.scan_metadata JSON NULL` (what a report says about the scan run: scanner version,
    rule packs, files and lines of code, times; `services/parsers/scan_meta.py`), and the table the scan report lives
    in, `n_scan_report`, from its model (`models.native.NativeScanReport`) with its report-number sequence
    `n_scan_report_no_seq`. Schema only, safe to run again, no backfill: the raw reports of earlier imports are not
    kept, so their `scan_metadata` stays NULL and the report says "not recorded".

    Two steps, each skipped when the catalog says it is done, so a re-run takes no lock:
    1. the missing column (`pg_attribute` is read first, then `ADD COLUMN IF NOT EXISTS` under lock_timeout in one
       transaction; 212's shape). Nullable with no default: a catalog change only.
    2. the table (`to_regclass` first, then, under lock_timeout in one transaction: the sequence with
       `CREATE SEQUENCE IF NOT EXISTS`, then the table, its unique `report_no`, the foreign keys and the three
       indexes from the model; 214's shape). A new, empty table needs no CONCURRENTLY; one transaction means an
       interrupted run leaves neither half.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the column or the
    table. Rollback: DROP TABLE n_scan_report; DROP SEQUENCE n_scan_report_no_seq; DROP COLUMN scan_metadata.
    """
    from models.native import NativeScanReport
    table = 'n_test_import'

    def columns(conn):
        return {row[0] for row in conn.execute(text(
            "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
            "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()}

    created = False
    with app.app_context():
        with db.engine.begin() as conn:
            added = 'scan_metadata' not in columns(conn)
            if added:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS scan_metadata JSON"))
        with db.engine.begin() as conn:
            name = NativeScanReport.__tablename__
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': name}).scalar() is None:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(f'CREATE SEQUENCE IF NOT EXISTS {NativeScanReport.REPORT_NO_SEQUENCE.name}'))
                NativeScanReport.__table__.create(bind=conn, checkfirst=True)
                created = True
        logger.info('[MIGRATE] 215: scan metadata column and report table ready%s%s.',
                    ' (n_test_import.scan_metadata added)' if added else '',
                    ' (n_scan_report created)' if created else '')


def _migrate_216_scan_report_schedule(app):
    """RPT-04 part 1: the scheduled scan report. `n_scan_report_schedule` (from `NativeScanReportSchedule`), and on
    `n_scan_report` the columns `schedule_id` (INTEGER NULL), `origin` (VARCHAR(12) NOT NULL DEFAULT 'manual') and
    `recipients` (JSON NULL), with the two foreign keys between the tables and an index on `schedule_id`. Schema only,
    no backfill: every earlier report is a manual one, which is what the default says.

    Four steps, each skipped when the catalog says it is done, so a re-run (or `create_all`, which builds the table and
    the columns on a new database) takes no lock:
    1. the missing columns, one `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` under lock_timeout after `pg_attribute` was
       read. A constant default is a catalog change only.
    2. the table, when `to_regclass` finds none, with its indexes. The two foreign keys of the pair are `use_alter` in
       the model, so neither table needs the other to exist first.
    3. each foreign key, when `pg_constraint` has no constraint of that name.
    4. the index on `n_scan_report.schedule_id` (the delete looks reports up by it).

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the new columns or
    the table, and the INSERT it makes into `n_scan_report` takes the defaults. Rollback: DROP TABLE
    n_scan_report_schedule CASCADE; ALTER TABLE n_scan_report DROP COLUMN schedule_id, DROP COLUMN origin, DROP COLUMN
    recipients.
    """
    from models.native import NativeScanReport, NativeScanReportSchedule
    report_table = NativeScanReport.__tablename__
    schedule_table = NativeScanReportSchedule.__tablename__
    wanted = (('schedule_id', 'schedule_id INTEGER'),
              ('origin', "origin VARCHAR(12) NOT NULL DEFAULT 'manual'"),
              ('recipients', 'recipients JSON'))
    foreign_keys = (
        ('fk_n_scan_report_schedule_id', report_table,
         f'FOREIGN KEY (schedule_id) REFERENCES {schedule_table} (id) ON DELETE SET NULL'),
        ('fk_n_scan_report_schedule_last_report', schedule_table,
         f'FOREIGN KEY (last_report_id) REFERENCES {report_table} (id) ON DELETE SET NULL'),
    )
    index_name = 'ix_n_scan_report_schedule_id'

    done = {'columns': [], 'table': False, 'keys': [], 'index': False}
    with app.app_context():
        with db.engine.begin() as conn:
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
                "AND attnum > 0 AND NOT attisdropped"), {'table': report_table}).all()}
            missing = [(name, ddl) for name, ddl in wanted if name not in present]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(f"ALTER TABLE {report_table} " + ', '.join(
                    f'ADD COLUMN IF NOT EXISTS {ddl}' for _name, ddl in missing)))
                done['columns'] = [name for name, _ddl in missing]
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': schedule_table}).scalar() is None:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                NativeScanReportSchedule.__table__.create(bind=conn, checkfirst=True)
                done['table'] = True
        for name, table, definition in foreign_keys:
            with db.engine.begin() as conn:
                exists = conn.execute(text(
                    "SELECT 1 FROM pg_constraint WHERE conname = :name AND conrelid = to_regclass(:table)"),
                    {'name': name, 'table': table}).scalar()
                if not exists:
                    conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                    conn.execute(text(f'ALTER TABLE {table} ADD CONSTRAINT {name} {definition}'))
                    done['keys'].append(name)
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': index_name}).scalar() is None:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(f'CREATE INDEX IF NOT EXISTS {index_name} ON {report_table} (schedule_id)'))
                done['index'] = True
        logger.info('[MIGRATE] 216: scan report schedule ready%s%s%s%s.',
                    f" (columns added: {', '.join(done['columns'])})" if done['columns'] else '',
                    ' (n_scan_report_schedule created)' if done['table'] else '',
                    f" (foreign keys added: {', '.join(done['keys'])})" if done['keys'] else '',
                    ' (index added)' if done['index'] else '')

#: Migration 217's columns on `n_scan_report`: (column, type), in the order they are added. The two foreign keys are
#: ON DELETE SET NULL: a deleted import or report only forgets which baseline a comparison used.
_M217_COLUMNS = (
    ('kind', "VARCHAR(20) NOT NULL DEFAULT 'environment'"),
    ('baseline_report_id', 'INTEGER REFERENCES n_scan_report (id) ON DELETE SET NULL'),
    ('baseline_test_import_id', 'INTEGER REFERENCES n_test_import (id) ON DELETE SET NULL'),
    ('snapshot_data', 'BYTEA'),
    ('snapshot_schema', 'SMALLINT'),
)

#: (index name, column) on `n_scan_report`: LIFECYCLE-24 wants every foreign key into the deletable hierarchy led by an
#: index, and the report page looks the comparisons of a report up by `baseline_report_id`.
_M217_INDEXES = (
    ('ix_n_scan_report_baseline_report_id', 'baseline_report_id'),
    ('ix_n_scan_report_baseline_test_import_id', 'baseline_test_import_id'),
)


def _migrate_217_scan_report_kind_baseline_snapshot(app):
    """RPT-06 part 1: what a comparison (delta) report needs on `n_scan_report`: `kind` ('environment', the default for
    every existing row), the baseline it was compared against (`baseline_report_id`, `baseline_test_import_id`), and
    the data snapshot the PDF was drawn from (`snapshot_data`, gzip JSON, deferred in the model; `snapshot_schema`, the
    layout version of it). Schema only, safe to run again, no backfill: reports made before this keep a NULL snapshot
    and the comparison rebuilds their state from dates.

    Two steps, each skipped when the catalog says it is done, so a re-run takes no lock:
    1. the missing columns (`pg_attribute` is read first, then `ADD COLUMN IF NOT EXISTS` under lock_timeout in one
       transaction; 214's shape). `kind` is NOT NULL with a constant default, a catalog change on PostgreSQL 11+;
       the others are nullable.
    2. the missing indexes (`pg_indexes` is read first, then `CREATE INDEX IF NOT EXISTS` under lock_timeout). The
       table is small (one row per report), so no CONCURRENTLY.

    RPT-08's migration adds `kind` as well, with `IF NOT EXISTS`: whichever runs first creates it.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes these columns; its
    inserts take the defaults. Rollback: DROP the two indexes and the five columns.
    """
    table = 'n_scan_report'

    def columns(conn):
        return {row[0] for row in conn.execute(text(
            "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
            "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()}

    def indexes(conn):
        return {row[0] for row in conn.execute(text(
            "SELECT indexname FROM pg_indexes WHERE tablename = :table AND schemaname = current_schema()"),
            {'table': table}).all()}

    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:table)'), {'table': table}).scalar() is None:
                raise RuntimeError('217 needs n_scan_report, which migration 215 creates')
            missing = [(n, k) for n, k in _M217_COLUMNS if n not in columns(conn)]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for n, k in missing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {n} {k}"))
        with db.engine.begin() as conn:
            absent = [(name, column) for name, column in _M217_INDEXES if name not in indexes(conn)]
            if absent:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for name, column in absent:
                    conn.execute(text(f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({column})"))
        logger.info('[MIGRATE] 217: scan report kind, baseline and snapshot columns ready%s%s.',
                    f" ({', '.join(n for n, _k in missing)} added)" if missing else '',
                    f" ({', '.join(n for n, _c in absent)} created)" if absent else '')
#: Migration 218's columns on `n_scan_report`: (column, definition), in the order they are added. `kind` is also
#: added by RPT-06's migration 217 with the same definition; `ADD COLUMN IF NOT EXISTS` makes the order irrelevant.
_M218_COLUMNS = (
    ('kind', "VARCHAR(20) NOT NULL DEFAULT 'environment'"),
    ('product_type_id', 'INTEGER REFERENCES n_product_type (id)'),
    ('scope_json', 'JSON'),
)
_M218_INDEX = 'ix_n_scan_report_product_type_id'


def _migrate_218_scan_report_portfolio_scope(app):
    """RPT-08 part 1: what a portfolio (or project) report needs of `n_scan_report`: `environment_id` and `project_id`
    may be NULL (a portfolio report has no single environment and no single project), a `kind` column (RPT-06's 217
    adds the same one; whichever runs first creates it), `product_type_id` (the portfolio, a plain foreign key to
    `n_product_type`) with its index, and `scope_json` (the scope frozen at request time). Schema only, no backfill
    (every existing row is an environment report: `kind` defaults to 'environment'), safe to run again, in either
    order with 217.

    One step, skipped when the catalog says it is done, so a re-run takes no lock: `pg_attribute` is read for the two
    NOT NULL flags and the three columns, `to_regclass` for the index; what is missing is done under lock_timeout in
    one transaction (215's shape). `DROP NOT NULL` and the defaulted `kind` are catalog changes on PostgreSQL 11+; the
    table is small, so the index is built in the same transaction.

    Additive and safe under RollingUpdate: a pod of the previous release always fills `environment_id` and
    `project_id`, never reads the new columns, and its inserts take the `kind` default. Rollback (after deleting the
    portfolio and project rows): DROP INDEX; DROP COLUMN the three; SET NOT NULL on the two.
    """
    table = 'n_scan_report'
    with app.app_context():
        with db.engine.begin() as conn:
            rows = conn.execute(text(
                "SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = to_regclass(:table) "
                "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()
            present = {name: notnull for name, notnull in rows}
            relax = [c for c in ('environment_id', 'project_id') if present.get(c)]
            missing = [(n, d) for n, d in _M218_COLUMNS if n not in present]
            index_missing = conn.execute(text('SELECT to_regclass(:name)'), {'name': _M218_INDEX}).scalar() is None
            if relax or missing or index_missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for column in relax:
                    conn.execute(text(f"ALTER TABLE {table} ALTER COLUMN {column} DROP NOT NULL"))
                for name, definition in missing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {definition}"))
                if index_missing:
                    conn.execute(text(f"CREATE INDEX IF NOT EXISTS {_M218_INDEX} ON {table} (product_type_id)"))
        logger.info('[MIGRATE] 218: scan report portfolio scope ready%s%s.',
                    f" ({', '.join(n for n, _d in missing)} added)" if missing else '',
                    f" ({', '.join(relax)} made nullable)" if relax else '')


#: Migration 219's index; the model (`models/dashboard.py`) declares the same one.
M219_INDEX = 'uq_dashboard_user_email_lower'


def _migrate_219_dashboard_user_email_lower_unique(app):
    """LOGIN-07-F2: a unique index on `dashboard_user (lower(email))`. Schema only, no backfill, safe to run again.

    The sign-in and the Keycloak sync match a person by e-mail ignoring case (LOGIN-07), so two rows that differ only
    by the case of their e-mail make the person ambiguous; with one of them deactivated, the other used to let the
    deactivated person in. LOGIN-07 stopped creating such rows; this index keeps any path from creating one again.

    `to_regclass` is read first and nothing else runs when the index exists, so a re-run takes no lock. Otherwise, in
    one transaction under lock_timeout (a timeout leaves the migration unrecorded for the next boot, MIG-01): the
    table is locked in SHARE mode (writers wait, readers do not; the table holds one row per person, so the build is
    short), duplicate groups are counted, and the index is built only when there are none. When there are, an ERROR
    names their count (never the e-mails) and the migration returns without the index: the boot goes on and the
    migration is recorded. The code refuses an ambiguous match on its own (`user_identity.match_email`), so the index
    is defence in depth; a person who merges the rows deletes this migration's `migration_history` row and restarts.

    Additive and safe under RollingUpdate: a pod of the previous release stores e-mails lower-case and matches them
    ignoring case since LOGIN-07, so it never writes a row the index refuses. Rollback: DROP INDEX.
    """
    table = 'dashboard_user'
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': M219_INDEX}).scalar() is not None:
                logger.info('[MIGRATE] 219: %s already exists.', M219_INDEX)
                return
            conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
            conn.execute(text(f'LOCK TABLE {table} IN SHARE MODE'))
            groups = conn.execute(text(
                f'SELECT count(*) FROM (SELECT 1 FROM {table} WHERE email IS NOT NULL '
                f'GROUP BY lower(email) HAVING count(*) > 1) AS duplicate_groups')).scalar()
            if groups:
                logger.error('[MIGRATE] 219: %d e-mail address(es) are held by more than one %s row that differ only '
                             'by case; %s is not created. Sign-in and the Keycloak sync refuse such a match when one '
                             'row is deactivated. Merge the rows, delete 219 from migration_history and restart to '
                             'create the index.', groups, table, M219_INDEX)
                return
            conn.execute(text(f'CREATE UNIQUE INDEX IF NOT EXISTS {M219_INDEX} ON {table} (lower(email))'))
        logger.info('[MIGRATE] 219: %s on %s created.', M219_INDEX, table)


def _migrate_220_scan_report_notify_claimed_at(app):
    """RPT-01-F1: `n_scan_report.notify_claimed_at`, when the current e-mail attempt was claimed. A worker that dies
    between the claim and recording the send left the row with `notify_attempts` raised and no `notify_error`, and
    the e-mail was never due again; with the claim time, a claim older than a few minutes is due again (within the
    attempt cap). Schema only, nullable, no backfill: a row claimed before this has NULL and is never
    taken over (whether it is still in flight cannot be told).

    `pg_attribute` is read first and the column added under lock_timeout only when it is missing (217's shape), so a
    re-run takes no lock. Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes
    the column. Rollback: DROP COLUMN notify_claimed_at.
    """
    table = 'n_scan_report'
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:table)'), {'table': table}).scalar() is None:
                raise RuntimeError('220 needs n_scan_report, which migration 215 creates')
            present = conn.execute(text(
                "SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(:table) AND attname = 'notify_claimed_at' "
                "AND attnum > 0 AND NOT attisdropped"), {'table': table}).scalar() is not None
            if not present:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS notify_claimed_at TIMESTAMP"))
        logger.info('[MIGRATE] 220: scan report notify_claimed_at %s.', 'present' if present else 'added')


#: PERF-04 (migration 221): the one index it builds. The name is also the model's (`AIReview.__table_args__`).
M221_INDEX_NAME = 'idx_ai_review_pending_created'


def _migrate_221_ai_review_pending_index(app):
    """PERF-04: a partial index on the `ai_review` rows still waiting for an answer. Schema only, safe to run again.

    `recover_orphaned_pending_reviews` (the first thing the one-minute catch-up sweep does) asks for
    `verdict = 'pending' AND created_at <= <30 minutes ago>`. Nothing indexed `verdict` or `created_at`, so each tick
    read the whole table: production showed 62 full scans in 62.4 minutes (12,386,546 tuples read = 62 x the 199,783
    live rows, 3 `seq_scan` counts per query for the leader and its two parallel workers), about 29 ms and 9,800
    buffers per minute to find, normally, no row. Pending rows are a handful at any moment, so the index is
    `(created_at) WHERE verdict = 'pending'`: a few pages, and every pending lookup that has a `created_at` bound
    (or none) can use it. The writers of `ai_review` pay for it only when a row is or was `pending`.

    Built CONCURRENTLY (as 190): no lock that blocks the review writers. It cannot run inside a transaction, hence
    the AUTOCOMMIT connection. The invalid-leftover check of 190 makes a re-run safe: an interrupted build leaves an
    INVALID index that `IF NOT EXISTS` would take for done, so the name is read from `pg_index` first
    (`to_regclass`, following `search_path`) and an invalid leftover is dropped before the build. A failure is not
    swallowed, so the migration stays unrecorded and runs again on the next boot. Additive and safe under
    RollingUpdate: the previous release neither needs nor sees the index. Rollback: DROP INDEX; every reader is
    correct without it, only slower.
    """
    with app.app_context():
        with _bounded_autocommit() as conn:
            if conn.execute(text('SELECT to_regclass(:table)'), {'table': 'ai_review'}).scalar() is None:
                raise RuntimeError('221 needs ai_review, which migration 007 creates')
            valid = conn.execute(
                text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                {'name': M221_INDEX_NAME}).scalar()
            if valid is False:
                logger.warning(f'[MIGRATE] 221: {M221_INDEX_NAME} exists but is INVALID (an interrupted build); '
                               f'rebuilding.')
                conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {M221_INDEX_NAME}'))
            conn.execute(text(
                f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {M221_INDEX_NAME} ON ai_review (created_at) "
                f"WHERE verdict = 'pending'"))
        logger.info('[MIGRATE] 221: ai_review pending index ready.')


#: RPT-02 (migration 222): the columns it adds to `n_scan_report` and the one index, in the order they are made.
_M222_COLUMNS = (
    ('format', "VARCHAR(8) NOT NULL DEFAULT 'pdf'"),
    ('pruned_at', 'TIMESTAMP'),
)
M222_INDEX = 'ix_n_scan_report_retention'


def _migrate_222_scan_report_format_and_pruned_at(app):
    """RPT-02 part 1: `n_scan_report.format` (`pdf`, `docx` or `csv`; the file's kind, every existing row is a PDF),
    `pruned_at` (when the retention job removed the file's bytes; nothing writes it before RPT-02 part 3) and the
    partial index the retention job will read (`generated_at` of the ready rows whose bytes are still held).

    Schema only, safe to run again, no backfill: `format` is NOT NULL with a constant default (a catalog change on
    PostgreSQL 11+, the rows are not rewritten), `pruned_at` is nullable. Two steps, each skipped when the catalog says
    it is done, so a re-run takes no lock (217's shape): `pg_attribute` is read first and the missing columns are added
    under `lock_timeout` in one transaction; then `pg_indexes` is read and the index created under `lock_timeout`.
    The table is small (one row per report), so no CONCURRENTLY.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes these columns, and
    its inserts take the `pdf` default. Rollback: DROP INDEX ix_n_scan_report_retention; DROP COLUMN format, pruned_at.
    """
    table = 'n_scan_report'
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:table)'), {'table': table}).scalar() is None:
                raise RuntimeError('222 needs n_scan_report, which migration 215 creates')
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
                "AND attnum > 0 AND NOT attisdropped"), {'table': table}).all()}
            missing = [(n, k) for n, k in _M222_COLUMNS if n not in present]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                for n, k in missing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {n} {k}"))
        with db.engine.begin() as conn:
            indexed = conn.execute(text(
                "SELECT 1 FROM pg_indexes WHERE tablename = :table AND schemaname = current_schema() "
                "AND indexname = :name"), {'table': table, 'name': M222_INDEX}).scalar() is not None
            if not indexed:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(
                    f"CREATE INDEX IF NOT EXISTS {M222_INDEX} ON {table} (generated_at) "
                    f"WHERE status = 'ready' AND pruned_at IS NULL"))
        logger.info('[MIGRATE] 222: scan report format and pruned_at ready%s%s.',
                    f" ({', '.join(n for n, _k in missing)} added)" if missing else '',
                    f" ({M222_INDEX} created)" if not indexed else '')


def _migrate_223_scan_report_signature_info(app):
    """RPT-03 part 1: `n_scan_report.signature_info` (JSON, NULL): what the electronic seal of a report's PDF was
    (level, signer, certificate fingerprint, time stamp result), written by the queue with the signed file. NULL is a
    report that was not sealed: every report made before this migration, and every Word or CSV file.

    Schema only, safe to run again, no backfill: `pg_attribute` is read first and the column is added under
    `lock_timeout` only when it is missing, so a re-run takes no lock (222's shape). A nullable column with no default
    is a catalog change; no row is rewritten.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the column.
    Rollback: ALTER TABLE n_scan_report DROP COLUMN signature_info.
    """
    table = 'n_scan_report'
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:table)'), {'table': table}).scalar() is None:
                raise RuntimeError('223 needs n_scan_report, which migration 215 creates')
            present = conn.execute(text(
                "SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(:table) "
                "AND attname = 'signature_info' AND attnum > 0 AND NOT attisdropped"), {'table': table}).scalar()
            if present is None:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS signature_info JSON"))
        logger.info('[MIGRATE] 223: scan report signature_info ready%s.',
                    ' (column added)' if present is None else '')


#: DB-02 (migration 225): the tables migrations 028 and 059 used to create. No model, no reader; production held 0 rows
#: in both on 2026-10-10, and pg_stat_user_tables showed no insert, update or delete since its statistics reset.
M225_TABLES = ('n_project_prioritization_engine', 'n_project_team')


def _m225_drop_table(table):
    """One table's whole migration step in its own transaction, committed before the caller goes on to the next.

    Absent: nothing happens and no lock is taken. Present: ACCESS EXCLUSIVE under `lock_timeout` in a savepoint, then
    count, then drop or leave with one WARNING. `to_regclass` follows `search_path` like the statements do.
    """
    with db.engine.begin() as conn:
        if conn.execute(text('SELECT to_regclass(:table)'), {'table': table}).scalar() is None:
            logger.info(f'[MIGRATE] 225: {table} is already gone.')
            return
        with conn.begin_nested():
            conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
            conn.execute(text(f'LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE'))
            has_rows = conn.execute(text(f'SELECT EXISTS (SELECT 1 FROM {table})')).scalar()
            if has_rows:
                logger.warning(f'[MIGRATE] 225: {table} holds rows; left in place. Migration 225 never '
                               f'deletes data: a person has to decide what these rows mean.')
                return
            conn.execute(text(f'DROP TABLE {table}'))
    logger.info(f'[MIGRATE] 225: dropped the empty table {table}.')


def _migrate_225_drop_modelless_project_tables(app):
    """DB-02: drop `n_project_prioritization_engine` (028) and `n_project_team` (059). Safe to run again, refuses to
    destroy data, and never holds up the migrations after it.

    Per table, and each table in its own transaction that commits before the next one starts (`_m225_drop_table`):
    absent, nothing happens and no lock is taken (`to_regclass`, which follows `search_path` like the statements).
    Present: the table is locked ACCESS EXCLUSIVE under `lock_timeout`, inside a savepoint, and only then counted, so a
    row cannot arrive between the count and the drop. With rows it is left alone and one WARNING says so (the
    migration is then recorded: a person decides what the rows mean, and the log is where they find out). Empty, it is
    dropped.

    Locks. `DROP TABLE` of a table with foreign keys takes ACCESS EXCLUSIVE on the tables it references, to remove the
    foreign key triggers: `n_project` and `n_team` for `n_project_team`, `n_prioritization_engine` for
    `n_project_prioritization_engine`. Each lock is held until that table's transaction commits. `lock_timeout` bounds
    every wait (the parents' too) but not the hold, so the tables go one transaction each: the locks of the first table
    are released before the migration waits for the second, and a reader of a parent queues behind this migration only
    while it is waiting for that parent's own table.

    A lock timeout (SQLSTATE 55P03) or a deadlock (40P01) on a table is caught here, unlike MIG-01/MIG-02's retry of
    other migrations: that table's transaction is rolled back, one WARNING names it and says it stays until a later
    run, and the migration goes on and is recorded. A table nothing reads is not worth stopping the boot: a blocked
    run would stop every migration after this one (`RUN_LOCK_TIMEOUT`) and keep the schema gate behind. A leftover
    table is inert; drop it by hand (the rollback DDL below is its definition) or in a later migration. Every other
    error propagates as before.

    Safe under RollingUpdate: the previous release neither reads nor writes either table (grep of the whole code base;
    it is the code that stopped using them on 2026-08-21). Rollback: the DDL that 028 and 059 held:
    `CREATE TABLE n_project_prioritization_engine (project_id INTEGER PRIMARY KEY, engine_id INTEGER NOT NULL
    REFERENCES n_prioritization_engine(id) ON DELETE CASCADE)` and `CREATE TABLE n_project_team (project_id INTEGER NOT
    NULL REFERENCES n_project(id), team_id INTEGER NOT NULL REFERENCES n_team(id), access_level VARCHAR(20) NOT NULL,
    granted_by VARCHAR(100), granted_at TIMESTAMP DEFAULT NOW(), PRIMARY KEY (project_id, team_id))`; both were empty.
    """
    with app.app_context():
        for table in M225_TABLES:
            try:
                _m225_drop_table(table)
            except Exception as exc:
                if _lock_conflict(exc) is None:
                    raise
                logger.warning(f'[MIGRATE] 225: {table} was locked by another transaction ({LOCK_NOT_AVAILABLE} lock '
                               f'timeout or {DEADLOCK_DETECTED} deadlock); left in place until a later run. The '
                               f'migration goes on: this cleanup must not hold up the ones after it.')


def _migrate_226_create_nvd_product_cve(app):
    """CPE-02-F4 part 1: `n_nvd_product_cve` (`models.native.NativeNvdProductCve`), the product map the history signal
    reads: for an NVD application product (`vendor:product`), the CVEs NVD ties it to. Schema only.

    A new, empty table, filled by the intel feed's `nvd-cve` apply and by an NVD JSON 2.0 upload
    (`services/nvd_product_map.py`); nothing is backfilled. Safe to run again: the table and its index are created
    with IF NOT EXISTS, and `to_regclass` / `pg_indexes` are read first, so a re-run takes no lock at all (the index is
    only created when it is missing). `lock_timeout` so a first run never queues behind anything. The table is new and
    empty, so no CONCURRENTLY is needed for the index on `cve` (the delta's per-CVE delete).

    Additive and safe under RollingUpdate: a pod of the previous release never reads or writes it. Not keyed to a
    finding (`finding_deletion_service` and `test_lifecycle_23` are unchanged). Rollback: DROP TABLE n_nvd_product_cve;
    nothing references it.
    """
    table, index = 'n_nvd_product_cve', 'ix_n_nvd_product_cve_cve'
    with app.app_context():
        with db.engine.begin() as conn:
            existed = conn.execute(text('SELECT to_regclass(:table)'), {'table': table}).scalar() is not None
            if not existed:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text("""
                    CREATE TABLE IF NOT EXISTS n_nvd_product_cve (
                        product VARCHAR(255) NOT NULL,
                        cve VARCHAR(50) NOT NULL,
                        vuln_status VARCHAR(40),
                        last_modified_at TIMESTAMP,
                        app_product_count INTEGER NOT NULL,
                        cna_ecosystems JSONB,
                        source VARCHAR(60) NOT NULL,
                        as_of TIMESTAMP NOT NULL,
                        PRIMARY KEY (product, cve)
                    )"""))
        with db.engine.begin() as conn:
            indexed = conn.execute(text(
                "SELECT 1 FROM pg_indexes WHERE tablename = :table AND schemaname = current_schema() "
                "AND indexname = :name"), {'table': table, 'name': index}).scalar() is not None
            if not indexed:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text(f"CREATE INDEX IF NOT EXISTS {index} ON {table} (cve)"))
        logger.info('[MIGRATE] 226: n_nvd_product_cve ready%s%s.', '' if existed else ' (table created)',
                    '' if indexed else f' ({index} created)')


def _migrate_232_create_advisory_enrichment(app):
    """FEED-ENRICH-01 part 3: `n_advisory_enrichment` (`models.native.NativeAdvisoryEnrichment`), the facts the intel
    feed's `advisory-enrichment` section (or an import of the same rows) adds to the advisory records: CPE products and
    their package bridges, aliases, derived fix versions. Schema only.

    228's pattern: the catalog is read first (`to_regclass`) and a table that exists is left alone, so a re-run takes no
    lock at all; a missing table is created from the model (columns, defaults, the unique `row_key`, the indexes) under
    lock_timeout. A new, empty table needs no CONCURRENTLY. Nothing is backfilled: the rows come only from a feed apply
    or an import (`advisory_enrichment_service.apply_rows`). No foreign key: the facts are keyed by advisory and CVE ids,
    which outlive any advisory row.

    Additive and safe under RollingUpdate: a pod of the previous release never reads or writes the table, and a pod of
    this release reads an empty table exactly as no enrichment. Rollback: DROP TABLE n_advisory_enrichment; nothing
    references it.
    """
    from models.native import NativeAdvisoryEnrichment
    table = NativeAdvisoryEnrichment.__tablename__
    with app.app_context():
        with db.engine.begin() as conn:
            existed = conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is not None
            if not existed:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                NativeAdvisoryEnrichment.__table__.create(bind=conn, checkfirst=True)
        logger.info('[MIGRATE] 232: %s ready%s.', table, '' if existed else ' (table created)')


#: Migration 233's index (CVP-09 part 1) and its predicate. The predicate is `FindingsService._robust_active_filter()`
#: in the form PostgreSQL normalises it to (`active = true` becomes `active`, `false_p = false` becomes `NOT false_p`),
#: the same form as `ix_n_finding_cve_open` (130). `models.native.NativeFinding` declares the same index.
M233_INDEX_NAME = 'ix_n_finding_cwe_open'
M233_INDEX_WHERE = ("cwe IS NOT NULL AND cwe <> '' AND active AND mitigated IS NULL "
                    "AND NOT false_p AND NOT duplicate AND NOT out_of_scope AND NOT risk_accepted")


def _migrate_233_finding_cwe_open_index(app):
    """CVP-09 part 1: a partial index on `n_finding (cwe)` holding only the open rows. Schema only, safe to run again.

    The CWE page (`services/cwe_page_service.py`) and `/findings?cwe=<n>` both filter on `FindingsService._cwe_filter`
    (`cwe IN ('89', 'CWE-89')`) together with the robust-active filter. Nothing indexed `cwe`, so each of those reads
    was a scan of `n_finding`, the biggest table. The index holds the open rows that carry a CWE, keyed on `cwe`; the
    code-scope condition (not a dependency finding, a tag match) is applied to the few rows it returns.

    Built CONCURRENTLY (190's and 221's pattern): no lock that blocks an import writing `n_finding`. It cannot run
    inside a transaction, hence the AUTOCOMMIT connection from `_bounded_autocommit()`, which carries the MIG-01 lock
    bound (MIG-03): a wait behind an old pod's transaction ends as a lock timeout that the runner retries. The catalog
    is read first (`pg_index`, through `to_regclass` so it follows `search_path` like the build): a valid index means
    there is nothing to do, so a re-run takes no lock at all; an INVALID leftover of an interrupted build is dropped and
    built again. A failure is not swallowed, so the migration stays unrecorded and runs again on the next boot.

    Additive and safe under RollingUpdate: a pod of the previous release neither needs nor sees the index.
    Rollback: DROP INDEX ix_n_finding_cwe_open; every reader is correct without it, only slower.
    """
    with app.app_context():
        with _bounded_autocommit() as conn:
            valid = conn.execute(
                text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                {'name': M233_INDEX_NAME}).scalar()
            if valid is True:
                logger.info(f'[MIGRATE] 233: {M233_INDEX_NAME} already exists.')
                return
            if valid is False:
                logger.warning(f'[MIGRATE] 233: {M233_INDEX_NAME} exists but is INVALID (an interrupted build); '
                               f'rebuilding.')
                conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {M233_INDEX_NAME}'))
            conn.execute(text(
                f'CREATE INDEX CONCURRENTLY IF NOT EXISTS {M233_INDEX_NAME} ON n_finding (cwe) '
                f'WHERE {M233_INDEX_WHERE}'))
        logger.info(f'[MIGRATE] 233: {M233_INDEX_NAME} ready.')


#: Migration 234's indexes (the 2026-10-17 API latency report, fixes 5 and 9): (name, table, column list, WHERE or None).
#: The first is the workbench page order; its predicate is `FindingsService._robust_active_filter()` in the form
#: PostgreSQL normalises it to (as `M233_INDEX_WHERE`, without the CWE conditions), so the planner can prove it from the
#: default `/findings` query's WHERE. `models.native.NativeFinding` and `models.dashboard.AIReview` declare the same
#: three indexes.
M234_FINDING_OPEN_WHERE = ('active AND mitigated IS NULL AND NOT false_p AND NOT duplicate AND NOT out_of_scope '
                           'AND NOT risk_accepted')
M234_INDEXES = (
    ('ix_n_finding_open_priority_date', 'n_finding', 'priority DESC NULLS LAST, date DESC', M234_FINDING_OPEN_WHERE),
    ('ix_ai_review_status_decision', 'ai_review', 'status_type, decision_ref', None),
    ('ix_ai_review_created_at', 'ai_review', 'created_at', None),
)


def _migrate_234_perf_workbench_sort_and_ai_review_indexes(app):
    """Latency report fixes 5 and 9: three indexes, no data change. Schema only, safe to run again.

    1. `ix_n_finding_open_priority_date ON n_finding (priority DESC NULLS LAST, date DESC) WHERE <robust active>`: the
       workbench (`/findings`, `/triage`, `/my-queue`) orders by `priority DESC NULLS LAST, date DESC` with OFFSET and
       LIMIT 50. Nothing served that order (`idx_finding_priority_date` is ascending and was never scanned), so every
       page sorted the ~17.8k active rows in production. The index holds only open rows in page order, so the first
       page reads 50 index entries. Predicate = the default query's WHERE, so a request narrowed by project or filter
       still can use it (the planner decides).
    2. `ix_ai_review_status_decision ON ai_review (status_type, decision_ref)`: the risk-acceptance precheck lookup
       (`status_type = 'risk_accepted_precheck' AND decision_ref IN (...)`, routes/projects.py) was a parallel
       sequential scan of ~200k rows per view.
    3. `ix_ai_review_created_at ON ai_review (created_at)`: `ORDER BY created_at DESC` (the /brief flagged-review
       preview, the precheck lookup's sort) and the `created_at >= cutoff` ranges of `get_ai_review_stats`.

    Built CONCURRENTLY through `_bounded_autocommit()` (233's pattern; MIG-01/MIG-03 lock bound): no lock that blocks an
    import or a review writer, and a wait behind an old pod's transaction ends as a lock timeout the runner retries.
    Each index's catalog row is read first (`pg_index` through `to_regclass`): valid means nothing to do, so a re-run
    takes no lock; an INVALID leftover of an interrupted build is dropped and built again. A failure is not
    swallowed: the migration stays unrecorded and runs again on the next boot, resuming at the first missing index.

    Additive and safe under RollingUpdate: a pod of the previous release neither needs nor sees the indexes; writers
    maintain them (a little extra work on `n_finding` updates that touch the open set). Rollback: DROP INDEX the three
    names; every reader is correct without them, only slower.
    """
    with app.app_context():
        with _bounded_autocommit() as conn:
            for name, table, columns, where in M234_INDEXES:
                if conn.execute(text('SELECT to_regclass(:table)'), {'table': table}).scalar() is None:
                    raise RuntimeError(f'234 needs {table}')
                valid = conn.execute(
                    text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                    {'name': name}).scalar()
                if valid is True:
                    logger.info(f'[MIGRATE] 234: {name} already exists.')
                    continue
                if valid is False:
                    logger.warning(f'[MIGRATE] 234: {name} exists but is INVALID (an interrupted build); rebuilding.')
                    conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {name}'))
                statement = f'CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON {table} ({columns})'
                if where:
                    statement += f' WHERE {where}'
                conn.execute(text(statement))
                logger.info(f'[MIGRATE] 234: {name} ready.')
def _migrate_235_create_product_snapshot_weekly_rollup(app):
    """PERF-2c: create the empty closed-week product snapshot rollup.

    The nightly job performs the bounded backfill; doing it at boot would aggregate the 1.59-million-row production
    source table inside the migration path.  The catalog is read before taking a lock, a missing table is created
    under MIG-01's bounded lock wait, and a re-run that finds it does no DDL.  The model creates the composite primary
    key (one row per product/week) and the week-start index used by the all-product readers.

    Additive and safe under RollingUpdate: old pods ignore the new table, and new readers retain their old-query
    fallback while it is empty.  Rollback: DROP TABLE product_snapshot_weekly_rollup; readers fall back automatically.
    """
    from models.dashboard import ProductSnapshotWeeklyRollup
    table = ProductSnapshotWeeklyRollup.__tablename__
    with app.app_context():
        with db.engine.begin() as conn:
            existed = conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is not None
            if not existed:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                ProductSnapshotWeeklyRollup.__table__.create(bind=conn, checkfirst=True)
        logger.info('[MIGRATE] 235: %s ready%s (no data backfill).', table,
                    '' if existed else ' (table created)')


#: Migration 236 (latency report fix 14): (index to drop, index to keep, table). The kept name is the one the model
#: declares (`index=True` makes `ix_<table>_<column>`); the dropped one came from an old migration (040, 062, 084, 088,
#: 124) and, on a fresh database, is created again by those migrations before 236 runs.
M236_DUPLICATE_INDEXES = (
    ('idx_finding_test_id', 'ix_n_finding_test_id', 'n_finding'),
    ('idx_environment_project_id', 'ix_n_environment_project_id', 'n_environment'),
    ('idx_test_environment_id', 'ix_n_test_environment_id', 'n_test'),
    ('ix_finding_adv_verdict_cve', 'ix_n_finding_advisory_verdict_cve', 'n_finding_advisory_verdict'),
    ('ix_finding_adv_verdict_verdict', 'ix_n_finding_advisory_verdict_verdict', 'n_finding_advisory_verdict'),
    ('ix_finding_adv_verdict_eco', 'ix_n_finding_advisory_verdict_ecosystem', 'n_finding_advisory_verdict'),
    ('idx_test_import_artifact_hash', 'ix_n_test_import_artifact_hash', 'n_test_import'),
    ('idx_test_import_test_id', 'ix_n_test_import_test_id', 'n_test_import'),
    ('idx_no_fix_auto_ra_finding_id', 'ix_n_no_fix_auto_ra_finding_id', 'n_no_fix_auto_ra'),
    ('idx_no_fix_auto_ra_ra_id', 'ix_n_no_fix_auto_ra_risk_acceptance_id', 'n_no_fix_auto_ra'),
    ('idx_no_fix_next_check', 'ix_n_no_fix_auto_ra_next_check_at', 'n_no_fix_auto_ra'),
)
#: Not a pair: migration 051's ascending `(priority, date)`, which no `ORDER BY priority DESC NULLS LAST, date DESC`
#: can use. Dropped once 234's index (which does serve that order) is valid, with no definition comparison.
M236_SUPERSEDED_INDEX = ('idx_finding_priority_date', 'ix_n_finding_open_priority_date', 'n_finding')

_INDEXDEF_PATTERN = re.compile(r'^CREATE (UNIQUE )?INDEX \S+ ON (.+)$', re.DOTALL)


def _m236_index_state(conn, name):
    """What the catalogue says about index `name` (through `to_regclass`, so it follows `search_path` like the DDL):
    None when absent, else a dict with the table, validity, uniqueness, the definition without name and uniqueness,
    and whether a constraint (primary key, unique, exclusion) owns it."""
    row = conn.execute(text(
        'SELECT c.relname, i.indisvalid, pg_get_indexdef(i.indexrelid), '
        'EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid) '
        'FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid WHERE i.indexrelid = to_regclass(:name)'),
        {'name': name}).first()
    if row is None:
        return None
    table, valid, definition, constrained = row
    match = _INDEXDEF_PATTERN.match(definition)
    if match is None:
        return {'table': table, 'valid': valid, 'unique': None, 'definition': definition, 'constrained': constrained}
    return {'table': table, 'valid': valid, 'unique': bool(match.group(1)), 'definition': match.group(2),
            'constrained': constrained}


def _m236_skip_reason(dropped, kept, table, compare=True):
    """None when `dropped` may go, else why it stays. `dropped` and `kept` come from `_m236_index_state`.

    Dropped only when the kept index exists, is valid and sits on the same table, and the dropped one backs no
    constraint. With `compare`, the two definitions (table, method, columns, order, operator class, predicate) must be
    equal; uniqueness may differ only in the kept index's favour (a unique index serves every read a plain one does,
    never the other way round)."""
    if dropped['constrained']:
        return 'it backs a constraint'
    if dropped['table'] != table:
        return f'it is on {dropped["table"]}, not {table}'
    if kept is None:
        return 'the index to keep does not exist'
    if kept['table'] != table:
        return f'the index to keep is on {kept["table"]}, not {table}'
    if not kept['valid']:
        return 'the index to keep is INVALID'
    if not compare:
        return None
    if dropped['unique'] is None or kept['unique'] is None or dropped['definition'] != kept['definition']:
        return 'the definitions differ'
    if dropped['unique'] and not kept['unique']:
        return 'it is unique and the index to keep is not'
    return None


def _migrate_236_drop_duplicate_indexes(app):
    """Latency report fix 14: drop the second index of each pair on the same columns, and `idx_finding_priority_date`.
    Schema only, safe to run again.

    Eleven pairs exist in production (`prod_evidence.json`): an old migration made `idx_*` (or, for the advisory verdict
    table, `ix_finding_adv_verdict_*`) and the model's `index=True` made `ix_n_<table>_<column>` as well, so every write
    maintained two copies. The model-declared name stays (`create_all` on a fresh database and a migrated one end up
    identical; for the verdict table the model used to declare both and now declares only the `ix_n_*` three). The
    old migrations stay untouched (they must run again on a fresh database exactly as written); 236 runs after all of
    them, so the end state is the same either way.
    Each drop happens only after the catalogue says so (`_m236_skip_reason`): the kept index exists and is valid, both
    are on the same table with the same definition, and the dropped one backs no constraint (`pg_constraint.conindid`);
    otherwise it is skipped with a log line. `idx_finding_priority_date` (ascending, 0 scans, no query could use it) goes
    when 234's `ix_n_finding_open_priority_date` is valid.

    `DROP INDEX CONCURRENTLY IF EXISTS` through `_bounded_autocommit()` (233's and 234's pattern, MIG-01/MIG-03): it
    waits for no write, and a wait behind an old pod's transaction ends as a lock timeout the runner retries. An index
    that is already gone is not touched, so a re-run issues no DROP and takes no lock. A failure is not swallowed: the
    migration stays unrecorded and resumes with the first index still present.

    Safe under RollingUpdate: no query names an index, the planner uses the one that is left.
    Rollback: CREATE INDEX the dropped names on the same columns; only write cost and size come back.
    """
    with app.app_context():
        with _bounded_autocommit() as conn:
            plan = [(dropped, kept, table, True) for dropped, kept, table in M236_DUPLICATE_INDEXES]
            plan.append(M236_SUPERSEDED_INDEX + (False,))
            for dropped_name, kept_name, table, compare in plan:
                dropped = _m236_index_state(conn, dropped_name)
                if dropped is None:
                    logger.info(f'[MIGRATE] 236: {dropped_name} is already gone.')
                    continue
                reason = _m236_skip_reason(dropped, _m236_index_state(conn, kept_name), table, compare)
                if reason is not None:
                    logger.warning(f'[MIGRATE] 236: {dropped_name} stays: {reason}.')
                    continue
                conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {dropped_name}'))
                logger.info(f'[MIGRATE] 236: dropped {dropped_name} (kept {kept_name}).')


#: Migration 237 (latency report, prefix-redundant indexes): (index to drop, the indexes that may stand in for it in
#: order of preference, table). Read from production on 2026-10-17 (`internal review evidence
#: prod-prefix-indexes-2026-10-17.jsonl`): each dropped index is a plain single-table btree on the leading columns of
#: its stand-in, which is a unique constraint or a plain index the model also declares. The stand-ins are never
#: themselves dropped here, so a skipped drop cannot leave a column without an index. Left out on purpose:
#: `ix_n_finding_test_id` (236 keeps it as the survivor of its pair, 236's tests pin it, and its twin was the hot
#: `n_finding` lookup), and every index 236 drops.
M237_PREFIX_INDEXES = (
    ('ix_n_advisory_intel_advisory_id', ('uq_advisory_cve_package_range',), 'n_advisory_intel'),
    ('ix_n_advisory_intel_cve', ('ix_advisory_cve_eco_pkg',), 'n_advisory_intel'),
    ('ix_scheduled_job_run_job_name', ('ix_scheduled_job_run_job_started',), 'scheduled_job_run'),
    ('idx_finding_obs_import', ('uq_finding_observation_import_finding',), 'n_finding_observation'),
    ('ix_ai_review_job_finding_id', ('uq_ai_review_job_identity',), 'ai_review_job'),
    ('idx_ai_review_job_finding', ('uq_ai_review_job_identity',), 'ai_review_job'),
    ('idx_ra_revision_ra_id', ('uq_ra_revision_no',), 'n_risk_acceptance_revision'),
    ('ix_n_risk_acceptance_revision_risk_acceptance_id', ('uq_ra_revision_no',), 'n_risk_acceptance_revision'),
    ('ix_api_token_scope_api_token_id', ('uq_api_token_scope_project', 'uq_api_token_scope_portfolio'),
     'api_token_scope'),
    ('ix_n_taxonomy_standard', ('uq_taxonomy_std_ver_code',), 'n_taxonomy'),
    ('ix_n_environment_product_id', ('uq_n_environment_product_name',), 'n_environment'),
    ('ix_manual_scan_task_job_id', ('uq_manual_scan_task_job_scanner',), 'manual_scan_task'),
    ('ix_manual_scan_job_status', ('idx_manual_scan_job_dispatch',), 'manual_scan_job'),
    ('ix_manual_scan_job_environment_id', ('idx_manual_scan_job_env_status',), 'manual_scan_job'),
    ('ix_manual_scan_report_task_id', ('uq_manual_scan_report_delivery',), 'manual_scan_report'),
    ('idx_manual_scan_log_archive_job_attempt', ('uq_manual_scan_log_archive_identity',),
     'manual_scan_log_archive'),
    ('ix_manual_scan_log_archive_job_id', ('uq_manual_scan_log_archive_identity',), 'manual_scan_log_archive'),
    ('ix_n_dast_route_product_id', ('uq_n_dast_route_product_host_prefix',), 'n_dast_route'),
    ('ix_n_dast_route_source_product_id', ('ix_n_dast_route_source_product_kind_label',), 'n_dast_route_source'),
    ('ix_n_dast_route_suggestion_dismissal_product_id', ('uq_n_dast_route_suggestion_dismissal',),
     'n_dast_route_suggestion_dismissal'),
    ('ix_n_parser_definition_revision_definition_id', ('uq_n_parser_definition_revision',),
     'n_parser_definition_revision'),
)


def _m237_index_info(conn, name):
    """What the catalogue says about index `name` (through `to_regclass`, so it follows `search_path` like the DDL):
    None when absent, else a dict with the table, access method, flags, key columns, operator classes, collations and
    sort options of the key columns, and whether a constraint owns it."""
    row = conn.execute(text(
        'SELECT t.relname, am.amname, i.indisvalid, i.indisready, i.indislive, i.indisunique, i.indisreplident, '
        'i.indisclustered, i.indpred IS NOT NULL, i.indexprs IS NOT NULL, i.indnkeyatts, i.indnatts, '
        'i.indkey::text, i.indclass::text, i.indcollation::text, i.indoption::text, '
        'EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid) '
        'FROM pg_index i JOIN pg_class t ON t.oid = i.indrelid JOIN pg_class c ON c.oid = i.indexrelid '
        'JOIN pg_am am ON am.oid = c.relam WHERE i.indexrelid = to_regclass(:name)'), {'name': name}).first()
    if row is None:
        return None
    (table, method, valid, ready, live, unique, replident, clustered, partial, expressions, keys, natts,
     indkey, indclass, indcollation, indoption, constrained) = row

    def leading(text_vector):
        return tuple(int(part) for part in text_vector.split())[:keys]
    return {'table': table, 'method': method, 'usable': bool(valid and ready and live), 'valid': bool(valid),
            'unique': bool(unique), 'replident': bool(replident), 'clustered': bool(clustered),
            'partial': bool(partial), 'expressions': bool(expressions), 'keys': keys, 'include': natts - keys,
            'columns': leading(indkey), 'classes': leading(indclass), 'collations': leading(indcollation),
            'options': leading(indoption), 'constrained': bool(constrained)}


def _m237_skip_reason(dropped, covering, table):
    """None when `dropped` may go because of `covering`, else why it stays. Both come from `_m237_index_info`.

    The dropped index must be a plain index of `table`: no constraint, not unique, not partial, no expression, no
    INCLUDE column, not the replica identity or the clustering index, and a btree (only a btree answers a lookup on its
    leading columns; the covering index's method is then required to match). The covering index must be a valid, ready
    index of the same table and access method, with no predicate and no expression, whose first key columns are the dropped
    index's columns in the same order with the same operator class, collation and sort option, so every lookup the
    dropped index served is served by its prefix."""
    if dropped['constrained']:
        return 'it backs a constraint'
    if dropped['unique']:
        return 'it is unique'
    if dropped['partial']:
        return 'it is partial'
    if dropped['expressions']:
        return 'it has an expression'
    if dropped['include']:
        return 'it has INCLUDE columns'
    if dropped['replident'] or dropped['clustered']:
        return 'it is the replica identity or clustering index'
    if dropped['method'] != 'btree':
        return 'it is not a btree index'
    if dropped['table'] != table:
        return f'it is on {dropped["table"]}, not {table}'
    if covering is None:
        return 'the covering index does not exist'
    if covering['table'] != table:
        return f'the covering index is on {covering["table"]}, not {table}'
    if not covering['usable']:
        return 'the covering index is INVALID or not ready'
    if covering['partial']:
        return 'the covering index is partial'
    if covering['expressions']:
        return 'the covering index has an expression'
    if covering['method'] != dropped['method']:
        return 'the covering index uses another access method'
    n = dropped['keys']
    if covering['keys'] < n:
        return 'the covering index has fewer key columns'
    for field in ('columns', 'classes', 'collations', 'options'):
        if covering[field][:n] != dropped[field]:
            return 'the covering index does not lead with the same columns'
    return None


def _migrate_237_drop_prefix_redundant_indexes(app):
    """Latency report: drop the single-purpose indexes whose columns are the leading columns of another index of the
    same table (`M237_PREFIX_INDEXES`). Schema only, safe to run again.

    Production (`prod-prefix-indexes-2026-10-17.jsonl`) kept twenty-one of them: a column's `index=True` or an old
    migration's `idx_*`, next to a unique constraint or a composite index that starts with the same column(s). A btree
    answers a lookup on its leading columns, so the narrow copy only costs write time, memory and disk (11 MB for
    `ix_scheduled_job_run_job_name` alone, which no query read in the four and a half hours measured).
    Each drop is decided from the catalogue at run time (`_m237_skip_reason`), never from the list alone: the covering
    index exists, is valid and ready, has no predicate or expression, and leads with the same columns, operator
    classes, collations and sort options; the dropped index is not unique, partial, an expression index or the
    owner of a constraint (`pg_constraint.conindid`). If several covering indexes are named, the first that qualifies
    is used. Otherwise the index stays and a WARNING names why. Every drop and skip is logged.

    `DROP INDEX CONCURRENTLY IF EXISTS` through `_bounded_autocommit()` (233/234/236's pattern, MIG-01/MIG-03): it
    waits for no write, and a wait behind an old pod's transaction ends as a lock timeout the runner retries. An index
    that is already gone is not touched, so a re-run issues no DROP and takes no lock. A failure is not swallowed: the
    migration stays unrecorded and resumes with the first index still present.

    The models stop declaring the dropped indexes, and the old migrations that create some of them (the `idx_*`
    names, 173's `ix_n_dast_route_product_id`, the one that makes `ix_n_environment_product_id`) stay as written: 237 runs after
    them, so a fresh and a migrated database end in the same state. The covering index of `scheduled_job_run` was
    created by migration 190 only; the model declares it now.

    Safe under RollingUpdate: no query names an index, the planner uses the covering one (a foreign key's referential
    check needs any index that leads with the column, which the covering index does).
    Rollback: CREATE INDEX the dropped names on the leading columns; only write cost and size come back.
    """
    with app.app_context():
        dropped_names = []
        with _bounded_autocommit() as conn:
            for name, coverers, table in M237_PREFIX_INDEXES:
                dropped = _m237_index_info(conn, name)
                if dropped is None:
                    logger.info(f'[MIGRATE] 237: {name} is already gone.')
                    continue
                reasons = []
                chosen = None
                for coverer in coverers:
                    reason = _m237_skip_reason(dropped, _m237_index_info(conn, coverer), table)
                    if reason is None:
                        chosen = coverer
                        break
                    if reason not in reasons:
                        reasons.append(reason)
                if chosen is None:
                    logger.warning(f'[MIGRATE] 237: {name} stays: {"; ".join(reasons)}.')
                    continue
                conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {name}'))
                dropped_names.append(name)
                logger.info(f'[MIGRATE] 237: dropped {name} (covered by {chosen}).')
        logger.info(f'[MIGRATE] 237: {len(dropped_names)} prefix-redundant index(es) dropped.')


#: Migration 238's index: `models.native.NativeVulnIntel` declares the same one.
M238_INDEX_NAME = 'ix_n_vuln_intel_updated_at'


def _migrate_238_vuln_intel_updated_at_index(app):
    """Posture page: a btree index on `n_vuln_intel (updated_at)`. Schema only, safe to run again.

    The one reader of the column's aggregate is `metrics_snapshot_service._intel_updated_at`, `max(updated_at)` (the
    "intel data as of" date, cached five minutes). Nothing indexed the column, so each uncached read was a sequential
    scan of the intel table (about 387k rows on the benchmark seed, roughly 30 ms under load). A btree answers
    `max()` and `min()` from one end of the index. The other readers of `updated_at` read one row by its primary key
    (`threat_intel_service.resolve_intel`) and are not affected.

    Built CONCURRENTLY through `_bounded_autocommit()` (233/234's pattern; MIG-01/MIG-03 lock bound): no lock that
    blocks the daily EPSS/KEV ingest writing `n_vuln_intel`, and a wait behind an old pod's transaction ends as a lock
    timeout the runner retries. The catalogue is read first (`pg_index` through `to_regclass`, so it follows
    `search_path` like the build): a valid index means nothing to do and a re-run takes no lock; an INVALID leftover
    of an interrupted build is dropped and built again. A failure is not swallowed: the migration stays unrecorded and
    runs again on the next boot.

    Additive and safe under RollingUpdate: a pod of the previous release neither needs nor sees the index; the ingest
    maintains it (the column changes only when a value changes). Rollback: DROP INDEX ix_n_vuln_intel_updated_at;
    every reader is correct without it, only slower.
    """
    with app.app_context():
        with _bounded_autocommit() as conn:
            if conn.execute(text('SELECT to_regclass(:table)'), {'table': 'n_vuln_intel'}).scalar() is None:
                raise RuntimeError('238 needs n_vuln_intel')
            valid = conn.execute(
                text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                {'name': M238_INDEX_NAME}).scalar()
            if valid is True:
                logger.info(f'[MIGRATE] 238: {M238_INDEX_NAME} already exists.')
                return
            if valid is False:
                logger.warning(f'[MIGRATE] 238: {M238_INDEX_NAME} exists but is INVALID (an interrupted build); '
                               f'rebuilding.')
                conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {M238_INDEX_NAME}'))
            conn.execute(text(
                f'CREATE INDEX CONCURRENTLY IF NOT EXISTS {M238_INDEX_NAME} ON n_vuln_intel (updated_at)'))
        logger.info(f'[MIGRATE] 238: {M238_INDEX_NAME} ready.')


def _migrate_239_manual_scan_task_maven_missing_parents(app):
    """INT-09-MVN-SEEDS step 2: `manual_scan_task.maven_missing_parents JSON NULL`, the parent POMs and BOMs an
    incomplete feed-mode Trivy scan declared and the Maven repository lacked, as `{"coordinates": [...], "total": n}`.
    Schema only, nothing backfilled, safe to run again; 212's shape.

    The catalogue is read first (`pg_attribute` through `to_regclass`, so it follows `search_path` like the ALTER):
    a column that is there means nothing to do, and a re-run or a lock-timeout retry takes no lock. A missing column is
    added with `ADD COLUMN IF NOT EXISTS` under lock_timeout in one transaction; a nullable column with no default is
    a catalogue change only, no table rewrite. A timeout leaves the migration unrecorded for the next boot (MIG-01).

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the column (its ORM
    statements name their own columns, and an insert leaves it NULL). Rollback: DROP COLUMN maven_missing_parents.
    """
    table = 'manual_scan_task'
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:table)'), {'table': table}).scalar() is None:
                raise RuntimeError('239 needs manual_scan_task')
            present = conn.execute(text(
                "SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(:table) "
                "AND attname = 'maven_missing_parents' AND attnum > 0 AND NOT attisdropped"),
                {'table': table}).first() is not None
            if present:
                logger.info('[MIGRATE] 239: manual_scan_task.maven_missing_parents already exists.')
                return
            conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
            conn.execute(text(f'ALTER TABLE {table} ADD COLUMN IF NOT EXISTS maven_missing_parents JSON'))
        logger.info('[MIGRATE] 239: manual_scan_task.maven_missing_parents added.')


#: Migration 240's index: `models.dashboard.AIReview` declares the same one. The predicate is the `/brief` "needs
#: validation" filter (`routes/dashboard.py`: `verdict == 'flagged'`, `reverted == False`, `human_assessment IS NULL`)
#: in the form the ORM emits it (`reverted = false`, a boolean comparison PostgreSQL stores as written), so the planner
#: proves the predicate from the query's own WHERE (`tests/test_migration_240_ai_review_flagged_index.py` runs EXPLAIN).
M240_INDEX_NAME = 'ix_ai_review_flagged_pending'
M240_INDEX_WHERE = "verdict = 'flagged' AND reverted = false AND human_assessment IS NULL"


def _migrate_240_ai_review_flagged_pending_index(app):
    """PERF-02-F4 step (c): the partial index `ix_ai_review_flagged_pending ON ai_review (created_at DESC) WHERE verdict =
    'flagged' AND reverted = false AND human_assessment IS NULL`. Schema only, safe to run again.

    `/brief` asks two questions of `ai_review` (about 201k rows in production, 5,715 of them matching): the ten newest
    flagged, unvalidated reviews (`ORDER BY created_at DESC LIMIT 10`) and how many there are in all. Only
    `ix_ai_review_created_at` (234) served the order, and it holds every row, so the list walked the newest rows
    backwards until ten matched and the count read the whole table. This index holds only the matching rows, in
    page order: the list reads ten entries, the count reads the index alone.

    Built CONCURRENTLY through `_bounded_autocommit()` (233/234/238's pattern; MIG-01/MIG-03 lock bound): no lock that
    blocks the review writers, and a wait behind an old pod's transaction ends as a lock timeout the runner retries.
    The catalogue is read first (`pg_index` through `to_regclass`): a valid index means nothing to do and a re-run
    takes no lock; an INVALID leftover of an interrupted build is dropped and built again. A failure is not swallowed:
    the migration stays unrecorded and runs again on the next boot.

    Additive and safe under RollingUpdate: a pod of the previous release neither needs nor sees the index; writers
    maintain it, and only a review that is flagged, not reverted and not assessed enters it (a person's assessment or a
    revert takes the row out again). Rollback: DROP INDEX ix_ai_review_flagged_pending; every reader is correct
    without it, only slower.
    """
    with app.app_context():
        with _bounded_autocommit() as conn:
            if conn.execute(text('SELECT to_regclass(:table)'), {'table': 'ai_review'}).scalar() is None:
                raise RuntimeError('240 needs ai_review')
            valid = conn.execute(
                text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                {'name': M240_INDEX_NAME}).scalar()
            if valid is True:
                logger.info(f'[MIGRATE] 240: {M240_INDEX_NAME} already exists.')
                return
            if valid is False:
                logger.warning(f'[MIGRATE] 240: {M240_INDEX_NAME} exists but is INVALID (an interrupted build); '
                               f'rebuilding.')
                conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {M240_INDEX_NAME}'))
            conn.execute(text(
                f'CREATE INDEX CONCURRENTLY IF NOT EXISTS {M240_INDEX_NAME} ON ai_review (created_at DESC) '
                f'WHERE {M240_INDEX_WHERE}'))
        logger.info(f'[MIGRATE] 240: {M240_INDEX_NAME} ready.')


def _migrate_228_create_issue_rule_tables(app):
    """INTG-12 part A: `n_issue_rule` (the rules that open issues automatically), `n_issue_rule_decision` (what a rule
    decided about a finding, at most once) and `n_issue_rule_exclusion` (a person's "no automatic issues for this
    finding"), from their models (`models.native.NativeIssueRule`, `NativeIssueRuleDecision`,
    `NativeIssueRuleExclusion`). Schema only, safe to run again.

    206's pattern, per table: the catalog is read first (`to_regclass`) and a table that exists is left alone, so a
    re-run that finds all three takes no lock at all; a missing one is created from the model (columns, defaults, the
    check constraints, the decision's unique (rule_id, finding_id), the foreign keys to `n_issue_rule` and `n_finding`
    ON DELETE CASCADE and to `dashboard_user` ON DELETE SET NULL, the indexes) under lock_timeout. Creating a foreign
    key takes a short lock on the referenced table; a timeout leaves the migration unrecorded for the next boot
    (MIG-01). A new, empty table needs no CONCURRENTLY. Nothing is seeded and no row of any other table is touched:
    no rule exists until a person writes one, and the switch ISSUE_RULES_ENABLED is off.

    Additive and safe under RollingUpdate: a pod of the previous release never reads these tables.
    Rollback: DROP TABLE n_issue_rule_decision, n_issue_rule_exclusion, n_issue_rule.
    """
    from models.native import NativeIssueRule, NativeIssueRuleDecision, NativeIssueRuleExclusion
    created = []
    with app.app_context():
        with db.engine.begin() as conn:
            for model in (NativeIssueRule, NativeIssueRuleDecision, NativeIssueRuleExclusion):
                name = model.__tablename__
                if conn.execute(text('SELECT to_regclass(:name)'), {'name': name}).scalar() is not None:
                    continue
                if not created:
                    conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                model.__table__.create(bind=conn, checkfirst=True)
                created.append(name)
        logger.info('[MIGRATE] 228: issue rule tables ready%s.',
                    f" ({', '.join(created)} created)" if created else '')


#: Migration 229's names (INTG-12 part C).
M229_FK_NAME = 'fk_issue_link_group'
M229_CHECK_NAME = 'ck_issue_link_finding_or_group'
M229_INDEX_NAME = 'uq_issue_link_group'


def _reset_session_lock_timeout(conn):
    """Take a session-level `SET lock_timeout` off an AUTOCOMMIT connection before it returns to the pool.

    The pool's reset on return rolls back; it does not reset session settings, so the bound would otherwise follow
    the connection into whatever borrows it next. If the reset itself fails (the connection is gone), the connection
    is invalidated so the pool discards it instead of handing it out; the caller's own exception still propagates.
    """
    try:
        conn.execute(text('RESET lock_timeout'))
    except Exception as exc:
        logger.warning('[MIGRATE] Could not reset lock_timeout (%s); discarding the connection.',
                       type(exc).__name__)
        conn.invalidate()


@contextmanager
def _bounded_autocommit():
    """MIG-03: an AUTOCOMMIT connection that carries the MIG-01 lock bound, for `CREATE INDEX CONCURRENTLY`.

    Concurrent index DDL cannot run in a transaction, and `SET LOCAL lock_timeout` does nothing outside one, so the
    connection gets a session-level `SET lock_timeout = M202_LOCK_TIMEOUT` right after it is opened. A wait past it (an
    old pod's open transaction on the table) raises `LockNotAvailable`, 55P03, which the runner retries as a lock
    timeout (MIG-01) instead of letting the boot wait without limit. The setting is taken off again in a `finally`
    (`_reset_session_lock_timeout`) before the connection returns to the pool, also when the migration fails. Must
    be used inside `app.app_context()`.
    """
    with db.engine.connect().execution_options(isolation_level='AUTOCOMMIT') as conn:
        conn.execute(text(f"SET lock_timeout = '{M202_LOCK_TIMEOUT}'"))
        try:
            yield conn
        finally:
            _reset_session_lock_timeout(conn)


def _migrate_229_issue_groups_and_issue_link_group_id(app):
    """INTG-12 part C: the SCA group tables `n_issue_group` and `n_issue_group_member` (from their models,
    `models.native.NativeIssueGroup` / `NativeIssueGroupMember`), and on `issue_link` the column `group_id` with its
    foreign key, `finding_id` made nullable, the CHECK that a row names exactly one of the two, and the partial unique
    index `uq_issue_link_group` (the group's claim). Schema only, safe to run again; nothing is backfilled and no row
    is updated.

    Each step reads the catalog first and runs only when its change is missing, so a re-run takes no lock at all
    (MIG-01; 203's and 211's patterns). Every ALTER runs in its own transaction under lock_timeout; a timeout leaves
    the migration unrecorded and the next boot resumes from the missing step.
    1. the missing tables, from their models (`to_regclass`; 228's pattern);
    2. `issue_link.group_id` (`pg_attribute` first: nullable, no default, a catalog change);
    3. its foreign key to `n_issue_group` ON DELETE SET NULL, added `NOT VALID` (a short lock, no scan), then
       `VALIDATE CONSTRAINT` when `pg_constraint` says it is not validated (every value is NULL);
    4. `finding_id` DROP NOT NULL when `pg_attribute.attnotnull` says it is still set (a catalog change; its brief
       ACCESS EXCLUSIVE lock is taken only then);
    5. the CHECK `(finding_id IS NULL) <> (group_id IS NULL)`, added `NOT VALID`, then `VALIDATE CONSTRAINT`: the scan
       holds a lock that lets readers and writers go on, and every existing row names a finding and no group;
    6. the index, `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS` on an AUTOCOMMIT connection (190's pattern), an
       INVALID leftover of an interrupted build dropped and built again. That connection sets a session-level
       `lock_timeout` (the same bound; SET LOCAL does not hold outside a transaction) before either concurrent
       statement and resets it afterwards, so neither waits without a bound behind an old pod's transaction.

    Additive and safe under RollingUpdate: a pod of the previous release writes `finding_id` and never `group_id`,
    which the CHECK takes, and its readers never meet a group's row while no rule groups (the switch
    ISSUE_RULES_ENABLED is off and a rule is born in dry run). Rollback: DELETE FROM issue_link WHERE group_id IS NOT
    NULL; DROP INDEX uq_issue_link_group; ALTER TABLE issue_link DROP CONSTRAINT ck_issue_link_finding_or_group, DROP
    CONSTRAINT fk_issue_link_group, DROP COLUMN group_id, ALTER finding_id SET NOT NULL; DROP TABLE
    n_issue_group_member, n_issue_group.
    """
    from models.native import NativeIssueGroup, NativeIssueGroupMember

    def column(conn, name):
        """None when `issue_link.<name>` is missing, else whether it is NOT NULL."""
        row = conn.execute(text(
            "SELECT attnotnull FROM pg_attribute WHERE attrelid = to_regclass('issue_link') AND attname = :name "
            "AND attnum > 0 AND NOT attisdropped"), {'name': name}).first()
        return None if row is None else bool(row[0])

    def constraint(conn, name):
        """None when the constraint is missing, else whether it is validated."""
        row = conn.execute(text(
            "SELECT convalidated FROM pg_constraint WHERE conname = :name AND conrelid = to_regclass('issue_link')"),
            {'name': name}).first()
        return None if row is None else bool(row[0])

    done = []
    with app.app_context():
        with db.engine.begin() as conn:
            for model in (NativeIssueGroup, NativeIssueGroupMember):
                if conn.execute(text('SELECT to_regclass(:name)'), {'name': model.__tablename__}).scalar() is not None:
                    continue
                if not done:
                    conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                model.__table__.create(bind=conn, checkfirst=True)
                done.append(model.__tablename__)
        with db.engine.begin() as conn:
            if column(conn, 'group_id') is None:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text('ALTER TABLE issue_link ADD COLUMN IF NOT EXISTS group_id INTEGER'))
                done.append('issue_link.group_id')
        for name, definition in (
                (M229_FK_NAME, 'FOREIGN KEY (group_id) REFERENCES n_issue_group (id) ON DELETE SET NULL'),
                (M229_CHECK_NAME, 'CHECK ((finding_id IS NULL) <> (group_id IS NULL))')):
            if name == M229_CHECK_NAME:
                with db.engine.begin() as conn:
                    if column(conn, 'finding_id'):
                        conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                        conn.execute(text('ALTER TABLE issue_link ALTER COLUMN finding_id DROP NOT NULL'))
                        done.append('issue_link.finding_id nullable')
            with db.engine.begin() as conn:
                validated = constraint(conn, name)
                if validated is None:
                    conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                    conn.execute(text(f'ALTER TABLE issue_link ADD CONSTRAINT {name} {definition} NOT VALID'))
                    done.append(name)
            if not validated:
                with db.engine.begin() as conn:
                    conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                    conn.execute(text(f'ALTER TABLE issue_link VALIDATE CONSTRAINT {name}'))
        with _bounded_autocommit() as conn:
            # The concurrent statements run outside a transaction, where SET LOCAL would not hold: the connection
            # carries a session-level lock_timeout (`_bounded_autocommit`, MIG-03). A wait past it (an old pod's open
            # transaction on issue_link) raises LockNotAvailable, 55P03, which the runner retries as a lock timeout
            # (MIG-01); a build cut short leaves an INVALID index, rebuilt below on the next attempt.
            valid = conn.execute(text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                                 {'name': M229_INDEX_NAME}).scalar()
            if valid is False:
                logger.warning(f'[MIGRATE] 229: {M229_INDEX_NAME} exists but is INVALID (an interrupted build); '
                               f'rebuilding.')
                conn.execute(text(f'DROP INDEX CONCURRENTLY IF EXISTS {M229_INDEX_NAME}'))
            if valid is not True:
                conn.execute(text(f'CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS {M229_INDEX_NAME} '
                                  f'ON issue_link (group_id) WHERE group_id IS NOT NULL'))
                done.append(M229_INDEX_NAME)
        logger.info('[MIGRATE] 229: issue groups and issue_link.group_id ready%s.',
                    f" ({', '.join(done)})" if done else '')


def _migrate_230_licence_project_slot_and_usage(app):
    """PROD-05: `n_licence_project_slot` (the Project ledger) and `n_licence_usage` (the AI review counter), the two
    tables the licence limits count in (`models/licence.py`, `services/licence_usage_service.py`). Schema only.

    Two new, empty tables: nothing is backfilled and no existing row is read or written, so a re-run changes nothing.
    Safe to run again: each table and index is created with IF NOT EXISTS, and `to_regclass` / `pg_indexes` are read
    first, so a re-run takes no lock at all. `lock_timeout` so a first run never queues behind anything. The slot
    table has no foreign key to `n_product` on purpose (the ledger outlives a deleted Project).

    Additive and safe under RollingUpdate: a pod of the previous release never reads or writes either table.
    Rollback: DROP TABLE n_licence_project_slot, n_licence_usage; nothing references them.
    """
    with app.app_context():
        for table, create in (
                ('n_licence_project_slot', """
                    CREATE TABLE IF NOT EXISTS n_licence_project_slot (
                        id SERIAL PRIMARY KEY,
                        customer_id VARCHAR(64) NOT NULL,
                        licence_id VARCHAR(64),
                        project_id INTEGER,
                        project_name VARCHAR(255) NOT NULL,
                        created_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc')
                    )"""),
                ('n_licence_usage', """
                    CREATE TABLE IF NOT EXISTS n_licence_usage (
                        id SERIAL PRIMARY KEY,
                        meter VARCHAR(40) NOT NULL,
                        period_key VARCHAR(100) NOT NULL,
                        used INTEGER NOT NULL DEFAULT 0,
                        limit_reached_at TIMESTAMP,
                        updated_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
                        CONSTRAINT uq_n_licence_usage_meter_period UNIQUE (meter, period_key)
                    )""")):
            with db.engine.begin() as conn:
                existed = conn.execute(text('SELECT to_regclass(:table)'), {'table': table}).scalar() is not None
                if not existed:
                    conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                    conn.execute(text(create))
                logger.info('[MIGRATE] 230: %s ready%s.', table, '' if existed else ' (table created)')
        with db.engine.begin() as conn:
            indexed = conn.execute(text(
                "SELECT 1 FROM pg_indexes WHERE tablename = 'n_licence_project_slot' "
                "AND schemaname = current_schema() AND indexname = 'ix_n_licence_project_slot_customer_id'"
            )).scalar() is not None
            if not indexed:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_n_licence_project_slot_customer_id "
                                  "ON n_licence_project_slot (customer_id)"))
                logger.info('[MIGRATE] 230: ix_n_licence_project_slot_customer_id created.')


def _migrate_241_lifecycle_outbox_drop_unconsumed(app):
    """ARG-2 Phase 2: remove unconsumed 'email' and 'chat' rows from n_lifecycle_outbox.

    Lifecycle events feed issue-tracker status sync ('issue'); e-mail and chat
    notifications have their own direct pipelines and no consumer ever read
    'email' or 'chat' rows from n_lifecycle_outbox. Those rows are deleted
    rather than marked delivered because nothing was delivered, while the
    audit/lifecycle history in n_finding_lifecycle_event stays intact.
    """
    from models import db
    from sqlalchemy import text

    with app.app_context():
        with db.engine.begin() as conn:
            with conn.begin_nested():
                if conn.execute(text("SELECT to_regclass('n_lifecycle_outbox')")).scalar() is None:
                    logger.info('[MIGRATE] 241: n_lifecycle_outbox does not exist yet — nothing to clean.')
                    return
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                res = conn.execute(text(
                    "DELETE FROM n_lifecycle_outbox WHERE destination IN ('email', 'chat')"
                ))
                deleted = int(res.rowcount or 0)
            logger.info('[MIGRATE] 241: deleted %d unconsumed email/chat row(s) from n_lifecycle_outbox.', deleted)


def _migrate_242_create_nvd_content_state(app):
    """CVP-11 C: `n_nvd_content_state` (`models.native.NativeNvdContentState`), the one-row state of the NVD content
    sync (`services/nvd_content_service.py`): its first fill by `published` window, its `lastModified` change cursor,
    the window it is reading and how far, the KEV and finding-linked CVEs NVD did not return, the last retention pass.
    Schema only.

    232's pattern: the catalog is read first (`to_regclass`) and a table that exists is left alone, so a re-run takes no
    lock at all; a missing table is created from the model under lock_timeout. A new, empty table needs no
    CONCURRENTLY. Nothing is backfilled: the sync writes the row on its first run (the switch ships off). No foreign key.

    Additive and safe under RollingUpdate: a pod of the previous release never reads or writes the table. Rollback:
    DROP TABLE n_nvd_content_state; nothing references it (the content itself lives in `n_cve_source_record` under the
    source `nvd`).
    """
    from models.native import NativeNvdContentState
    table = NativeNvdContentState.__tablename__
    with app.app_context():
        with db.engine.begin() as conn:
            existed = conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is not None
            if not existed:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                NativeNvdContentState.__table__.create(bind=conn, checkfirst=True)
        logger.info('[MIGRATE] 242: %s ready%s.', table, '' if existed else ' (table created)')


def _migrate_243_create_scan_component(app):
    """MAL-01: `n_scan_component` (`models.native.NativeScanComponent`), the packages a scan report listed, vulnerable
    or not, one row per (test, ecosystem, package, version). The malicious package check (`services/
    malicious_package_service.py`) matches it with the OSV malicious-package records. Schema only.

    242's pattern: the catalog is read first (`to_regclass`) and a table that exists is left alone, so a re-run takes no
    lock at all; a missing table is created from the model (its unique constraint and its (ecosystem, package) index
    with it) under lock_timeout. The foreign key to n_test briefly takes a SHARE ROW EXCLUSIVE lock on n_test, as 186's
    did; on a timeout the migration stays unrecorded and runs again. A new, empty table needs no CONCURRENTLY. Nothing
    is backfilled: the lists come with the next imports.

    Additive and safe under RollingUpdate: a pod of the previous release never reads or writes the table, and when it
    deletes a test, ON DELETE CASCADE removes that test's rows whoever issues the delete. Rollback: DROP TABLE
    n_scan_component; nothing else references it.
    """
    from models.native import NativeScanComponent
    table = NativeScanComponent.__tablename__
    with app.app_context():
        with db.engine.begin() as conn:
            existed = conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is not None
            if not existed:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                NativeScanComponent.__table__.create(bind=conn, checkfirst=True)
        logger.info('[MIGRATE] 243: %s ready%s.', table, '' if existed else ' (table created)')


def _migrate_244_create_advisory_detail(app):
    """CVP-12-F1: `n_advisory_detail` (`models.native.NativeAdvisoryDetail`), the `details` text (Markdown, for an
    advisory that names no CVE) and the `aliases` of an OSV record, one row per advisory id, for the advisory page.
    Schema only.

    242's pattern: the catalog is read first (`to_regclass`) and a table that exists is left alone, so a re-run takes no
    lock at all; a missing table is created from the model under lock_timeout. A new, empty table needs no CONCURRENTLY
    and has no foreign key. Nothing is backfilled: the next advisory sync (the nightly chain reads every ecosystem's
    full archive) writes the rows; until then the page shows what it showed before.

    Additive and safe under RollingUpdate: a pod of the previous release never reads or writes the table, and the new
    page code reads a missing row as "nothing stored". Rollback: DROP TABLE n_advisory_detail; nothing references it.
    """
    from models.native import NativeAdvisoryDetail
    table = NativeAdvisoryDetail.__tablename__
    with app.app_context():
        with db.engine.begin() as conn:
            existed = conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is not None
            if not existed:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                NativeAdvisoryDetail.__table__.create(bind=conn, checkfirst=True)
        logger.info('[MIGRATE] 244: %s ready%s.', table, '' if existed else ' (table created)')


#: SBOM-01 phase 2 (migration 245): the advisory's own publication time, as OSV gives it.
M245_LOCK_TIMEOUT = '5s'


def _migrate_245_advisory_intel_published_at(app):
    """SBOM-01 phase 2: the nullable column `n_advisory_intel.published_at`. Schema only, safe to run again.

    Inventory Watch asks whether a scanner ran after an advisory was known (owner decision K12). `created_at` is when
    this installation first stored the row: the first sync stamped every old CVE with that day, and a row deleted and
    written again (a corrected range) gets a new one. The advisory sync now writes OSV's `published` here, and readers
    take `COALESCE(published_at, created_at)` as the advisory's first-known time.

    198's pattern (MIG-01): `pg_attribute` is read first and only a missing column is added, under lock_timeout, so a
    re-run, or a schema `create_all()` already built from the model, takes no lock on this table, which the nightly
    sync writes. A nullable column with no default is a catalog change, not a table rewrite. Nothing is backfilled:
    the next advisory sync (every ecosystem's full archive, every night) fills it, and until then readers fall back to
    `created_at`, which is what they read before. Additive and safe under RollingUpdate: a pod of the previous release
    neither reads nor writes the column, and its upserts leave it as it is. Rollback: DROP COLUMN; the release before
    this one does not read it.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_advisory_intel') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            if 'published_at' in present:
                logger.info('[MIGRATE] 245: n_advisory_intel.published_at already exists.')
                return False
            conn.execute(text(f"SET LOCAL lock_timeout = '{M245_LOCK_TIMEOUT}'"))
            conn.execute(text('ALTER TABLE n_advisory_intel ADD COLUMN IF NOT EXISTS published_at TIMESTAMP'))
        logger.info('[MIGRATE] 245: n_advisory_intel.published_at added.')
        return True


def _migrate_247_internal_advisory(app):
    """INV-03 part 1: `n_internal_advisory` and `n_internal_advisory_affected`
    (`models.native.NativeInternalAdvisory`, `NativeInternalAdvisoryAffected`), the advisories the security team writes
    itself and their affected package ranges. Schema only; returns whether a table was created.

    244's pattern, per table: the catalog is read first (`to_regclass`) and a table that exists is left alone, so a
    re-run takes no lock at all; a missing table is created from the model (`checkfirst`: the model's own IF NOT
    EXISTS) under lock_timeout, the parent before the child. New, empty tables need no CONCURRENTLY; the foreign keys to
    `dashboard_user` take a short lock on that table only when a table is created. `n_advisory_intel` is not altered:
    the service copies published rows into it with `source='internal'`. Nothing is backfilled.

    Additive and safe under RollingUpdate: a pod of the previous release never reads or writes these tables. Rollback:
    delete the `n_advisory_intel` rows of `source='internal'`, then DROP TABLE n_internal_advisory_affected,
    n_internal_advisory.
    """
    from models.native import NativeInternalAdvisory, NativeInternalAdvisoryAffected
    created = []
    with app.app_context():
        with db.engine.begin() as conn:
            for model in (NativeInternalAdvisory, NativeInternalAdvisoryAffected):
                table = model.__tablename__
                if conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is not None:
                    continue
                conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
                model.__table__.create(bind=conn, checkfirst=True)
                created.append(table)
        logger.info('[MIGRATE] 247: internal advisory tables ready%s.',
                    f" (created: {', '.join(created)})" if created else '')
    return bool(created)
M248_LOCK_TIMEOUT = '5s'


def _migrate_248_package_registry_ca_bundle(app):
    """REG-CA-01 part 1: the nullable column `n_package_registry.ca_bundle_pem` (a registry profile's own corporate CA,
    PEM text, at most 64 KiB, checked when the profile is saved). Schema only, safe to run again.

    198's pattern (MIG-01): `pg_attribute` is read first and only a missing column is added, under lock_timeout, so a
    re-run, or a schema `create_all()` already built from the model, takes no lock on the table. A nullable column with
    no default is a catalog change, not a table rewrite. Nothing is backfilled: an existing profile has no CA, which is
    what it had. Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the
    column. Rollback: DROP COLUMN; the release before this one does not read it.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_package_registry') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            if 'ca_bundle_pem' in present:
                logger.info('[MIGRATE] 248: n_package_registry.ca_bundle_pem already exists.')
                return False
            conn.execute(text(f"SET LOCAL lock_timeout = '{M248_LOCK_TIMEOUT}'"))
            conn.execute(text('ALTER TABLE n_package_registry ADD COLUMN IF NOT EXISTS ca_bundle_pem TEXT'))
        logger.info('[MIGRATE] 248: n_package_registry.ca_bundle_pem added.')
        return True


M249_LOCK_TIMEOUT = '5s'


def _migrate_249_oss_licence_policy(app):
    """LIC-01 part 1: the table `n_oss_licence_policy` (`models.native.NativeOssLicencePolicy`, the organisation's
    allow / review / deny list of open-source licences, one row per licence id, unique on `lower(licence_id)`) and the
    nullable column `n_finding.license_name` (the licence's name as Trivy writes it). Schema only, safe to run again;
    returns whether anything was created or added.

    Not the product licence (PROD-05, `licence_*`): everything here is `oss_licence_`.

    244's and 248's pattern (MIG-01): the catalogue is read first (`to_regclass`, `pg_attribute`) and only a missing
    table or column is created, each under lock_timeout, so a re-run, or a schema `create_all()` already built from the
    models, takes no lock at all. The new table is empty and has no foreign key, so it needs no CONCURRENTLY; its
    unique index on `lower(licence_id)` is part of the model's table. A nullable column with no default is a catalogue
    change, not a table rewrite. Nothing is backfilled (owner decision K3): the Trivy parser fills the column from the
    next import on, and a row older than that has its name read from the finding title when a page needs it.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the table or the
    column, and its inserts leave the column NULL. Rollback: drop the table and the column; the release before this
    one does not read either.
    """
    from models.native import NativeOssLicencePolicy
    table = NativeOssLicencePolicy.__tablename__
    changed = []
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is None:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M249_LOCK_TIMEOUT}'"))
                NativeOssLicencePolicy.__table__.create(bind=conn, checkfirst=True)
                changed.append(table)
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_finding') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            if 'license_name' not in present:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M249_LOCK_TIMEOUT}'"))
                conn.execute(text('ALTER TABLE n_finding ADD COLUMN IF NOT EXISTS license_name VARCHAR(200)'))
                changed.append('n_finding.license_name')
        logger.info('[MIGRATE] 249: oss licence policy ready%s.',
                    f" (created: {', '.join(changed)})" if changed else '')
    return bool(changed)
M250_LOCK_TIMEOUT = '5s'

#: Migration 250's columns: (table, column, type and constraint). Literal text, never user input.
_M250_COLUMNS = (
    ('manual_scan_job', 'definition_id', 'INTEGER REFERENCES scan_definition(id) ON DELETE SET NULL'),
    ('manual_scan_job', 'definition_version', 'INTEGER'),
    ('scan_schedule', 'definition_id', 'INTEGER REFERENCES scan_definition(id) ON DELETE SET NULL'),
)


def _migrate_250_scan_definitions(app):
    """SCANCFG-01 phase 1: the tables `scan_definition` and `scan_definition_revision` (`models.manual_scan.
    ScanDefinition`, `ScanDefinitionRevision`), the nullable columns `manual_scan_job.definition_id`,
    `manual_scan_job.definition_version` and `scan_schedule.definition_id`, and the partial index
    `idx_manual_scan_job_definition`. Schema only; returns whether anything was created.

    The catalog is read first, so a re-run (or a schema `create_all()` already built from the models) takes no lock:
    a table is created from its model only when `to_regclass` finds it missing (247's pattern, parent before child), a
    column only when `pg_attribute` lacks it (198/248's pattern), the index only when `to_regclass` lacks it. Every
    statement that runs is under lock_timeout. A nullable column with no default is a catalog change, not a table
    rewrite; its foreign key validates an all-NULL column. The index is on a column that is NULL on every row and
    `manual_scan_job` is small, so no CONCURRENTLY. Nothing is backfilled: every existing job and schedule ran without
    a definition, which is what NULL says.

    Additive and safe under RollingUpdate: a pod of the previous release never reads or writes these tables or
    columns. Rollback: DROP INDEX idx_manual_scan_job_definition; DROP COLUMN manual_scan_job.definition_id,
    manual_scan_job.definition_version, scan_schedule.definition_id; DROP TABLE scan_definition_revision,
    scan_definition.
    """
    from models.manual_scan import ScanDefinition, ScanDefinitionRevision
    created = []
    with app.app_context():
        with db.engine.begin() as conn:
            for model in (ScanDefinition, ScanDefinitionRevision):
                table = model.__tablename__
                if conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is not None:
                    continue
                conn.execute(text(f"SET LOCAL lock_timeout = '{M250_LOCK_TIMEOUT}'"))
                model.__table__.create(bind=conn, checkfirst=True)
                created.append(table)
            for table, column, ddl in _M250_COLUMNS:
                present = conn.execute(text(
                    'SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(:table) AND attname = :column '
                    'AND attnum > 0 AND NOT attisdropped'), {'table': table, 'column': column}).scalar()
                if present:
                    continue
                conn.execute(text(f"SET LOCAL lock_timeout = '{M250_LOCK_TIMEOUT}'"))
                conn.execute(text(f'ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {ddl}'))
                created.append(f'{table}.{column}')
            if conn.execute(text("SELECT to_regclass('idx_manual_scan_job_definition')")).scalar() is None:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M250_LOCK_TIMEOUT}'"))
                conn.execute(text('CREATE INDEX IF NOT EXISTS idx_manual_scan_job_definition '
                                  'ON manual_scan_job (definition_id) WHERE definition_id IS NOT NULL'))
                created.append('idx_manual_scan_job_definition')
        logger.info('[MIGRATE] 250: scan definitions ready%s.',
                    f" (created: {', '.join(created)})" if created else '')
    return bool(created)


M252_LOCK_TIMEOUT = '5s'

#: Migration 252's checks: (name, expression). Literal text, never user input; the same text as
#: `models.manual_scan.ScanDefinition.__table_args__`.
_M252_CHECKS = (
    ('ck_scan_definition_owner', '(project_id IS NULL) <> (product_type_id IS NULL)'),
    ('ck_scan_definition_template_no_env', 'product_type_id IS NULL OR environment_id IS NULL'),
)
#: Migration 252's indexes: (name, statement). Literal text.
_M252_INDEXES = (
    ('uq_scan_definition_product_name',
     'CREATE UNIQUE INDEX IF NOT EXISTS uq_scan_definition_product_name ON scan_definition '
     '(product_type_id, lower(name)) WHERE deleted_at IS NULL'),
    ('idx_scan_definition_product_type',
     'CREATE INDEX IF NOT EXISTS idx_scan_definition_product_type ON scan_definition (product_type_id)'),
)


def _migrate_252_scan_definition_templates(app):
    """SCANCFG-02 part 1: a Product's scan definition templates live in `scan_definition` itself. The nullable column
    `scan_definition.product_type_id` (foreign key to `n_product_type` ON DELETE CASCADE), `project_id` DROP NOT NULL,
    the checks `ck_scan_definition_owner` (exactly one owner) and `ck_scan_definition_template_no_env` (a template is
    never bound to an Environment), the partial unique index `uq_scan_definition_product_name` (a name once per Product
    among live templates) and `idx_scan_definition_product_type`. Schema only; returns whether anything changed.

    The catalog is read first (`pg_attribute`, `pg_constraint`, `to_regclass`), so a re-run, or a table that migration
    250 or `create_all()` already built from the current model, takes no lock: only what is missing is created, and a
    check is validated only while its `convalidated` is false. Every statement that runs is under lock_timeout. A check
    is added NOT VALID and then validated; every existing row has a `project_id` and no `product_type_id`, so both
    hold. The table is small and the new column is NULL on every row, so no CONCURRENTLY. Nothing is backfilled.

    Additive and safe under RollingUpdate: a pod of the previous release reads definitions only through `project_id`
    (a template has none, so it never sees one) and writes `project_id` on every row, which the checks accept.
    Rollback (with no template row left): DROP INDEX idx_scan_definition_product_type, uq_scan_definition_product_name;
    DROP CONSTRAINT ck_scan_definition_template_no_env, ck_scan_definition_owner; DROP COLUMN product_type_id;
    ALTER COLUMN project_id SET NOT NULL.
    """
    changed = []
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('scan_definition')")).scalar() is None:
                # Migration 250 creates the table from the current model, with all of this already in it.
                logger.info('[MIGRATE] 252: scan_definition is missing; migration 250 creates it.')
                return False

            def column(name):
                return conn.execute(text(
                    "SELECT attnotnull FROM pg_attribute WHERE attrelid = 'scan_definition'::regclass "
                    'AND attname = :column AND attnum > 0 AND NOT attisdropped'), {'column': name}).first()

            def bounded():
                conn.execute(text(f"SET LOCAL lock_timeout = '{M252_LOCK_TIMEOUT}'"))

            if column('product_type_id') is None:
                bounded()
                conn.execute(text('ALTER TABLE scan_definition ADD COLUMN IF NOT EXISTS product_type_id INTEGER '
                                  'REFERENCES n_product_type(id) ON DELETE CASCADE'))
                changed.append('scan_definition.product_type_id')
            project = column('project_id')
            if project is not None and project[0]:
                bounded()
                conn.execute(text('ALTER TABLE scan_definition ALTER COLUMN project_id DROP NOT NULL'))
                changed.append('scan_definition.project_id nullable')
            for name, expression in _M252_CHECKS:
                found = conn.execute(text(
                    "SELECT convalidated FROM pg_constraint WHERE conrelid = 'scan_definition'::regclass "
                    'AND conname = :name'), {'name': name}).first()
                if found is None:
                    bounded()
                    conn.execute(text(f'ALTER TABLE scan_definition ADD CONSTRAINT {name} CHECK ({expression}) '
                                      'NOT VALID'))
                    changed.append(name)
                if found is None or not found[0]:
                    bounded()
                    conn.execute(text(f'ALTER TABLE scan_definition VALIDATE CONSTRAINT {name}'))
                    if found is not None:
                        changed.append(f'{name} validated')
            for name, statement in _M252_INDEXES:
                if conn.execute(text('SELECT to_regclass(:name)'), {'name': name}).scalar() is None:
                    bounded()
                    conn.execute(text(statement))
                    changed.append(name)
        logger.info('[MIGRATE] 252: scan definition templates ready%s.',
                    f" (changed: {', '.join(changed)})" if changed else '')
    return bool(changed)


#: SBOM-01-F2 (migration 253): the explicit version list of a range-less OSV entry.
M253_LOCK_TIMEOUT = '5s'


def _migrate_253_advisory_intel_affected_versions(app):
    """SBOM-01-F2: the nullable column `n_advisory_intel.affected_versions` (JSON). Schema only, safe to run again.

    An OSV record that lists the affected versions (`affected[].versions`) and no range, a malicious-package record
    above all, used to become a range-less row, which Inventory Watch read as "every version". The advisory ingest now
    keeps that list here and the component-inventory matchers read it as exactly those versions (owner decision
    2026-10-23, SBOM-01 K4 revised). No other reader reads the column.

    245's pattern (MIG-01): `pg_attribute` is read first and only a missing column is added, under lock_timeout, so a
    re-run, or a schema `create_all()` already built from the model, takes no lock on this table, which the nightly
    sync writes. A nullable column with no default is a catalog change, not a table rewrite. Nothing is backfilled:
    the next advisory ingest (the nightly sync or the intel feed) writes the list of every record it reads. Until then
    a range-less row has no list, which Inventory Watch counts in its preview and never opens. Additive and safe under
    RollingUpdate: a pod of the previous release neither reads nor writes the column, and its upserts leave it as it
    is. Rollback: DROP COLUMN; the release before this one does not read it.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_advisory_intel') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            if 'affected_versions' in present:
                logger.info('[MIGRATE] 253: n_advisory_intel.affected_versions already exists.')
                return False
            conn.execute(text(f"SET LOCAL lock_timeout = '{M253_LOCK_TIMEOUT}'"))
            conn.execute(text('ALTER TABLE n_advisory_intel ADD COLUMN IF NOT EXISTS affected_versions JSON'))
        logger.info('[MIGRATE] 253: n_advisory_intel.affected_versions added.')
        return True


#: SCANCFG-03 (migration 254): every schedule runs a scan definition (owner decision 2026-10-23).
M254_LOCK_TIMEOUT = '5s'
#: The scanners a schedule's stored settings can become a definition of: a definition option catalogue
#: (`scan_definition_service.SCANNER_OPTION_CATALOG`) and a repository scope. Trivy Image is left out: a schedule
#: cannot give it the image digest it needs.
M254_SCANNERS = ('Gitleaks', 'Semgrep', 'Trivy')
#: The first revision's `change_summary` of a definition this migration made for schedule `{id}`: the marker a re-run
#: finds it by. Literal text.
M254_MARKER = 'migration 254: from scan schedule {id}'


def _m254_free_name(conn, project_id, product_type_id, scanner, schedule_id):
    """`<scanner>-schedule-<id>`, with `-2`, `-3`, ... until no live row of the Project, and no live template of its
    Product (a Project row of a template's name would override it), has the name."""
    base = f'{scanner.lower()}-schedule-{schedule_id}'
    for attempt in range(1, 100):
        name = base if attempt == 1 else f'{base}-{attempt}'
        taken = conn.execute(text(
            'SELECT 1 FROM scan_definition WHERE deleted_at IS NULL AND lower(name) = lower(:name) '
            'AND (project_id = :project_id OR (CAST(:product_type_id AS INTEGER) IS NOT NULL '
            'AND product_type_id = :product_type_id)) LIMIT 1'),
            {'name': name, 'project_id': project_id, 'product_type_id': product_type_id}).scalar()
        if not taken:
            return name
    raise RuntimeError(f'migration 254: no free definition name for scan schedule {schedule_id}')


def _migrate_254_schedule_definitions(app):
    """SCANCFG-03: every schedule runs a scan definition (owner decision 2026-10-23). Each schedule with no definition
    (`scan_schedule.definition_id IS NULL`) whose stored settings fit one, exactly one scanner of `M254_SCANNERS`, gets
    a definition of its own Project made from them: `<scanner>-schedule-<id>` (unique in the Project, and not a name a
    template of its Product uses), the schedule's scope, no options and no extra arguments (a run then uses the
    installation's defaults, as the schedule did), turned on, not bound to an Environment, version 1 with its first
    revision (actor type `system`, `change_summary` `M254_MARKER`). The schedule then names it. Returns whether
    anything changed.

    Left as they are, and logged by id: a schedule with several scanners, none, or a scanner no definition can hold
    (a definition holds one scanner and a Project has one schedule, so splitting it would change what runs). The
    scheduler runs those with their stored scanners as before; the schedule form gives one a definition when it is
    saved next. A schedule that already has a definition is never touched.

    Re-run safe and scoped to its own rows: it reads only the schedules that still have no definition, reuses a
    definition it made for that schedule before (found by the marker of its first revision) instead of making a
    second, and its UPDATE is conditioned on `definition_id IS NULL`. Additive and safe under RollingUpdate: a pod of
    the previous release reads `definition_id` and runs the definition (SCANCFG-01), which runs the same scanner and
    scope. `definition_id` stays nullable (no NOT NULL here); new schedules are required to have one by the service
    (`scan_definition_runs.stage_schedule`). The rows are few (one schedule per Project); the schedules are locked
    `FOR UPDATE` under lock_timeout, so a schedule saved during the migration waits or the migration is retried.
    Rollback: `UPDATE scan_schedule SET definition_id = NULL` for the schedules whose definition's first revision
    carries the marker, then delete those definitions.
    """
    from utils.audit import ACTOR_SYSTEM
    linked, made, left = [], [], []
    with app.app_context():
        with db.engine.begin() as conn:
            for table in ('scan_schedule', 'scan_definition', 'scan_definition_revision'):
                if conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is None:
                    logger.info('[MIGRATE] 254: %s is missing; migrations 250 and 252 create it.', table)
                    return False
            conn.execute(text(f"SET LOCAL lock_timeout = '{M254_LOCK_TIMEOUT}'"))
            schedules = conn.execute(text(
                'SELECT s.id, s.project_id, p.prod_type_id, s.scanners, s.scope_paths FROM scan_schedule s '
                'JOIN n_product p ON p.id = s.project_id WHERE s.definition_id IS NULL ORDER BY s.id '
                'FOR UPDATE OF s')).all()
            for schedule_id, project_id, product_type_id, scanners, scope_paths in schedules:
                scanners = [name for name in (scanners or []) if name]
                if len(scanners) != 1 or scanners[0] not in M254_SCANNERS:
                    left.append(schedule_id)
                    continue
                scanner = scanners[0]
                marker = M254_MARKER.format(id=schedule_id)
                definition_id = conn.execute(text(
                    'SELECT d.id FROM scan_definition d JOIN scan_definition_revision r '
                    'ON r.definition_id = d.id AND r.version = 1 '
                    'WHERE d.project_id = :project_id AND d.deleted_at IS NULL AND r.change_summary = :marker '
                    'ORDER BY d.id LIMIT 1'), {'project_id': project_id, 'marker': marker}).scalar()
                if definition_id is None:
                    name = _m254_free_name(conn, project_id, product_type_id, scanner, schedule_id)
                    scope = json.dumps(list(scope_paths or []))
                    definition_id = conn.execute(text(
                        "INSERT INTO scan_definition (project_id, name, scanner, options, extra_args, scope_paths, "
                        "enabled, version, created_at) VALUES (:project_id, :name, :scanner, CAST('{}' AS JSON), "
                        "CAST('[]' AS JSON), CAST(:scope AS JSON), TRUE, 1, (now() AT TIME ZONE 'utc')) RETURNING id"),
                        {'project_id': project_id, 'name': name, 'scanner': scanner, 'scope': scope}).scalar()
                    conn.execute(text(
                        "INSERT INTO scan_definition_revision (definition_id, version, action, name, environment_id, "
                        "enabled, options, extra_args, scope_paths, actor_email, actor_type, at, change_summary) "
                        "VALUES (:definition_id, 1, 'created', :name, NULL, TRUE, CAST('{}' AS JSON), "
                        "CAST('[]' AS JSON), CAST(:scope AS JSON), NULL, :actor_type, (now() AT TIME ZONE 'utc'), "
                        ":marker)"),
                        {'definition_id': definition_id, 'name': name, 'scope': scope, 'actor_type': ACTOR_SYSTEM,
                         'marker': marker})
                    made.append(definition_id)
                updated = conn.execute(text(
                    'UPDATE scan_schedule SET definition_id = :definition_id WHERE id = :schedule_id '
                    'AND definition_id IS NULL'), {'definition_id': definition_id, 'schedule_id': schedule_id})
                if updated.rowcount:
                    linked.append(schedule_id)
        logger.info('[MIGRATE] 254: %s schedule(s) now run a definition (%s made); left without one: %s.',
                    len(linked), len(made), ', '.join(str(item) for item in left) or 'none')
    return bool(linked or made)


#: NOFIX-REV-01-F1 (migration 255): the acceptance a No-Fix row used to have.
M255_LOCK_TIMEOUT = '5s'
#: Migration 255's columns: (name, DDL). Literal text, never user input; the same columns as `NativeNoFixAutoRA`.
_M255_COLUMNS = (
    ('retired_risk_acceptance_id', 'INTEGER REFERENCES n_risk_acceptance(id)'),
    ('retired_component_digest', 'VARCHAR(16)'),
)


def _migrate_255_no_fix_retired_risk_acceptance(app):
    """NOFIX-REV-01-F1: two nullable columns on `n_no_fix_auto_ra`, schema only, safe to run again.

    `retired_risk_acceptance_id` (foreign key to `n_risk_acceptance`) keeps the acceptance a row had when that
    acceptance ends (`risk_acceptance_id` then means only "the acceptance in force"); `retired_component_digest` is set
    only when a person ended it (it is `expired`) and holds the digest of the component it covered, so the nightly
    check does not accept the same package and version again by itself. Both are written by the retire path of
    `services/no_fix_auto_ra_service.py` and read nowhere else.

    The catalog is read first (`pg_attribute`), so a re-run, or a schema `create_all()` already built from the model,
    takes no lock on a table the nightly sweep writes: only a missing column is added, under lock_timeout. A nullable
    column with no default is a catalog change, not a table rewrite. Nothing is backfilled: every existing row has
    both columns NULL, and the rows that still point at a rejected acceptance are handled by the nightly check, which
    fills the columns when it retires the link. Additive and safe under RollingUpdate: a pod of the previous release
    neither reads nor writes the columns. Rollback: DROP COLUMN both; the release before this one does not read them.
    Returns whether anything changed.
    """
    added = []
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('n_no_fix_auto_ra')")).scalar() is None:
                logger.info('[MIGRATE] 255: n_no_fix_auto_ra is missing; the schema build creates it.')
                return False
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_no_fix_auto_ra') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            for name, ddl in _M255_COLUMNS:
                if name in present:
                    continue
                conn.execute(text(f"SET LOCAL lock_timeout = '{M255_LOCK_TIMEOUT}'"))
                conn.execute(text(f'ALTER TABLE n_no_fix_auto_ra ADD COLUMN IF NOT EXISTS {name} {ddl}'))
                added.append(name)
        logger.info('[MIGRATE] 255: no-fix retired acceptance columns ready%s.',
                    f" (added: {', '.join(added)})" if added else '')
    return bool(added)


#: SCAN-DETAIL-01 part 2 (migration 256): the per-container timing of a manual scan's pod.
M256_LOCK_TIMEOUT = '5s'


def _migrate_256_manual_scan_job_stage_timeline(app):
    """SCAN-DETAIL-01: one nullable JSON column on `manual_scan_job`, schema only, safe to run again.

    `stage_timeline` is `{container: {started_at, finished_at, exit_code, reason}}` as the current attempt's pod showed
    it; the reconcile sweep writes it while the pod exists and `capture_job_logs` writes it at the terminal capture, so
    the scan page can show when checkout and upload ran after the pod is gone. Only those two writers read or write it.

    The catalog is read first (`pg_attribute`), so a re-run, or a schema `create_all()` already built from the model,
    takes no lock on a table the dispatcher writes: only a missing column is added, under lock_timeout. A nullable
    column with no default is a catalog change, not a table rewrite. Nothing is backfilled (every existing job has NULL;
    a reader treats NULL as "no timing recorded"). Additive and safe under RollingUpdate: a pod of the previous release
    neither reads nor writes the column. Rollback: DROP COLUMN; the release before this one does not read it.
    Returns whether anything changed.
    """
    added = False
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('manual_scan_job')")).scalar() is None:
                logger.info('[MIGRATE] 256: manual_scan_job is missing; the schema build creates it.')
                return False
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('manual_scan_job') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            if 'stage_timeline' not in present:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M256_LOCK_TIMEOUT}'"))
                conn.execute(text('ALTER TABLE manual_scan_job ADD COLUMN IF NOT EXISTS stage_timeline JSON'))
                added = True
        logger.info('[MIGRATE] 256: manual_scan_job.stage_timeline ready%s.', ' (added)' if added else '')
    return added


M257_LOCK_TIMEOUT = '5s'


def _migrate_257_package_registry_bindings(app):
    """MS-07C-SEL (owner decision 2026-10-24): which Products and Projects may use a container image registry (`oci`)
    login. The column `n_package_registry.bound_only` (BOOLEAN NOT NULL DEFAULT false) and the table
    `n_package_registry_binding` (`models.native.NativePackageRegistryBinding`: a profile and exactly one Product or
    Project, every foreign key ON DELETE CASCADE, a pair held once by two partial unique indexes). Schema only; returns
    whether anything was created.

    The catalog is read first, so a re-run (or a schema `create_all()` already built from the models) takes no lock: the
    column is added only when `pg_attribute` lacks it, the table (with its check and indexes) only when `to_regclass`
    finds it missing. Every statement that runs is under lock_timeout. A NOT NULL column with a constant default is a
    catalog change on PostgreSQL 11 and later, not a table rewrite, and `n_package_registry` holds a handful of rows.
    Nothing is backfilled: false is what every profile meant before (open to every Project), so no existing scan
    changes; a profile is bound only when an administrator saves it so.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the column or the
    table (its `INSERT` leaves the column to its default). Rollback: DROP TABLE n_package_registry_binding; DROP COLUMN
    n_package_registry.bound_only (the previous release then treats every enabled profile as open to every Project,
    and two enabled profiles on one host as the lower id).
    """
    from models.native import NativePackageRegistryBinding
    created = []
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('n_package_registry')")).scalar() is None:
                logger.info('[MIGRATE] 257: n_package_registry is missing; the schema build creates it.')
                return False
            present = conn.execute(text(
                "SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('n_package_registry') "
                "AND attname = 'bound_only' AND attnum > 0 AND NOT attisdropped")).scalar()
            if not present:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M257_LOCK_TIMEOUT}'"))
                conn.execute(text('ALTER TABLE n_package_registry ADD COLUMN IF NOT EXISTS bound_only BOOLEAN '
                                  'NOT NULL DEFAULT false'))
                created.append('n_package_registry.bound_only')
            table = NativePackageRegistryBinding.__tablename__
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is None:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M257_LOCK_TIMEOUT}'"))
                NativePackageRegistryBinding.__table__.create(bind=conn, checkfirst=True)
                created.append(table)
        logger.info('[MIGRATE] 257: package registry bindings ready%s.',
                    f" (created: {', '.join(created)})" if created else '')
    return bool(created)


M258_LOCK_TIMEOUT = '5s'
M258_CHECK_NAME = 'ck_issue_rule_scope_type'


def _migrate_258_issue_rules_02(app):
    """ISSUE-RULES-02 (owner decision 2026-10-24): an installation-wide scope for issue rules and a CVE list criterion.
    On `n_issue_rule`: the column `cves` (JSONB, nullable, like `cwes`), `scope_id` made nullable (an installation rule
    has no id: `scope_type='installation'`, `scope_id` NULL), and `ck_issue_rule_scope_type` replaced by the check that
    allows the third scope and ties it to a NULL `scope_id`. Schema only; returns whether anything changed.

    The catalog is read first (`pg_attribute`, `pg_constraint`), so a re-run, or a schema `create_all()` that already
    built the table from the model, takes no lock and runs no statement. What is missing runs under lock_timeout in one
    transaction: `ADD COLUMN IF NOT EXISTS`, `DROP NOT NULL` (a no-op on a nullable column) and the check swapped by
    `DROP CONSTRAINT IF EXISTS` and `ADD CONSTRAINT`, which reads the few rows the table has (every existing rule is a
    Project's or a Product's with its id, so the new check holds for all of them). Nothing is backfilled and no row is
    written; a lock timeout leaves the migration unrecorded for the next boot (MIG-01).

    Additive and safe under RollingUpdate: a pod of the previous release never reads `cves`, writes project and
    portfolio rules that satisfy the new check, and reads no installation rule unless one was written during the
    rollout (it would fail that rule's validation and skip it). Rollback: delete the installation rules, then
    `ALTER TABLE n_issue_rule DROP COLUMN cves`, `SET NOT NULL` on `scope_id` and the old check.
    """
    changed = []
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('n_issue_rule')")).scalar() is None:
                logger.info('[MIGRATE] 258: n_issue_rule is missing; the schema build creates it.')
                return False
            columns = {row[0]: row[1] for row in conn.execute(text(
                "SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = to_regclass('n_issue_rule') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            definition = conn.execute(text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conrelid = to_regclass('n_issue_rule') AND conname = :name"), {'name': M258_CHECK_NAME}).scalar()
            need_column = 'cves' not in columns
            need_nullable = bool(columns.get('scope_id'))
            need_check = definition is None or 'installation' not in definition
            if need_column or need_nullable or need_check:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M258_LOCK_TIMEOUT}'"))
            if need_column:
                conn.execute(text('ALTER TABLE n_issue_rule ADD COLUMN IF NOT EXISTS cves JSONB'))
                changed.append('cves')
            if need_nullable:
                conn.execute(text('ALTER TABLE n_issue_rule ALTER COLUMN scope_id DROP NOT NULL'))
                changed.append('scope_id nullable')
            if need_check:
                conn.execute(text(f'ALTER TABLE n_issue_rule DROP CONSTRAINT IF EXISTS {M258_CHECK_NAME}'))
                conn.execute(text(
                    f"ALTER TABLE n_issue_rule ADD CONSTRAINT {M258_CHECK_NAME} CHECK ("
                    "scope_type IN ('project', 'portfolio', 'installation') "
                    "AND ((scope_type = 'installation') = (scope_id IS NULL)))"))
                changed.append('scope check')
        logger.info('[MIGRATE] 258: issue rules 02 ready%s.', f" ({', '.join(changed)})" if changed else '')
    return bool(changed)


M259_LOCK_TIMEOUT = '5s'


def _migrate_259_issue_link_gitlab_issue_url_nullable(app):
    """ISSUE-CLAIM-HOTFIX (2026-10-24): `issue_link.gitlab_issue_url` made nullable, as the model has declared it since
    the native rewrite (v0.1.60). Schema only; returns whether anything changed.

    A database whose `issue_link` was built by migration 003 from the model of that day still holds the column NOT
    NULL: 044 dropped the NOT NULL of `gitlab_project_id` and `gitlab_issue_iid` but not this one. Since INTG-02 the
    claim row (`link_state='creating'`) is inserted before the tracker is called, so it has no URL yet; on such a
    database every claim failed on the NOT NULL, and the claim read the failure as "the finding is being created
    elsewhere", so no issue could be created at all. A schema `create_all()` builds the column nullable already.

    `pg_attribute` is read first, so a re-run, or a table built from the model, takes no lock and runs no statement. The
    `DROP NOT NULL` is a catalog change only (no scan, no rewrite) under a short ACCESS EXCLUSIVE lock, bounded by
    lock_timeout; a timeout leaves the migration unrecorded for the next boot (MIG-01). Nothing is backfilled and no
    row is written.

    Safe under RollingUpdate: a pod of the previous release writes the same rows it wrote before (its claims start to
    succeed once this ran). Rollback: `ALTER TABLE issue_link ALTER COLUMN gitlab_issue_url SET NOT NULL` only after
    every row has a URL, which a claim and a non-GitLab link do not; in practice the column stays nullable.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('issue_link')")).scalar() is None:
                logger.info('[MIGRATE] 259: issue_link is missing; the schema build creates it.')
                return False
            not_null = conn.execute(text(
                "SELECT attnotnull FROM pg_attribute WHERE attrelid = to_regclass('issue_link') "
                "AND attname = 'gitlab_issue_url' AND attnum > 0 AND NOT attisdropped")).scalar()
            if not not_null:
                logger.info('[MIGRATE] 259: issue_link.gitlab_issue_url is already nullable.')
                return False
            conn.execute(text(f"SET LOCAL lock_timeout = '{M259_LOCK_TIMEOUT}'"))
            conn.execute(text('ALTER TABLE issue_link ALTER COLUMN gitlab_issue_url DROP NOT NULL'))
        logger.info('[MIGRATE] 259: issue_link.gitlab_issue_url is nullable now.')
    return True


M260_LOCK_TIMEOUT = '5s'
M260_CHECK_NAME = 'ck_issue_tracker_binding_scope'
M260_PRODUCT_INDEX = 'uq_issue_tracker_binding_product'
M260_INSTALLATION_INDEX = 'uq_issue_tracker_binding_installation'


def _migrate_260_issue_tracker_binding_scope(app):
    """ISSUE-AUTOBIND-01 part C (owner decision Q2 a, 2026-10-25): a Product's and the installation's default issue
    target live on `n_issue_tracker_binding` itself (plan §5.1), so a default carries everything a binding does (the
    provider fields, the Jira workflow policy). On that table: `scope_type` (VARCHAR(20) NOT NULL DEFAULT 'project'),
    `product_type_id` (nullable, FK to `n_product_type` ON DELETE CASCADE), `project_id` made nullable (its UNIQUE stays:
    NULLs are distinct), `ck_issue_tracker_binding_scope` (a project row has `project_id` and no Product, a product row
    the Product and no Project, an installation row neither), and two partial unique indexes: one Product default per
    Product and one installation default (`((1)) WHERE scope_type = 'installation'`). Schema only; returns whether
    anything changed.

    The catalog is read first (`pg_attribute`, `pg_constraint`, `pg_index`), so a re-run, or a table built from the
    model by `create_all()` or migration 206, takes no lock and runs no statement. What is missing runs in one
    transaction under lock_timeout: `ADD COLUMN IF NOT EXISTS` (a constant DEFAULT: no table rewrite), `DROP NOT NULL`
    (a no-op on a nullable column), the check added `NOT VALID` and then validated (it reads the few rows the table has:
    every existing row is a Project's own, `scope_type` filled by the default, so the check holds for all of them), and
    `CREATE UNIQUE INDEX IF NOT EXISTS`. A check left unvalidated by an earlier run is only validated. Nothing is
    backfilled and no row is written; a lock timeout leaves the migration unrecorded for the next boot (MIG-01).

    Safe under RollingUpdate: a pod of the previous release writes `project_id` on every row and never reads
    `scope_type`, so its rows satisfy the check, and a default row written meanwhile (project_id NULL) is never read by
    it as a Project's (it filters by `project_id`). Rollback: delete the default rows, then drop the two indexes and the
    check, `SET NOT NULL` on `project_id`, and drop the two columns.
    """
    changed = []
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('n_issue_tracker_binding')")).scalar() is None:
                logger.info('[MIGRATE] 260: n_issue_tracker_binding is missing; the schema build creates it.')
                return False
            columns = {row[0]: row[1] for row in conn.execute(text(
                "SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = to_regclass('n_issue_tracker_binding') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            check = conn.execute(text(
                "SELECT convalidated FROM pg_constraint WHERE conrelid = to_regclass('n_issue_tracker_binding') "
                "AND conname = :name"), {'name': M260_CHECK_NAME}).first()
            indexes = {row[0] for row in conn.execute(text(
                "SELECT c.relname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
                "WHERE i.indrelid = to_regclass('n_issue_tracker_binding') AND c.relname IN (:product, :installation)"),
                {'product': M260_PRODUCT_INDEX, 'installation': M260_INSTALLATION_INDEX}).all()}
            need_scope = 'scope_type' not in columns
            need_product = 'product_type_id' not in columns
            need_nullable = bool(columns.get('project_id'))
            need_check = check is None
            need_validate = check is not None and not check[0]
            need_product_index = M260_PRODUCT_INDEX not in indexes
            need_installation_index = M260_INSTALLATION_INDEX not in indexes
            if not any((need_scope, need_product, need_nullable, need_check, need_validate, need_product_index,
                        need_installation_index)):
                logger.info('[MIGRATE] 260: n_issue_tracker_binding already has its scope.')
                return False
            conn.execute(text(f"SET LOCAL lock_timeout = '{M260_LOCK_TIMEOUT}'"))
            if need_scope:
                conn.execute(text("ALTER TABLE n_issue_tracker_binding "
                                  "ADD COLUMN IF NOT EXISTS scope_type VARCHAR(20) NOT NULL DEFAULT 'project'"))
                changed.append('scope_type')
            if need_product:
                conn.execute(text("ALTER TABLE n_issue_tracker_binding ADD COLUMN IF NOT EXISTS product_type_id "
                                  "INTEGER REFERENCES n_product_type (id) ON DELETE CASCADE"))
                changed.append('product_type_id')
            if need_nullable:
                conn.execute(text('ALTER TABLE n_issue_tracker_binding ALTER COLUMN project_id DROP NOT NULL'))
                changed.append('project_id nullable')
            if need_check:
                conn.execute(text(
                    f"ALTER TABLE n_issue_tracker_binding ADD CONSTRAINT {M260_CHECK_NAME} CHECK ("
                    "(scope_type = 'project' AND project_id IS NOT NULL AND product_type_id IS NULL) "
                    "OR (scope_type = 'product' AND product_type_id IS NOT NULL AND project_id IS NULL) "
                    "OR (scope_type = 'installation' AND project_id IS NULL AND product_type_id IS NULL)) NOT VALID"))
                changed.append('scope check')
            if need_check or need_validate:
                conn.execute(text(f'ALTER TABLE n_issue_tracker_binding VALIDATE CONSTRAINT {M260_CHECK_NAME}'))
                if not need_check:
                    changed.append('scope check validated')
            if need_product_index:
                conn.execute(text(f"CREATE UNIQUE INDEX IF NOT EXISTS {M260_PRODUCT_INDEX} "
                                  "ON n_issue_tracker_binding (product_type_id) WHERE scope_type = 'product'"))
                changed.append(M260_PRODUCT_INDEX)
            if need_installation_index:
                conn.execute(text(f"CREATE UNIQUE INDEX IF NOT EXISTS {M260_INSTALLATION_INDEX} "
                                  "ON n_issue_tracker_binding ((1)) WHERE scope_type = 'installation'"))
                changed.append(M260_INSTALLATION_INDEX)
        logger.info('[MIGRATE] 260: issue tracker binding scope ready (%s).', ', '.join(changed))
    return True


M261_LOCK_TIMEOUT = '5s'
M261_TABLE = 'n_issue_target_approval'
M261_INDEX = 'uq_issue_target_approval_ref'


def _migrate_261_issue_target_approval(app):
    """ISSUE-AUTOBIND-01 part D (plan section 6.1): `n_issue_target_approval`, the list of issue targets admin and
    sec_admin approve and a Project's owner chooses from (`models.native.NativeIssueTargetApproval`). Schema only;
    returns whether anything changed.

    202's and 206's pattern: the catalogue is read first (`to_regclass` for the table, `pg_index` for its unique index
    `uq_issue_target_approval_ref` on `(connection_id, lower(target_ref))`), so a re-run, or a table built from the model
    by `create_all()`, takes no lock and runs no statement. A missing table is created from the model (the columns,
    the foreign key to `n_integration_connection` ON DELETE CASCADE, the foreign key to `dashboard_user` ON DELETE SET
    NULL and the unique index) in one transaction under lock_timeout; creating the foreign keys takes a short lock on the
    two referenced tables, and a timeout leaves the migration unrecorded for the next boot (MIG-01). A table that exists
    without its index (not a state this migration leaves, but one a hand-made table could be in) only gets the index
    (`CREATE UNIQUE INDEX IF NOT EXISTS`, the table is empty or tiny). Nothing is backfilled: no entry is written, the
    list starts empty, and an empty list changes nothing for any binding (`creation_decision` never reads it).

    Additive and safe under RollingUpdate: a pod of the previous release never reads the table. Rollback: DROP TABLE
    n_issue_target_approval.
    """
    from models.native import NativeIssueTargetApproval
    with app.app_context():
        with db.engine.begin() as conn:
            present = conn.execute(text('SELECT to_regclass(:name)'), {'name': M261_TABLE}).scalar()
            if present is not None:
                indexed = conn.execute(text(
                    'SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid '
                    'WHERE i.indrelid = to_regclass(:table) AND c.relname = :index'),
                    {'table': M261_TABLE, 'index': M261_INDEX}).scalar()
                if indexed:
                    logger.info('[MIGRATE] 261: %s already exists.', M261_TABLE)
                    return False
                conn.execute(text(f"SET LOCAL lock_timeout = '{M261_LOCK_TIMEOUT}'"))
                conn.execute(text(f'CREATE UNIQUE INDEX IF NOT EXISTS {M261_INDEX} '
                                  f'ON {M261_TABLE} (connection_id, lower(target_ref))'))
                logger.info('[MIGRATE] 261: %s had no unique index; created %s.', M261_TABLE, M261_INDEX)
                return True
            conn.execute(text(f"SET LOCAL lock_timeout = '{M261_LOCK_TIMEOUT}'"))
            NativeIssueTargetApproval.__table__.create(bind=conn, checkfirst=True)
        logger.info('[MIGRATE] 261: %s ready.', M261_TABLE)
    return True


M262_LOCK_TIMEOUT = '5s'
#: TOK-SELF-01: the columns migration 262 adds to `api_token`, in order, with their definitions (fixed text, no input).
M262_COLUMNS = (
    ('expires_at', 'TIMESTAMP WITHOUT TIME ZONE'),
    ('self_service', 'BOOLEAN NOT NULL DEFAULT false'),
    ('created_by_user_id', 'VARCHAR(100) REFERENCES dashboard_user (id) ON DELETE SET NULL'),
    ('expiry_notice_days', 'SMALLINT'),
)


def _migrate_262_api_token_self_service(app):
    """TOK-SELF-01 (owner decision 2026-10-25): self-service API tokens. Four columns on `api_token`: `expires_at`
    (nullable; an expired token is refused like a revoked one), `self_service` (BOOLEAN NOT NULL DEFAULT false: a token
    a po or a Project developer made on their own), `created_by_user_id` (nullable, a foreign key to `dashboard_user`
    ON DELETE SET NULL: whose access the token follows) and `expiry_notice_days` (nullable: the expiry notice already
    sent, 14 or 1). Schema only; returns whether anything was added.

    `pg_attribute` is read first, so a re-run, or a table a schema `create_all()` built from the model, takes no lock
    and runs no statement. What is missing is added under lock_timeout with `ADD COLUMN IF NOT EXISTS`: a nullable
    column and a NOT NULL column with a constant default are catalog changes on PostgreSQL 11 and later (no rewrite),
    and the foreign key validates against the few rows `api_token` holds. Nothing is backfilled: every existing token
    is an administrator's, never expires and has had no notice, which the defaults say. No index: the table holds tens
    of rows, and the per-use check reads the token by its primary key.

    Additive and safe under RollingUpdate: a pod of the previous release neither reads nor writes the columns (its
    INSERT leaves them to their defaults), and no self-service token exists before the switch is turned on (off by
    default). Rollback: revoke every self-service token, then `ALTER TABLE api_token DROP COLUMN expires_at, DROP COLUMN
    self_service, DROP COLUMN created_by_user_id, DROP COLUMN expiry_notice_days`.
    """
    added = []
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('api_token')")).scalar() is None:
                logger.info('[MIGRATE] 262: api_token is missing; the schema build creates it.')
                return False
            present = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('api_token') "
                "AND attnum > 0 AND NOT attisdropped")).all()}
            missing = [(name, definition) for name, definition in M262_COLUMNS if name not in present]
            if missing:
                conn.execute(text(f"SET LOCAL lock_timeout = '{M262_LOCK_TIMEOUT}'"))
            for name, definition in missing:
                conn.execute(text(f'ALTER TABLE api_token ADD COLUMN IF NOT EXISTS {name} {definition}'))
                added.append(name)
        logger.info('[MIGRATE] 262: api_token self-service columns ready%s.',
                    f" (added: {', '.join(added)})" if added else '')
    return bool(added)

#: PRODUCT-NAME-CI-01 (migration 263): the unique index on `lower(n_product_type.name)`. The name is also the model's
#: (`models/native.py`).
M263_INDEX = 'uq_n_product_type_name_lower'


def _migrate_263_product_name_lower_unique(app):
    """PRODUCT-NAME-CI-01: a unique index on `n_product_type (lower(name))`, so a Product's name is unique regardless of
    letter case. Schema only, no backfill, safe to run again. Returns True when it built the index.

    Every write path refuses a name that equals another Product's ignoring case, and the imports resolve a name that
    way; this index keeps any path (and a race) from creating the twin. `name`'s case-sensitive unique constraint
    (`n_product_type_name_key`) stays as it is.

    `to_regclass` is read first and nothing else runs when the index exists, so a re-run takes no lock. Otherwise, in
    one transaction under lock_timeout (a timeout leaves the migration unrecorded for the next boot, MIG-01), the table
    is locked in SHARE mode (writers wait; it holds a few dozen rows, so the build is short), the case-only duplicate
    groups are read, and the index is built only when there are none.

    With duplicates it must neither block the boot nor count as done: the groups are logged as a WARNING (each group's
    names and ids, no other data) and `MigrationRefused` is raised. The runner leaves a migration that raised
    unrecorded and goes on to the next migration and the boot (as with 183), so the next boot tries again and builds
    the index once the owner has merged or deleted the twin. The runner adds its own "FAILED applying" ERROR line for
    it; the runner has no "not done, no error" outcome, and none was added.

    Additive and safe under RollingUpdate: a pod of the previous release still checks names case-sensitively, so it can
    write a case twin that the index then refuses with a unique violation; its handlers read that as "name taken". The
    window is the rollout. Rollback: DROP INDEX.
    """
    table = 'n_product_type'
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': M263_INDEX}).scalar() is not None:
                logger.info('[MIGRATE] 263: %s already exists.', M263_INDEX)
                return False
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': table}).scalar() is None:
                logger.info('[MIGRATE] 263: %s is missing; the schema build creates it with the index.', table)
                return False
            conn.execute(text(f"SET LOCAL lock_timeout = '{M202_LOCK_TIMEOUT}'"))
            conn.execute(text(f'LOCK TABLE {table} IN SHARE MODE'))
            groups = conn.execute(text(
                f'SELECT lower(name) AS folded, array_agg(name ORDER BY id) AS names, array_agg(id ORDER BY id) AS ids '
                f'FROM {table} WHERE name IS NOT NULL GROUP BY lower(name) HAVING count(*) > 1 '
                f'ORDER BY lower(name)')).all()
            if groups:
                shown = '; '.join(', '.join(f'{n!r} (#{i})' for n, i in zip(row.names, row.ids)) for row in groups)
                logger.warning('[MIGRATE] 263: %d Product name(s) differ only by letter case, so %s is not created yet: '
                               '%s. Merge or delete the twin; this migration runs again on the next boot until it '
                               'applies.', len(groups), M263_INDEX, shown)
                raise MigrationRefused(f'263: {len(groups)} case-only duplicate Product name group(s); the warning '
                                       f'before this one names them')
            conn.execute(text(f'CREATE UNIQUE INDEX IF NOT EXISTS {M263_INDEX} ON {table} (lower(name))'))
        logger.info('[MIGRATE] 263: %s on %s created.', M263_INDEX, table)
    return True


M264_LOCK_TIMEOUT = '5s'


def _migrate_264_dast_route_move_kind(app):
    """DAST-07: `n_dast_route_move.kind` VARCHAR(16) NOT NULL DEFAULT 'rule'. 'rule' is DAST-02's move by a routing
    rule (every row there is); 'scan' is a whole scan moved by hand to another Project of the same Product, with no
    rule (`route_id` NULL). Schema only; returns whether the column was added.

    `pg_attribute` is read first, so a re-run, or a table a schema `create_all()` built from the model, takes no lock
    and runs no statement. A missing column is added under lock_timeout with `ADD COLUMN IF NOT EXISTS`: a NOT NULL
    column with a constant default is a catalog change on PostgreSQL 11 and later (no rewrite). Nothing is
    backfilled: the default says 'rule' for every existing row, which is what each one is. A lock timeout is not
    caught: the migration stays unrecorded and the next boot tries again (MIG-01).

    Additive and safe under RollingUpdate: a pod of the previous release neither reads the column nor writes it (its
    INSERT takes the default), and a 'scan' row exists only once a person of the new release has moved a scan. Such a
    row seen by an old pod's rule page is never listed (it has no rule). Rollback: `ALTER TABLE n_dast_route_move DROP
    COLUMN kind`, after undoing or accepting the scan moves.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('n_dast_route_move')")).scalar() is None:
                logger.info('[MIGRATE] 264: n_dast_route_move is missing; the schema build creates it.')
                return False
            present = conn.execute(text(
                "SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('n_dast_route_move') AND attname = 'kind' "
                "AND attnum > 0 AND NOT attisdropped")).first()
            if present is not None:
                logger.info('[MIGRATE] 264: n_dast_route_move.kind already exists.')
                return False
            conn.execute(text(f"SET LOCAL lock_timeout = '{M264_LOCK_TIMEOUT}'"))
            conn.execute(text("ALTER TABLE n_dast_route_move ADD COLUMN IF NOT EXISTS kind VARCHAR(16) "
                              "NOT NULL DEFAULT 'rule'"))
        logger.info('[MIGRATE] 264: n_dast_route_move.kind added.')
    return True


M265_LOCK_TIMEOUT = '5s'
M265_HOST_TABLE = 'n_dast_scan_host'
#: `manual_scan_job` columns, (name, DDL): `kind` is a constant default (a catalog change on PostgreSQL 11+, no rewrite),
#: the others are nullable.
M265_JOB_COLUMNS = (
    ('kind', "VARCHAR(16) NOT NULL DEFAULT 'repository'"),
    ('target_url', 'VARCHAR(2048)'),
    ('target_host', 'VARCHAR(255)'),
)
#: Columns of `manual_scan_job` a DAST job leaves empty (no repository, no commit).
M265_DROP_NOT_NULL = ('ref', 'commit_sha')
M265_HOST_INDEXES = (
    ('uq_n_dast_scan_host_scope',
     'CREATE UNIQUE INDEX IF NOT EXISTS uq_n_dast_scan_host_scope ON n_dast_scan_host '
     '(COALESCE(product_type_id, 0), host, COALESCE(port, 0))'),
    ('idx_n_dast_scan_host_product_type',
     'CREATE INDEX IF NOT EXISTS idx_n_dast_scan_host_product_type ON n_dast_scan_host (product_type_id)'),
)
M265_ACTIVE_HOST_INDEX = 'idx_manual_scan_job_dast_host'


def _migrate_265_dast_scan_definition(app):
    """DAST-20-A: the schema under a platform-run DAST scan definition. The table `n_dast_scan_host` (the DAST host
    allow-list: `models.native.NativeDastScanHost`, with its two indexes), the columns `manual_scan_job.kind` (VARCHAR(16)
    NOT NULL DEFAULT 'repository'), `target_url` and `target_host` (nullable), `ref` and `commit_sha` DROP NOT NULL (a
    DAST job has no repository and no commit) and the partial index `idx_manual_scan_job_dast_host` on `target_host`
    for the in-flight statuses. Schema only; returns whether anything changed.

    The catalog is read first (`to_regclass`, `pg_attribute`: `attnotnull`), so a re-run, or a schema `create_all()`
    already built from the models, takes no lock and runs no statement. Only what is missing is created, each statement
    under lock_timeout (a timeout is not caught: the migration stays unrecorded and the next boot tries again, MIG-01).
    The table is created from its model (parent `n_product_type` must exist); `DROP NOT NULL` is a catalog change; the
    index covers a column that is NULL on every row and `manual_scan_job` is small, so no CONCURRENTLY. Nothing is
    backfilled: every existing job is a repository job, which the default of `kind` says.

    Additive and safe under RollingUpdate: a pod of the previous release writes `ref` and `commit_sha` on every job and
    never reads `kind`, `target_url` or `target_host` (its INSERT takes the default 'repository'), and never reads the
    new table. No DAST job exists before part B. Rollback (with no DAST job and no host row left): DROP INDEX
    idx_manual_scan_job_dast_host; DROP COLUMN manual_scan_job.kind, target_url, target_host; ALTER COLUMN ref, commit_sha
    SET NOT NULL; DROP TABLE n_dast_scan_host.
    """
    from models.native import NativeDastScanHost
    changed = []
    with app.app_context():
        with db.engine.begin() as conn:
            def bounded():
                conn.execute(text(f"SET LOCAL lock_timeout = '{M265_LOCK_TIMEOUT}'"))

            if conn.execute(text("SELECT to_regclass('n_product_type')")).scalar() is None:
                logger.info('[MIGRATE] 265: n_product_type is missing; the schema build creates everything.')
                return False
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': M265_HOST_TABLE}).scalar() is None:
                bounded()
                NativeDastScanHost.__table__.create(bind=conn, checkfirst=True)
                changed.append(M265_HOST_TABLE)
            for name, statement in M265_HOST_INDEXES:
                if conn.execute(text('SELECT to_regclass(:name)'), {'name': name}).scalar() is None:
                    bounded()
                    conn.execute(text(statement))
                    changed.append(name)
            if conn.execute(text("SELECT to_regclass('manual_scan_job')")).scalar() is None:
                logger.info('[MIGRATE] 265: manual_scan_job is missing; the schema build creates it.')
            else:
                columns = {row[0]: row[1] for row in conn.execute(text(
                    "SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = to_regclass('manual_scan_job') "
                    'AND attnum > 0 AND NOT attisdropped')).all()}
                for name, definition in M265_JOB_COLUMNS:
                    if name not in columns:
                        bounded()
                        conn.execute(text(f'ALTER TABLE manual_scan_job ADD COLUMN IF NOT EXISTS {name} {definition}'))
                        changed.append(f'manual_scan_job.{name}')
                for name in M265_DROP_NOT_NULL:
                    if columns.get(name) is True:
                        bounded()
                        conn.execute(text(f'ALTER TABLE manual_scan_job ALTER COLUMN {name} DROP NOT NULL'))
                        changed.append(f'manual_scan_job.{name} nullable')
                if conn.execute(text('SELECT to_regclass(:name)'), {'name': M265_ACTIVE_HOST_INDEX}).scalar() is None:
                    bounded()
                    conn.execute(text(
                        f'CREATE INDEX IF NOT EXISTS {M265_ACTIVE_HOST_INDEX} ON manual_scan_job (target_host) '
                        "WHERE status IN ('queued', 'dispatching', 'running', 'importing')"))
                    changed.append(M265_ACTIVE_HOST_INDEX)
        logger.info('[MIGRATE] 265: DAST scan definition schema ready%s.',
                    f" (changed: {', '.join(changed)})" if changed else '')
    return bool(changed)


M266_INDEX = 'ix_audit_log_user_timestamp'


def _migrate_266_audit_log_user_timestamp_index(app):
    """PROFILE-02: the index the profile page reads `audit_log` through, `(user_id, timestamp DESC, id DESC)`.

    Migration 123 left `user_id` without an index (nothing filtered on it). The profile page does, four times per
    open: the 12-month calendar, the 30/90-day counters, the first sign-in and the last 20 actions. Measured on
    1,000,000 synthetic rows (internal plan PROFILE-02, 2026-10-25): the calendar of a heavy user 68.8 s
    -> 19.3 s (a Parallel Seq Scan became an Index Only Scan), the counters 348 s -> 35 s, the last-20 and the first
    sign-in from about a millisecond to tenths of one. Partial (`WHERE user_id IS NOT NULL`): the token and system
    rows, about a third, have no user and stay out of the index. 25 MB at 650,000 human rows.

    Plain CREATE INDEX, not CONCURRENTLY, for migration 123's reason (the runner holds its advisory-lock connection
    open and CONCURRENTLY would wait on it); the build blocks audit writes for its duration, and lock_timeout bounds
    how long it may queue behind a long transaction first. A timeout is not caught: the migration stays unrecorded
    and the next boot tries again (MIG-01). The catalog is read first, so a re-run takes no lock at all; IF NOT
    EXISTS covers the race. Additive and safe under RollingUpdate: a pod of the previous release neither reads nor
    needs the index, only pays its small write cost. Nothing is backfilled. Rollback: DROP INDEX
    ix_audit_log_user_timestamp. Returns whether the index was built.
    """
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': M266_INDEX}).scalar() is not None:
                logger.info('[MIGRATE] 266: %s already exists.', M266_INDEX)
                return False
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text(
                f'CREATE INDEX IF NOT EXISTS {M266_INDEX} ON audit_log (user_id, timestamp DESC, id DESC) '
                'WHERE user_id IS NOT NULL'))
        logger.info('[MIGRATE] 266: Added the audit log (user_id, timestamp) index.')
    return True


M267_LOCK_TIMEOUT = '5s'
M267_LOGIN_TABLE = 'n_dast_login'
M267_LOGIN_INDEXES = (
    ('uq_n_dast_login_name',
     'CREATE UNIQUE INDEX IF NOT EXISTS uq_n_dast_login_name ON n_dast_login (product_type_id, lower(name))'),
    ('idx_n_dast_login_product_type',
     'CREATE INDEX IF NOT EXISTS idx_n_dast_login_product_type ON n_dast_login (product_type_id)'),
)
#: `manual_scan_task` columns, (name, DDL): nullable, no default, no rewrite.
M267_TASK_COLUMNS = (
    ('dast_auth', 'VARCHAR(24)'),
)


def _migrate_267_dast_login(app):
    """DAST-20-D: the table `n_dast_login` (`models.native.NativeDastLogin`: a Product's scan logins, bound to one host
    of the DAST host list; the secret itself lives in `system_setting` as `DAST_LOGIN_<id>_SECRET`, never in the row)
    with its two indexes, and the nullable column `manual_scan_task.dast_auth` (what the runner reported about the
    login: a fixed word). Schema only; returns whether anything changed.

    The catalog is read first (`to_regclass`, `pg_attribute`), so a re-run, or a schema `create_all()` already built
    from the models, takes no lock and runs no statement. Only what is missing is created, each statement under
    lock_timeout (a timeout is not caught: the migration stays unrecorded and the next boot tries again, MIG-01). The
    table is new and empty and the column nullable without a default (a catalog change), so nothing is rewritten and
    nothing is backfilled.

    Additive and safe under RollingUpdate: a pod of the previous release never reads the table or the column, and its
    INSERT into `manual_scan_task` leaves `dast_auth` NULL. Rollback (with no login row left): DROP TABLE n_dast_login;
    ALTER TABLE manual_scan_task DROP COLUMN dast_auth; DELETE FROM system_setting WHERE key LIKE 'DAST_LOGIN_%_SECRET'.
    """
    from models.native import NativeDastLogin
    changed = []
    with app.app_context():
        with db.engine.begin() as conn:
            def bounded():
                conn.execute(text(f"SET LOCAL lock_timeout = '{M267_LOCK_TIMEOUT}'"))

            if conn.execute(text("SELECT to_regclass('n_product_type')")).scalar() is None:
                logger.info('[MIGRATE] 267: n_product_type is missing; the schema build creates everything.')
                return False
            if conn.execute(text('SELECT to_regclass(:name)'), {'name': M267_LOGIN_TABLE}).scalar() is None:
                bounded()
                NativeDastLogin.__table__.create(bind=conn, checkfirst=True)
                changed.append(M267_LOGIN_TABLE)
            for name, statement in M267_LOGIN_INDEXES:
                if conn.execute(text('SELECT to_regclass(:name)'), {'name': name}).scalar() is None:
                    bounded()
                    conn.execute(text(statement))
                    changed.append(name)
            if conn.execute(text("SELECT to_regclass('manual_scan_task')")).scalar() is None:
                logger.info('[MIGRATE] 267: manual_scan_task is missing; the schema build creates it.')
            else:
                columns = {row[0] for row in conn.execute(text(
                    "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('manual_scan_task') "
                    'AND attnum > 0 AND NOT attisdropped')).all()}
                for name, definition in M267_TASK_COLUMNS:
                    if name not in columns:
                        bounded()
                        conn.execute(text(f'ALTER TABLE manual_scan_task ADD COLUMN IF NOT EXISTS {name} {definition}'))
                        changed.append(f'manual_scan_task.{name}')
        logger.info('[MIGRATE] 267: DAST login schema ready%s.',
                    f" (changed: {', '.join(changed)})" if changed else '')
    return bool(changed)


M268_LOCK_TIMEOUT = '5s'
M268_JOB_COLUMNS = (
    ('dast_api_document', 'TEXT'),
)


def _migrate_268_manual_scan_job_dast_api_document(app):
    """DAST-20-E: the nullable column `manual_scan_job.dast_api_document` (TEXT): the OpenAPI document of a DAST API scan,
    read from the Project's repository when the job is queued and written by the dispatcher into the attempt's
    ConfigMap. Schema only; returns whether anything changed.

    `pg_attribute` is read first, so a re-run, or a schema `create_all()` already built from the models, takes no lock and
    runs no statement. A missing column is added with `ADD COLUMN IF NOT EXISTS` under lock_timeout (a nullable column
    without a default: a catalog change, nothing rewritten; a timeout is not caught, the migration stays unrecorded and
    the next boot tries again, MIG-01). Nothing is backfilled: every existing job has no document.

    Additive and safe under RollingUpdate: a pod of the previous release never reads the column (the model defers it)
    and its INSERT leaves it NULL. Rollback: ALTER TABLE manual_scan_job DROP COLUMN dast_api_document.
    """
    changed = []
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('manual_scan_job')")).scalar() is None:
                logger.info('[MIGRATE] 268: manual_scan_job is missing; the schema build creates it.')
                return False
            columns = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('manual_scan_job') "
                'AND attnum > 0 AND NOT attisdropped')).all()}
            for name, definition in M268_JOB_COLUMNS:
                if name not in columns:
                    conn.execute(text(f"SET LOCAL lock_timeout = '{M268_LOCK_TIMEOUT}'"))
                    conn.execute(text(f'ALTER TABLE manual_scan_job ADD COLUMN IF NOT EXISTS {name} {definition}'))
                    changed.append(f'manual_scan_job.{name}')
        logger.info('[MIGRATE] 268: DAST API document column ready%s.',
                    f" (changed: {', '.join(changed)})" if changed else '')
    return bool(changed)


def _migrate_269_cna_product_discovery(app):
    """CNA-PKG-01: nullable cursor JSON, no backfill; a re-run takes no table lock."""
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('n_nvd_content_state')")).scalar() is None:
                return False
            present = conn.execute(text(
                "SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('n_nvd_content_state') "
                "AND attname = 'cna_discovery' AND attnum > 0 AND NOT attisdropped")).scalar()
            if present:
                return False
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text('ALTER TABLE n_nvd_content_state ADD COLUMN IF NOT EXISTS cna_discovery JSONB'))
    return True


def _migrate_270_derived_finding_titles(app):
    """DERIVED-CARD-01: remove only the historical title suffixes from derived findings.

    Read the catalog before touching data, and use a bounded lock wait. The exact trailing suffix tokens are the
    marker: removing the whole trailing sequence also makes a title with repeated tokens safe on a second run.
    No identity, hash, lifecycle, or external tracker record is changed. Returns the number of updated rows.
    """
    suffix = r'( \(derived\)| \(from the component inventory\))+$'
    changed = 0
    with app.app_context():
        with db.engine.begin() as conn:
            columns = {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_finding') "
                'AND attnum > 0 AND NOT attisdropped'))}
            if {'title', 'derived_kind'} <= columns:
                params = {'suffix': suffix}
                pending = conn.execute(text(
                    'SELECT 1 FROM n_finding WHERE derived_kind IS NOT NULL AND title ~ :suffix LIMIT 1'),
                    params).scalar()
                if pending:
                    conn.execute(text("SET LOCAL lock_timeout = '5s'"))
                    changed = conn.execute(text(
                        "UPDATE n_finding SET title = regexp_replace(title, :suffix, '') "
                        'WHERE derived_kind IS NOT NULL AND title ~ :suffix'), params).rowcount
        logger.info('[MIGRATE] 270: stripped title suffixes from %s derived finding(s).', changed)
    return changed


def _migrate_271_derived_package_classification(app):
    """DERIVED-CLASS-01: correct cached OS classes for derived language packages, preserving manual choices.

    Both manual writers record classify_finding in audit_log (as migration 127 already checks). No schema
    changes; the wrong cached class is the marker removed by this update. Returns the number of changed rows.
    """
    from services.advisory_ecosystems import LANGUAGE_ECOSYSTEMS
    from services.inventory_match_service import OS_PACKAGE_TAG

    required = {'n_finding': {'id', 'derived_kind', 'tags'},
                'finding_classification': {'finding_id', 'source_type'},
                'audit_log': {'action', 'target_id'}}
    update = text("""
        UPDATE finding_classification fc SET source_type = 'package' FROM n_finding f
        WHERE fc.finding_id = f.id AND fc.source_type = 'os' AND f.derived_kind IS NOT NULL
        AND EXISTS (
            SELECT 1 FROM jsonb_array_elements_text(
                CASE WHEN jsonb_typeof(f.tags::jsonb) = 'array' THEN f.tags::jsonb ELSE '[]'::jsonb END
            ) AS tag(value) WHERE lower(tag.value) = ANY(:language_tags))
        AND NOT EXISTS (
            SELECT 1 FROM jsonb_array_elements_text(
                CASE WHEN jsonb_typeof(f.tags::jsonb) = 'array' THEN f.tags::jsonb ELSE '[]'::jsonb END
            ) AS tag(value) WHERE lower(tag.value) = :os_tag)
        AND NOT EXISTS (SELECT 1 FROM audit_log a
                        WHERE a.action = 'classify_finding' AND a.target_id = f.id::text)
    """)
    params = {'language_tags': [f'ecosystem:{eco}' for eco in sorted(LANGUAGE_ECOSYSTEMS)],
              'os_tag': OS_PACKAGE_TAG}
    changed = 0
    with app.app_context():
        with db.engine.begin() as conn:
            present = {}
            for table in required:
                present[table] = {row[0] for row in conn.execute(text(
                    'SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) '
                    'AND attnum > 0 AND NOT attisdropped'), {'table': table})}
            if all(columns <= present[table] for table, columns in required.items()):
                conn.execute(text("SET LOCAL lock_timeout = '5s'"))
                changed = conn.execute(update, params).rowcount
        logger.info('[MIGRATE] 271: reclassified %s derived language finding(s) as package.', changed)
    return changed


def _migrate_272_derived_version_inferred(app):
    """DERIVED-EVIDENCE-01 D(a): mark open absent-package rows with a reconstructed plain same_group relation.

    Source coordinates, existing relation patterns and enrichment readers establish the relation. Missing evidence
    leaves a row untouched. Errors propagate and roll back the whole migration. No schema or status changes.
    """
    from sqlalchemy.orm import Session
    from models.native import NativeFinding
    from services import derived_finding_service as derived
    from services.findings_service import FindingsService
    changed = 0
    with app.app_context():
        with db.engine.begin() as conn:
            required = {'n_finding': {'id', 'tags', 'derived_kind', 'derived_from_finding_ids'},
                        'n_finding_advisory_verdict': {'finding_id', 'advisory_ids'}}
            for table, columns in required.items():
                present = {r[0] for r in conn.execute(text(
                    'SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) '
                    'AND attnum > 0 AND NOT attisdropped'), {'table': table})}
                if not columns <= present:
                    raise RuntimeError('Migration 272 requires the preceding finding and verdict schema')
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            with Session(bind=conn) as session:
                rows = session.query(NativeFinding).filter(
                    NativeFinding.derived_kind == derived.DERIVED_KIND_ABSENT,
                    FindingsService._robust_active_filter()).order_by(NativeFinding.id)
                for finding in rows:
                    if (derived.VERSION_INFERRED_TAG in (finding.tags or [])
                            or any(str(tag).startswith(derived.RELATION_TAG_PREFIX) for tag in (finding.tags or []))):
                        continue
                    relations = {row['relation'] for row in derived.absent_source_evidence(session, finding)}
                    if relations == {derived.ABSENT_SAME_GROUP}:
                        finding.tags = list(dict.fromkeys(list(finding.tags or []) + derived.absent_relation_tags(relations)))
                        changed += 1
                session.flush()
        logger.info('[MIGRATE] 272: marked %s absent-package finding(s) with inferred versions.', changed)
    return changed


#: Migration 273 (DC-TITLE-01): the Dependency-Check rows with the title the parser gives now
#: (`services.parsers.owasp_dep_check.dependency_check_title`, keep the two in step) and whether the stored title is
#: provably the one the parser generated before (`<file name> - <name>`). `name` is the vulnerability's name read
#: from the uid (`<file path>|<name>`, the last separator: `DedupService.dependency_check_advisory`'s rule), not
#: stripped, because the parser wrote the same text into the uid and the title. Not the old shape: an empty component
#: name, a percent-encoded legacy component name (`%40babel%2Fcore`, out of scope), a uid without a name, and every
#: title that does not end with ' - ' || name. A Dependency-Check row is one whose scan tool is named, or parses as,
#: 'Dependency Check Scan' (as migration 166).
M273_CANDIDATES = r"""
    WITH dc AS (
        SELECT f.id, f.title,
               btrim(f.component_name) AS component,
               btrim(coalesce(f.component_version, '')) AS version,
               substring(f.unique_id_from_tool FROM '\|([^|]*)$') AS name
        FROM n_finding f
        JOIN n_test t ON t.id = f.test_id
        JOIN n_scan_tool st ON st.id = t.scan_tool_id
        WHERE (st.name = 'Dependency Check Scan' OR st.parser_key = 'Dependency Check Scan')
    ), shaped AS (
        SELECT id, title, name,
               left(component || CASE WHEN version <> '' THEN ' ' || version ELSE '' END || ' - ' || name, 511)
                   AS new_title,
               coalesce(component, '') <> ''
                   AND component !~ '%[0-9A-Fa-f]{2}'
                   AND btrim(coalesce(name, '')) <> ''
                   AND right(title, length(name) + 3) = ' - ' || name AS old_shape
        FROM dc
    )
"""


def _migrate_273_dependency_check_titles(app):
    """DC-TITLE-01: rewrite stored Dependency-Check titles from `<file name> - <name>` to `<component> <version> - <name>`.

    The parser titled every finding with the scanned file's name, which for a library found inside a build output is a
    hashed chunk (`main-be90e00a3c0a73d4.js - CVE-2025-29927` for nextjs 12.0.1). The parser names the component now.
    A reimport never rewrites a stored title for this scanner (import_service rewrites only a title that ends with
    ` (<file_path>[:line])`), so without this the stored rows would keep the old title for good.

    Only `title` changes: no uid, hash, component, state, timestamp, lifecycle event or audit row; issues already
    created in a tracker keep their title. Every lifecycle state is included, because the title is a display label.

    Re-run safe (a data backfill is scoped to the rows the migration itself creates): the predicate is not a
    business state that normal use produces again, it is the old generated shape itself, checked against the row's
    own columns (the title ends with ' - ' plus the name stored in the uid), and the UPDATE also requires the title to
    differ from the new one. A rewritten row already has the new title and a row the parser writes from now on is born
    with it, so a second run changes 0 rows. A row whose component is the file name itself (nothing identified a
    library) already has its new title and is not written. The catalog is read first and a missing column raises
    (fail closed); the UPDATE is one set-based statement under a 5 s lock_timeout. Returns the number of rows rewritten.
    """
    required = {'n_finding': {'id', 'title', 'test_id', 'component_name', 'component_version', 'unique_id_from_tool'},
                'n_test': {'id', 'scan_tool_id'},
                'n_scan_tool': {'id', 'name', 'parser_key'}}
    changed = 0
    with app.app_context():
        with db.engine.begin() as conn:
            for table, columns in required.items():
                present = {r[0] for r in conn.execute(text(
                    'SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) '
                    'AND attnum > 0 AND NOT attisdropped'), {'table': table})}
                if not columns <= present:
                    raise RuntimeError(f'Migration 273 requires the columns {sorted(columns - present)} of {table}')
            pending = conn.execute(text(
                M273_CANDIDATES + 'SELECT 1 FROM shaped WHERE old_shape AND title IS DISTINCT FROM new_title LIMIT 1'
            )).scalar()
            if pending:
                conn.execute(text("SET LOCAL lock_timeout = '5s'"))
                changed = conn.execute(text(
                    M273_CANDIDATES + 'UPDATE n_finding f SET title = s.new_title FROM shaped s '
                    'WHERE f.id = s.id AND s.old_shape AND f.title IS DISTINCT FROM s.new_title')).rowcount
        logger.info('[MIGRATE] 273: rewrote the title of %s Dependency-Check finding(s) to name the component.',
                    changed)
    return changed


M274_LOCK_TIMEOUT = '5s'
M274_TABLE = 'scan_runner'
M274_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS scan_runner (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    token_hash VARCHAR(64) NOT NULL,
    token_prefix VARCHAR(12) NOT NULL,
    token_rotated_at TIMESTAMP,
    tag_list JSON NOT NULL DEFAULT '[]',
    run_untagged BOOLEAN NOT NULL DEFAULT true,
    paused BOOLEAN NOT NULL DEFAULT false,
    executor VARCHAR(20),
    version VARCHAR(40),
    revision VARCHAR(40),
    contract INTEGER,
    info JSON,
    last_contact_at TIMESTAMP,
    last_contact_addr VARCHAR(64),
    created_by_user_id VARCHAR(100) REFERENCES dashboard_user (id) ON DELETE SET NULL,
    created_by_email VARCHAR(200),
    created_at TIMESTAMP NOT NULL,
    deleted_at TIMESTAMP
)"""
M274_TOKEN_INDEX = 'uq_scan_runner_token_hash'
#: `manual_scan_job` columns, (name, DDL): all nullable, none backfilled.
M274_JOB_COLUMNS = (
    ('runner_id', 'INTEGER REFERENCES scan_runner (id) ON DELETE SET NULL'),
    ('runner_system_id', 'VARCHAR(64)'),
    ('runner_leased_at', 'TIMESTAMP'),
    ('runner_state', 'VARCHAR(16)'),
    ('runner_failure_reason', 'VARCHAR(40)'),
)
M274_JOB_INDEX = 'idx_manual_scan_job_runner'
M274_ARCHIVE_COLUMN = ('received_bytes', 'BIGINT')


def _migrate_274_scan_runner(app):
    """RUNNER-01-P11: the schema under the runner registry. The table `scan_runner` with its unique index on
    `token_hash`, the five nullable columns `runner_id` (foreign key, ON DELETE SET NULL), `runner_system_id`,
    `runner_leased_at`, `runner_state` and `runner_failure_reason` on `manual_scan_job` with the partial index
    `idx_manual_scan_job_runner` on `runner_id` for the in-flight statuses, and `manual_scan_log_archive.received_bytes`.
    Schema only; returns whether anything changed.

    The catalog is read first (`to_regclass`, `pg_attribute`), so a re-run, or a schema `create_all()` already built from
    the models, takes no lock and runs no statement. Only what is missing is created, each statement under lock_timeout
    (a timeout is not caught: the migration stays unrecorded and the next boot tries again, MIG-01). Every statement is
    also `IF NOT EXISTS`. Nothing is backfilled: every column is NULL on every existing job, which says "the direct path".

    Additive and safe under RollingUpdate: a pod of the previous release never reads the new table or columns, and its
    INSERT into `manual_scan_job` and `manual_scan_log_archive` leaves them NULL. Rollback: DROP INDEX
    idx_manual_scan_job_runner; DROP COLUMN manual_scan_job.runner_id, runner_system_id, runner_leased_at, runner_state,
    runner_failure_reason; DROP COLUMN manual_scan_log_archive.received_bytes; DROP TABLE scan_runner.
    """
    changed = []
    with app.app_context():
        with db.engine.begin() as conn:
            def bounded():
                conn.execute(text(f"SET LOCAL lock_timeout = '{M274_LOCK_TIMEOUT}'"))

            def exists(name):
                return conn.execute(text('SELECT to_regclass(:name)'), {'name': name}).scalar() is not None

            def columns_of(table):
                return {row[0] for row in conn.execute(text(
                    'SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) '
                    'AND attnum > 0 AND NOT attisdropped'), {'table': table})}

            if not exists('dashboard_user'):
                logger.info('[MIGRATE] 274: dashboard_user is missing; the schema build creates everything.')
                return False
            if not exists(M274_TABLE):
                bounded()
                conn.execute(text(M274_TABLE_DDL))
                changed.append(M274_TABLE)
            if not exists(M274_TOKEN_INDEX):
                bounded()
                conn.execute(text(f'CREATE UNIQUE INDEX IF NOT EXISTS {M274_TOKEN_INDEX} ON scan_runner (token_hash)'))
                changed.append(M274_TOKEN_INDEX)
            if not exists('manual_scan_job'):
                logger.info('[MIGRATE] 274: manual_scan_job is missing; the schema build creates it.')
            else:
                present = columns_of('manual_scan_job')
                for name, definition in M274_JOB_COLUMNS:
                    if name not in present:
                        bounded()
                        conn.execute(text(f'ALTER TABLE manual_scan_job ADD COLUMN IF NOT EXISTS {name} {definition}'))
                        changed.append(f'manual_scan_job.{name}')
                if not exists(M274_JOB_INDEX):
                    bounded()
                    conn.execute(text(
                        f'CREATE INDEX IF NOT EXISTS {M274_JOB_INDEX} ON manual_scan_job (runner_id) '
                        "WHERE status IN ('dispatching', 'running', 'importing')"))
                    changed.append(M274_JOB_INDEX)
            if not exists('manual_scan_log_archive'):
                logger.info('[MIGRATE] 274: manual_scan_log_archive is missing; the schema build creates it.')
            else:
                name, definition = M274_ARCHIVE_COLUMN
                if name not in columns_of('manual_scan_log_archive'):
                    bounded()
                    conn.execute(text(f'ALTER TABLE manual_scan_log_archive ADD COLUMN IF NOT EXISTS {name} {definition}'))
                    changed.append(f'manual_scan_log_archive.{name}')
        logger.info('[MIGRATE] 274: runner registry schema ready%s.',
                    f" (changed: {', '.join(changed)})" if changed else '')
    return bool(changed)


def _migrate_275_notification_pref_sla(app):
    """NOTIF-01: `n_user_notification_pref.custom_sla` BOOLEAN NOT NULL DEFAULT TRUE, and `custom_stale` set to true on
    the `custom` rows that exist at that moment. Returns whether the column was added.

    Nobody read `custom_stale` before this release, so a stored false never stopped a late-scan e-mail; honouring it now
    would silently stop one. The UPDATE runs only in the transaction that adds the column: afterwards a false is a
    person's own choice, and a re-run (or a schema `create_all()` built with the column) must not undo it. The catalog
    is read first, so a re-run takes no lock; the ALTER waits at most 5 s (MIG-01: a timeout is not caught) and, with a
    constant default, rewrites no table.

    Safe under RollingUpdate: a pod of the previous release never names the column and its INSERT gets the default.
    Rollback: DROP COLUMN custom_sla (the old `custom_stale` values are not kept; the previous release ignores them).
    """
    with app.app_context():
        with db.engine.begin() as conn:
            if conn.execute(text("SELECT to_regclass('n_user_notification_pref')")).scalar() is None:
                logger.info('[MIGRATE] 275: n_user_notification_pref is missing; the schema build creates it.')
                return False
            present = conn.execute(text(
                "SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('n_user_notification_pref') "
                "AND attname = 'custom_sla' AND attnum > 0 AND NOT attisdropped")).scalar()
            if present:
                return False
            conn.execute(text("SET LOCAL lock_timeout = '5s'"))
            conn.execute(text(
                'ALTER TABLE n_user_notification_pref ADD COLUMN custom_sla BOOLEAN NOT NULL DEFAULT TRUE'))
            kept = conn.execute(text(
                "UPDATE n_user_notification_pref SET custom_stale = TRUE "
                "WHERE level = 'custom' AND custom_stale IS NOT TRUE")).rowcount
        logger.info('[MIGRATE] 275: custom_sla added; late-scan e-mails kept on for %s custom row(s).', kept)
    return True
