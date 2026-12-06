# Known failing (pre-existing, not regressions from guardrail/TLS/UI batch)
- sql_attacker.tests.ExecuteTaskWithSelectionTest.test_delegates_to_execute_task — FIXED: stale assertion, now expects progress_callback=None
- malware_analyser.tests.ClamAVIntegrationTestCase.test_eicar_detection — requires live clamd, not running in test env
- 14 others in test_advanced_detection / test_boolean_blind / test_bypass_techniques / test_comprehensive_input_tester / test_database_fingerprinting / test_numeric_probe / test_sql_attacker_second_order / test_enhancements (ML/STIX/MultiFormat) — unrelated to guardrails/verify/dummy
