package lab.gate

import rego.v1

# --- helpers ---

good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"predicate": {"failed": 0},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"predicate": {"critical": 0, "high": 2},
}

base_dev := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test],
}

base_staging := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan],
}

# --- rule 1: no build-identity ---

test_deny_no_build_identity if {
	result := deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
	"no verified build-identity evidence" in result
}

test_allow_with_build_identity if {
	allow with input as base_dev
}

# --- rule 2: signature not verified ---

test_deny_signature_not_verified if {
	result := deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": false, "tree": "abc123"},
			},
			good_unit_test,
		],
	}
	"build-identity signature not verified" in result
}

test_allow_signature_verified if {
	allow with input as base_dev
}

# --- rule 3: tree mismatch ---

test_deny_tree_mismatch if {
	result := deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": true, "tree": "different"},
			},
			good_unit_test,
		],
	}
	"build-identity belongs to different content" in result
}

test_allow_tree_matches if {
	allow with input as base_dev
}

# --- rule 4: no unit-test ---

test_deny_no_unit_test if {
	result := deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
	"no verified unit-test evidence" in result
}

test_allow_with_unit_test if {
	allow with input as base_dev
}

# --- rule 4b: unit-test failures ---

test_deny_unit_test_failures if {
	result := deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			{
				"kind": "unit-test",
				"verified": true,
				"predicate": {"failed": 3},
			},
		],
	}
	"unit-test has failures" in result
}

test_allow_unit_test_no_failures if {
	allow with input as base_dev
}

# --- rule 5: no security-scan on STAGING ---

test_deny_staging_no_scan if {
	result := deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
	"no verified security-scan evidence" in result
}

test_allow_staging_with_scan if {
	allow with input as base_staging
}

# --- rule 5b: critical findings on STAGING ---

test_deny_staging_critical_findings if {
	result := deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			good_unit_test,
			{
				"kind": "security-scan",
				"verified": true,
				"predicate": {"critical": 1, "high": 0},
			},
		],
	}
	"security-scan has critical findings" in result
}

test_allow_staging_no_critical if {
	allow with input as base_staging
}

# --- DEV does not require security-scan ---

test_allow_dev_no_scan if {
	allow with input as base_dev
}

# --- PROD helpers ---

good_release_approval := {
	"kind": "release-approval",
	"verified": true,
	"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
}

base_prod := {
	"stage": "PROD",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan, good_release_approval],
}

# --- rule 6: PROD requires release-approval ---

test_deny_prod_no_approval if {
	result := deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
	"no verified release-approval evidence" in result
}

test_allow_prod_with_approval if {
	allow with input as base_prod
}

# --- rule 7: PROD requires Release Manager role ---

test_deny_prod_wrong_role if {
	result := deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			good_unit_test,
			good_security_scan,
			{
				"kind": "release-approval",
				"verified": true,
				"predicate": {"approver": "Dev Dan", "role": "Developer", "ticket": "CHG0012345"},
			},
		],
	}
	some r in result
	startswith(r, "no release-approval by a Release Manager")
}

test_allow_prod_correct_role if {
	allow with input as base_prod
}

# --- wrong-role approval does not block a later correct one ---

test_allow_prod_correct_role_alongside_wrong if {
	allow with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			good_unit_test,
			good_security_scan,
			{
				"kind": "release-approval",
				"verified": true,
				"predicate": {"approver": "Dev Dan", "role": "Developer", "ticket": "CHG0099999"},
			},
			good_release_approval,
		],
	}
}
