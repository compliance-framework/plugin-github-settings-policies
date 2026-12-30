package compliance_framework.push_protection

test_pass_when_all_default_config_has_push_protection_enabled if {
	count(violation) == 0 with input as {"default_security_configs": [{
		"default_for_new_repos": "all",
		"configuration": {
			"name": "Baseline Security Profile",
			"secret_scanning_push_protection": "enabled",
		},
	}]}
}

test_pass_when_public_and_private_internal_configs_have_push_protection_enabled if {
	count(violation) == 0 with input as {"default_security_configs": [
		{
			"default_for_new_repos": "public",
			"configuration": {
				"name": "Baseline Security Profile",
				"secret_scanning_push_protection": "enabled",
			},
		},
		{
			"default_for_new_repos": "private_and_internal",
			"configuration": {
				"name": "Private Repos Profile",
				"secret_scanning_push_protection": "enabled",
			},
		},
	]}
}

test_violate_when_only_public_config_has_push_protection_enabled if {
	count(violation) > 0 with input as {"default_security_configs": [{
		"default_for_new_repos": "public",
		"configuration": {
			"name": "Baseline Security Profile",
			"secret_scanning_push_protection": "enabled",
		},
	}]}
}

test_violate_when_private_internal_config_has_push_protection_disabled if {
	count(violation) > 0 with input as {"default_security_configs": [
		{
			"default_for_new_repos": "public",
			"configuration": {
				"name": "Baseline Security Profile",
				"secret_scanning_push_protection": "enabled",
			},
		},
		{
			"default_for_new_repos": "private_and_internal",
			"configuration": {
				"name": "Private Repos Profile",
				"secret_scanning_push_protection": "disabled",
			},
		},
	]}
}

test_violate_when_no_default_configs if {
	{v.id | some v in object.keys(violation)} == {"push_protection_not_default"} with input as {"default_security_configs": []}
	not skip_reason with input as {"default_security_configs": []}
}

test_skip_when_default_configs_missing if {
	count(violation) == 0 with input as {}
	skip_reason == "Default security configuration data is unavailable (the plugin version may not collect it, or the token may lack permissions), cannot evaluate push protection for new repositories" with input as {}
}

test_skip_when_default_configs_null if {
	count(violation) == 0 with input as {"default_security_configs": null}
	skip_reason == "Default security configuration data is unavailable (the plugin version may not collect it, or the token may lack permissions), cannot evaluate push protection for new repositories" with input as {"default_security_configs": null}
}

test_skip_when_default_configs_not_a_list if {
	count(violation) == 0 with input as {"default_security_configs": {}}
	skip_reason == "Default security configuration data is unavailable (the plugin version may not collect it, or the token may lack permissions), cannot evaluate push protection for new repositories" with input as {"default_security_configs": {}}
}

test_violate_when_all_configs_have_push_protection_disabled if {
	count(violation) > 0 with input as {"default_security_configs": [{
		"default_for_new_repos": "public",
		"configuration": {
			"name": "Baseline Security Profile",
			"secret_scanning_push_protection": "disabled",
		},
	}]}
}

test_violate_when_all_configs_have_push_protection_not_set if {
	count(violation) > 0 with input as {"default_security_configs": [{
		"default_for_new_repos": "all",
		"configuration": {
			"name": "Baseline Security Profile",
			"secret_scanning_push_protection": "not_set",
		},
	}]}
}

test_violation_includes_config_details if {
	v := violation with input as {"default_security_configs": [{
		"default_for_new_repos": "public",
		"configuration": {
			"name": "Baseline Security Profile",
			"secret_scanning_push_protection": "disabled",
		},
	}]}
	count(v) > 0
	some entry, _ in v
	contains(entry.description, "Baseline Security Profile")
	contains(entry.description, "secret_scanning_push_protection: disabled")
}

test_no_skip_when_default_configs_present if {
	not skip_reason with input as {"default_security_configs": [{
		"default_for_new_repos": "all",
		"configuration": {
			"name": "Baseline Security Profile",
			"secret_scanning_push_protection": "enabled",
		},
	}]}
	not skip_reason with input as {"default_security_configs": [{
		"default_for_new_repos": "all",
		"configuration": {
			"name": "Baseline Security Profile",
			"secret_scanning_push_protection": "disabled",
		},
	}]}
}
