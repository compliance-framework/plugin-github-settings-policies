package compliance_framework.dependabot_alerts

test_pass_when_all_default_config_has_dependabot_alerts_enabled if {
	count(violation) == 0 with input as {"default_security_configs": [{
		"default_for_new_repos": "all",
		"configuration": {
			"name": "Baseline Security Profile",
			"dependabot_alerts": "enabled",
		},
	}]}
}

test_pass_when_public_and_private_internal_configs_have_dependabot_alerts_enabled if {
	count(violation) == 0 with input as {"default_security_configs": [
		{
			"default_for_new_repos": "public",
			"configuration": {
				"name": "Baseline Security Profile",
				"dependabot_alerts": "enabled",
			},
		},
		{
			"default_for_new_repos": "private_and_internal",
			"configuration": {
				"name": "Private Repos Profile",
				"dependabot_alerts": "enabled",
			},
		},
	]}
}

test_violate_when_only_public_config_has_dependabot_alerts_enabled if {
	count(violation) > 0 with input as {"default_security_configs": [{
		"default_for_new_repos": "public",
		"configuration": {
			"name": "Baseline Security Profile",
			"dependabot_alerts": "enabled",
		},
	}]}
}

test_violate_when_private_internal_config_has_dependabot_alerts_disabled if {
	count(violation) > 0 with input as {"default_security_configs": [
		{
			"default_for_new_repos": "public",
			"configuration": {
				"name": "Baseline Security Profile",
				"dependabot_alerts": "enabled",
			},
		},
		{
			"default_for_new_repos": "private_and_internal",
			"configuration": {
				"name": "Private Repos Profile",
				"dependabot_alerts": "disabled",
			},
		},
	]}
}

test_violate_when_no_default_configs if {
	{v.id | some v in object.keys(violation)} == {"dependabot_alerts_not_default"} with input as {"default_security_configs": []}
	not skip_reason with input as {"default_security_configs": []}
}

test_skip_when_default_configs_missing if {
	count(violation) == 0 with input as {}
	skip_reason == "Default security configuration data is unavailable (the plugin version may not collect it, or the token may lack permissions), cannot evaluate Dependabot alerts for new repositories" with input as {}
}

test_skip_when_default_configs_null if {
	count(violation) == 0 with input as {"default_security_configs": null}
	skip_reason == "Default security configuration data is unavailable (the plugin version may not collect it, or the token may lack permissions), cannot evaluate Dependabot alerts for new repositories" with input as {"default_security_configs": null}
}

test_skip_when_default_configs_not_a_list if {
	count(violation) == 0 with input as {"default_security_configs": {}}
	skip_reason == "Default security configuration data is unavailable (the plugin version may not collect it, or the token may lack permissions), cannot evaluate Dependabot alerts for new repositories" with input as {"default_security_configs": {}}
}

test_violate_when_all_configs_have_dependabot_alerts_disabled if {
	count(violation) > 0 with input as {"default_security_configs": [{
		"default_for_new_repos": "public",
		"configuration": {
			"name": "Baseline Security Profile",
			"dependabot_alerts": "disabled",
		},
	}]}
}

test_violate_when_all_configs_have_dependabot_alerts_not_set if {
	count(violation) > 0 with input as {"default_security_configs": [{
		"default_for_new_repos": "public",
		"configuration": {
			"name": "Baseline Security Profile",
			"dependabot_alerts": "not_set",
		},
	}]}
}

test_no_skip_when_default_configs_present if {
	not skip_reason with input as {"default_security_configs": [{
		"default_for_new_repos": "all",
		"configuration": {
			"name": "Baseline Security Profile",
			"dependabot_alerts": "enabled",
		},
	}]}
	not skip_reason with input as {"default_security_configs": [{
		"default_for_new_repos": "all",
		"configuration": {
			"name": "Baseline Security Profile",
			"dependabot_alerts": "disabled",
		},
	}]}
}
