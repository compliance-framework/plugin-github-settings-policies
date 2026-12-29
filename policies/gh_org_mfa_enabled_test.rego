package compliance_framework.mfa_enabled

test_mfa_enabled if {
	count(violation) == 0 with input as {"settings": {"two_factor_requirement_enabled": true}}
}

test_mfa_violate_if_disabled if {
	count(violation) > 0 with input as {"settings": {"two_factor_requirement_enabled": false}}
}

test_no_skip_when_two_factor_requirement_known if {
	not skip_reason with input as {"settings": {"two_factor_requirement_enabled": true}}
	not skip_reason with input as {"settings": {"two_factor_requirement_enabled": false}}
}

test_skip_when_two_factor_requirement_missing if {
	count(violation) == 0 with input as {"settings": {}}
	skip_reason == "Two-factor requirement data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate whether two-factor authentication is required" with input as {"settings": {}}
}

test_skip_when_two_factor_requirement_null if {
	count(violation) == 0 with input as {"settings": {"two_factor_requirement_enabled": null}}
	skip_reason == "Two-factor requirement data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate whether two-factor authentication is required" with input as {"settings": {"two_factor_requirement_enabled": null}}
}

test_skip_when_settings_missing if {
	count(violation) == 0 with input as {}
	skip_reason == "Two-factor requirement data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate whether two-factor authentication is required" with input as {}
}
