package compliance_framework.sso_enabled

# This is the shape the plugin sends: it has no field for enforcement.
test_sso_enabled if {
	count(violation) == 0 with input as {"sso": {
		"enabled": true,
		"sso_url": "https://sso.example.com/saml/github",
		"idp_issuer": "https://sso.example.com",
	}}
}

test_sso_disabled if {
	object.keys(violation) == {{"id": "sso_not_enabled"}} with input as {"sso": {
		"enabled": false,
		"sso_url": "",
		"idp_issuer": "",
	}}
}

test_sso_enabled_absent if {
	object.keys(violation) == {{"id": "sso_not_enabled"}} with input as {"sso": {
		"sso_url": "https://sso.example.com/saml/github",
		"idp_issuer": "https://sso.example.com",
	}}
}

test_sso_missing if {
	object.keys(violation) == {{"id": "sso_not_enabled"}} with input as {}
}

test_sso_null_with_skip_reason if {
	skip_reason == "SSO configuration data is unavailable (token may lack permissions), cannot evaluate whether SAML SSO is enabled" with input as {"sso": null}
	count(violation) == 0 with input as {"sso": null}
}
