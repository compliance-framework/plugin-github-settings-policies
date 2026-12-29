package compliance_framework.teams_security_found

test_security_in_team_name if {
	count(violation) == 0 with input as {"teams": [{"name": "security-ops", "description": "Operations"}]}
	not skip_reason with input as {"teams": [{"name": "security-ops", "description": "Operations"}]}
}

test_security_in_team_description if {
	count(violation) == 0 with input as {"teams": [{"name": "blue-team", "description": "Handles security incidents"}]}
	not skip_reason with input as {"teams": [{"name": "blue-team", "description": "Handles security incidents"}]}
}

test_security_in_upper_case_name if {
	count(violation) == 0 with input as {"teams": [{"name": "SECURITY", "description": "Operations"}]}
	not skip_reason with input as {"teams": [{"name": "SECURITY", "description": "Operations"}]}
}

test_security_in_upper_case_description if {
	count(violation) == 0 with input as {"teams": [{"name": "blue-team", "description": "SECURITY incidents"}]}
	not skip_reason with input as {"teams": [{"name": "blue-team", "description": "SECURITY incidents"}]}
}

test_violate_when_no_team_matches if {
	{v.id | some v in object.keys(violation)} == {"no_security_team"} with input as {"teams": [{"name": "developers", "description": "Application development"}]}
}

test_empty_teams_list_is_judged_and_not_skipped if {
	{v.id | some v in object.keys(violation)} == {"no_security_team"} with input as {"teams": []}
	not skip_reason with input as {"teams": []}
}

test_skip_when_teams_missing if {
	count(violation) == 0 with input as {}
	skip_reason == "Team data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate whether a security team exists" with input as {}
}

test_skip_when_teams_null if {
	count(violation) == 0 with input as {"teams": null}
	skip_reason == "Team data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate whether a security team exists" with input as {"teams": null}
}

test_skip_when_teams_not_a_list if {
	count(violation) == 0 with input as {"teams": {}}
	skip_reason == "Team data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate whether a security team exists" with input as {"teams": {}}
}
