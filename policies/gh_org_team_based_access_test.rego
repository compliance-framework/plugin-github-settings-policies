package compliance_framework.team_based_access

test_teams_present if {
	count(violation) == 0 with input as {"teams": [
		{"name": "developers", "privacy": "closed"},
		{"name": "security", "privacy": "closed"},
	]}
}

test_no_teams if {
	count(violation) > 0 with input as {"teams": []}
}

test_empty_teams_list_is_judged_and_not_skipped if {
	{v.id | some v in object.keys(violation)} == {"no_teams_configured"} with input as {"teams": []}
	not skip_reason with input as {"teams": []}
}

test_skip_when_teams_missing if {
	count(violation) == 0 with input as {}
	skip_reason == "Team data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate whether the organization has teams" with input as {}
}

test_skip_when_teams_null if {
	count(violation) == 0 with input as {"teams": null}
	skip_reason == "Team data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate whether the organization has teams" with input as {"teams": null}
}

test_skip_when_teams_not_a_list if {
	count(violation) == 0 with input as {"teams": {}}
	skip_reason == "Team data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate whether the organization has teams" with input as {"teams": {}}
}
