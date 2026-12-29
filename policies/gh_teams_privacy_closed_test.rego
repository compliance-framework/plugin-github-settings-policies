package compliance_framework.teams_privacy_closed

test_teams_privacy_closed if {
	count(violation) == 0 with input as {"teams": [
		{
			"name": "team1",
			"privacy": "closed",
		},
		{
			"name": "team2",
			"privacy": "closed",
		},
	]}
}

test_teams_privacy_open if {
	count(violation) > 0 with input as {"teams": [
		{
			"name": "team1",
			"privacy": "open",
		},
		{
			"name": "team2",
			"privacy": "closed",
		},
	]}
}

test_empty_teams_list_is_judged_and_not_skipped if {
	count(violation) == 0 with input as {"teams": []}
	not skip_reason with input as {"teams": []}
}

test_skip_when_teams_missing if {
	count(violation) == 0 with input as {}
	skip_reason == "Team data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate team visibility" with input as {}
}

test_skip_when_teams_null if {
	count(violation) == 0 with input as {"teams": null}
	skip_reason == "Team data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate team visibility" with input as {"teams": null}
}

test_skip_when_teams_not_a_list if {
	count(violation) == 0 with input as {"teams": {}}
	skip_reason == "Team data is unavailable (the plugin could not read it, or the token may lack permissions), cannot evaluate team visibility" with input as {"teams": {}}
}
