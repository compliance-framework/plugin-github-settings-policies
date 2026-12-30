package compliance_framework.owner_count

test_owner_count_compliant if {
	count(violation) == 0 with input as {"members": [
		{"login": "admin1"},
		{"login": "admin2"},
		{"login": "admin3"},
	]}
}

test_owner_count_at_limit if {
	count(violation) == 0 with input as {"members": [
		{"login": "admin1"},
		{"login": "admin2"},
		{"login": "admin3"},
		{"login": "admin4"},
		{"login": "admin5"},
	]}
}

test_owner_count_exceeded if {
	object.keys(violation) == {{"id": "too_many_owners"}} with input as {"members": [
		{"login": "admin1"},
		{"login": "admin2"},
		{"login": "admin3"},
		{"login": "admin4"},
		{"login": "admin5"},
		{"login": "admin6"},
	]}
}

test_owner_count_missing_members if {
	count(violation) == 0 with input as {}
	skip_reason with input as {}
}

test_owner_count_null_members if {
	count(violation) == 0 with input as {"members": null}
	skip_reason with input as {"members": null}
}

test_owner_count_empty_members if {
	count(violation) == 0 with input as {"members": []}
	skip_reason with input as {"members": []}
}

# The plugin never sends `owners`; reading it made this check wrong for every organization.
test_owner_count_ignores_owners_key if {
	count(violation) == 0 with input as {"owners": [{"login": "admin1"}]}
	skip_reason with input as {"owners": [{"login": "admin1"}]}
}

test_owner_count_does_not_skip if {
	not skip_reason with input as {"members": [{"login": "admin1"}]}
}
