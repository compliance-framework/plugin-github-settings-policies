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
	object.keys(violation) == {{"id": "owners_missing"}} with input as {}
}

test_owner_count_null_members if {
	object.keys(violation) == {{"id": "owners_missing"}} with input as {"members": null}
}

test_owner_count_empty_members if {
	object.keys(violation) == {{"id": "owners_missing"}} with input as {"members": []}
}

# The plugin never sends `owners`; reading it made this check fail for every organization.
test_owner_count_ignores_owners_key if {
	object.keys(violation) == {{"id": "owners_missing"}} with input as {"owners": [{"login": "admin1"}]}
}
