package compliance_framework.public_gists

test_none if {
	count(violation) == 0 with input as {"settings": {"public_gist": 0}}
}

test_some if {
	count(violation) == 1 with input as {"settings": {"public_gist": 2}}
}
