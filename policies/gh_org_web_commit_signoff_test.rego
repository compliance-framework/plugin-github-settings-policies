package compliance_framework.web_commit_signoff

test_web_commit_signoff_required if {
	count(violation) == 0 with input as {"settings": {"web_commit_signoff_required": true}}
}

test_web_commit_signoff_not_required if {
	count(violation) > 0 with input as {"settings": {"web_commit_signoff_required": false}}
}

test_web_commit_signoff_missing if {
	count(violation) == 0 with input as {}
	skip_reason with input as {}
}

test_web_commit_signoff_null if {
	count(violation) == 0 with input as {"settings": {"web_commit_signoff_required": null}}
	skip_reason with input as {"settings": {"web_commit_signoff_required": null}}
}

test_web_commit_signoff_does_not_skip if {
	not skip_reason with input as {"settings": {"web_commit_signoff_required": false}}
}
