package compliance_framework.webhooks_tls

_webhook(changes) := object.union({"id": 1, "url": "https://hooks.example.com", "active": true, "insecure_ssl": false}, changes)

test_pass_when_every_webhook_verifies if {
	count(violation) == 0 with input as {"webhooks": [_webhook({}), _webhook({"id": 2})]}
}

test_pass_without_webhooks if {
	count(violation) == 0 with input as {"webhooks": []}
	not skip_reason with input as {"webhooks": []}
}

test_pass_when_the_insecure_webhook_is_inactive if {
	count(violation) == 0 with input as {"webhooks": [_webhook({"active": false, "insecure_ssl": true})]}
}

test_violate_when_verification_is_off if {
	found := violation with input as {"webhooks": [_webhook({}), _webhook({"id": 2, "insecure_ssl": true})]}
	{v.id | some v, _ in found} == {"webhook_without_verified_tls"}
}

test_violate_over_http if {
	count(violation) == 1 with input as {"webhooks": [_webhook({"url": "http://hooks.example.com"})]}
}

test_skip_when_webhooks_are_missing if {
	count(violation) == 0 with input as {}
	skip_reason with input as {}
}

test_skip_when_webhooks_are_null if {
	count(violation) == 0 with input as {"webhooks": null}
	skip_reason with input as {"webhooks": null}
}
