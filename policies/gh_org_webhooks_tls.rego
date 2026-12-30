package compliance_framework.webhooks_tls

risk_templates := [{
	"name": "Organization webhook sends events without verified TLS",
	"title": "Organization Events Can Be Read or Altered in Transit",
	"statement": "An organization webhook sends repository, membership and security events to an outside address. Over plain HTTP, or with certificate verification turned off, anyone on the network path can read those events or answer in the receiver's place.",
	"likelihood_hint": "moderate",
	"impact_hint": "high",
	"violation_ids": ["webhook_without_verified_tls"],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-295",
			"title": "Improper Certificate Validation",
			"url": "https://cwe.mitre.org/data/definitions/295.html",
		},
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-319",
			"title": "Cleartext Transmission of Sensitive Information",
			"url": "https://cwe.mitre.org/data/definitions/319.html",
		},
	],
	"remediation": {
		"title": "Send every organization webhook over HTTPS with certificate verification",
		"description": "Give each active organization webhook an https address and turn SSL verification on.",
		"tasks": [
			{"title": "Navigate to Organization Settings > Webhooks"},
			{"title": "Change every http payload URL to https"},
			{"title": "Select 'Enable SSL verification' for each webhook"},
			{"title": "Delete webhooks that nobody uses"},
		],
	},
}]

_webhooks := object.get(input, "webhooks", null)

# An empty list is an answer from GitHub (the organization has no webhooks); anything that is not a list is missing data.
skip_reason := "Webhook data is unavailable (collection may be disabled, or the credential may lack permissions), cannot evaluate how webhooks are sent" if {
	not is_array(_webhooks)
}

# GitHub gives insecure_ssl as text: "0" verifies the certificate and "1" does not.
_verified(webhook) if {
	startswith(lower(webhook.url), "https://")
	webhook.insecure_ssl == "0"
}

violation[{"description": sprintf("Webhook %v to %v does not use HTTPS with certificate verification.", [webhook.id, webhook.url]), "id": "webhook_without_verified_tls"}] if {
	not skip_reason
	some webhook in _webhooks
	webhook.active == true
	not _verified(webhook)
}

title := "Organization webhooks use HTTPS and verify certificates"
description := "Every active webhook of the GitHub organization must send its events to an https address, with SSL verification on."
remarks := "Checked via GET /orgs/{org}/hooks. See https://docs.github.com/en/rest/orgs/webhooks#list-organization-webhooks"
