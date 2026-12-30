package compliance_framework.public_gists

risk_templates := [{
	"name": "Public gists",
	"title": "The organization shares gists with everybody",
	"statement": "A public gist can hold code or credentials that nobody reviewed.",
	"likelihood_hint": "moderate",
	"impact_hint": "moderate",
	"violation_ids": ["public_gists_exist"],
}]

_public_gists := object.get(input, ["settings", "public_gists"], null)

violation[{"id": "public_gists_exist"}] if {
	is_number(_public_gists)
	_public_gists > 0
}

title := "The organization has no public gists"
description := "Gists are not reviewed, and a public one is open to everybody."
