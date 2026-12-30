package compliance_framework.push_protection

risk_templates := [{
	"name": "Secret scanning push protection not enabled by default for new repositories",
	"title": "Secrets Can Be Pushed to New Repositories Without Being Blocked",
	"statement": "Without push protection, GitHub reports a committed secret only after it is in the repository's history, where everyone with read access can copy it. New repositories that do not get push protection by default leave that gap open until somebody turns it on by hand.",
	"likelihood_hint": "high",
	"impact_hint": "high",
	"violation_ids": ["push_protection_not_default"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-798",
		"title": "Use of Hard-coded Credentials",
		"url": "https://cwe.mitre.org/data/definitions/798.html",
	}],
	"remediation": {
		"title": "Enable push protection in the default security configuration for new repositories",
		"description": "Set secret scanning push protection to 'enabled' in the code security configuration that new repositories get by default.",
		"tasks": [
			{"title": "Navigate to Organization Settings > Security > Advanced Security > Configurations"},
			{"title": "Set 'Push protection' to enabled in the default configuration"},
			{"title": "Set the configuration as default for new repositories (public, private, or all)"},
		],
	},
}]

_default_security_configs := object.get(input, "default_security_configs", null)

# An empty list is an answer from GitHub (no default is set); anything that is not a list is missing data.
skip_reason := "Default security configuration data is unavailable (the plugin version may not collect it, or the token may lack permissions), cannot evaluate push protection for new repositories" if {
	not is_array(_default_security_configs)
}

_push_protection_enabled_for_all_new_repos if {
	some config in _default_security_configs
	config.default_for_new_repos == "all"
	config.configuration.secret_scanning_push_protection == "enabled"
}

_push_protection_enabled_for_all_new_repos if {
	some public_config in _default_security_configs
	public_config.default_for_new_repos == "public"
	public_config.configuration.secret_scanning_push_protection == "enabled"

	some private_config in _default_security_configs
	private_config.default_for_new_repos == "private_and_internal"
	private_config.configuration.secret_scanning_push_protection == "enabled"
}

_push_protection_config_summary := summary if {
	count(_default_security_configs) == 0
	summary := "No default security configuration is set for the organization."
}

_push_protection_config_summary := summary if {
	count(_default_security_configs) > 0
	entries := [sprintf("'%v' (default_for_new_repos: %v, secret_scanning_push_protection: %v)", [c.configuration.name, c.default_for_new_repos, c.configuration.secret_scanning_push_protection]) | some c in _default_security_configs]
	summary := sprintf("Default security configurations found: [%v]", [concat(", ", entries)])
}

violation[{"description": sprintf("Secret scanning push protection is not enabled for all new repositories. Expected: an 'all' default configuration with secret_scanning_push_protection = 'enabled', or enabled defaults for both public and private/internal repositories. Current state: %v", [_push_protection_config_summary]), "id": "push_protection_not_default"}] if {
	not skip_reason
	not _push_protection_enabled_for_all_new_repos
}

title := "Secret scanning push protection is enabled for new repositories in the organization"
description := "Checks that default code security configurations enable secret scanning push protection for all new repositories in the organization. This requires an 'all' default configuration with 'secret_scanning_push_protection' set to 'enabled', or enabled defaults for both public and private/internal repositories. Configurations are evaluated via GET /orgs/{org}/code-security/configurations/defaults. A configuration with 'secret_scanning_push_protection: not_set' or 'secret_scanning_push_protection: disabled' does not satisfy this requirement."
remarks := "Checked via GET /orgs/{org}/code-security/configurations/defaults. See https://docs.github.com/en/rest/code-security/configurations#get-default-code-security-configurations"
