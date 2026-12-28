package compliance_framework.sso_enabled

risk_templates := [{
	# The agent derives the template's id from the name and the policy file path: renaming it creates a new
	# template, and duplicate risks, in setups where that path stays the same.
	"name": "SAML SSO not enforced for the organization",
	"title": "Absence of SAML SSO Prevents Centralized Identity Governance",
	"statement": "Without SAML Single Sign-On (SSO), organization members authenticate to GitHub using personal credentials that are independent of the organization's identity provider (IdP). This means that off-boarded employees may retain access after their IdP account is disabled, multi-factor authentication may be applied inconsistently, and access auditing is fragmented across GitHub and the IdP. Configuring an identity provider for the organization is the prerequisite for centralized access governance, consistent MFA, and reliable off-boarding.",
	"likelihood_hint": "high",
	"impact_hint": "high",
	"violation_ids": ["sso_not_enabled"],
	"threat_refs": [
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-287",
			"title": "Improper Authentication",
			"url": "https://cwe.mitre.org/data/definitions/287.html",
		},
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-306",
			"title": "Missing Authentication for Critical Function",
			"url": "https://cwe.mitre.org/data/definitions/306.html",
		},
		{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-522",
			"title": "Insufficiently Protected Credentials",
			"url": "https://cwe.mitre.org/data/definitions/522.html",
		},
	],
	"remediation": {
		"title": "Enable SAML SSO for the GitHub organization",
		"description": "Configure SAML Single Sign-On for the organization with the organization's identity provider. Then require it for all members, so that access is tied to the central IdP lifecycle, enabling reliable off-boarding and consistent MFA. This policy only verifies that SAML SSO is enabled; it does not verify that it is required for all members, so confirm that in the organization settings.",
		"tasks": [
			{"title": "Navigate to Organization Settings > Authentication security > SAML single sign-on"},
			{"title": "Configure your SAML IdP (e.g., Okta, Azure AD, Google Workspace) with the GitHub SSO endpoint"},
			{"title": "Enable SAML SSO and test authentication with a small group before requiring it"},
			{"title": "Enable 'Require SAML SSO authentication' for all members (recommended; not verified by this policy)"},
			{"title": "Communicate the SSO requirement and migration timeline to all organization members"},
			{"title": "Verify that IdP de-provisioning triggers GitHub access revocation"},
		],
	},
}]

skip_reason := "SSO configuration data is unavailable (token may lack permissions), cannot evaluate whether SAML SSO is enabled" if {
	input.sso == null
}

# Checks only that an identity provider is configured, not that members must use it.
# GitHub exposes SAML enforcement only through the enterprise account, to enterprise owners,
# and the plugin reads the organization.
_sso_enabled := object.get(input, ["sso", "enabled"], false)

violation[{"id": "sso_not_enabled"}] if {
	not skip_reason
	not _sso_enabled
}

title := "SAML SSO is enabled for the organization"
description := "The GitHub organization must have SAML Single Sign-On enabled, so that member access can be authenticated through the organization's centralized identity provider. Whether SSO is required for all members is not checked."
remarks := "More information: https://docs.github.com/en/organizations/managing-saml-single-sign-on-for-your-organization/about-identity-and-access-management-with-saml-single-sign-on"
