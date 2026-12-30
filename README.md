# Policies for the GitHub settings plugin

## Add a policy

You need Go, git and [`opa`](https://www.openpolicyagent.org/docs/latest/#running-opa). Everything else is fetched for you.

1. Write `policies/my_policy.rego`, and tests for it in `policies/my_policy_test.rego`. `opa test policies` runs them. Give every
   violation an id: `violation[{"id": "mfa_not_enforced"}] if { ... }`.
2. `make scenarios POLICY=my_policy` writes three files into `scenarios/my_policy/`: `pass.yaml` and `fail.yaml`, on which the
   policy has to pass and to fail, and `unreadable.yaml`, in which the plugin cannot read the data.
3. Write what each `FILL_IN` in them asks for. The scenarios of the other policies are good examples.
4. `make check POLICY=my_policy` runs the policy on them, and says what to do when something is not as expected. `make check`
   runs all policies.
5. Open the pull request. CI runs the same check, and fails when a scenario is missing.

`opa test` uses inputs that somebody wrote by hand. `make check` takes them from
[plugin-github-settings](https://github.com/compliance-framework/plugin-github-settings): it runs the plugin with the real agent
against an emulator of the GitHub API, in the state that the scenario describes. So it finds a field with a wrong name.

You need a change in the plugin's repo only when your policy reads something that the plugin does not collect yet. To try both
together, use `make check PLUGIN=../plugin-github-settings`.

[The guide of the harness](https://github.com/compliance-framework/ccf-plugin-harness/blob/main/docs/policy-test.md) has more, such
as what to write when the data cannot be read.

### The version of the plugin

`scenarios/plugin.yaml` names the version of the plugin that the policies are checked with, a release or a full commit. To take a
new one, change it in a pull request of its own. CI then shows what that changes for the policies.

## Bundling

Policies are built into bundle to make distribution easier. 

You can easily build the policies by running 
```shell
make build
```

## Running policies locally

```shell
cat example-data/testorg-unremediated.json | opa eval -I -b policies -f pretty data.compliance_framework
```

## Writing policies.

Policies are written in the [Rego](https://www.openpolicyagent.org/docs/latest/policy-language/) language.

```rego
package compliance-framework.mfa_enabled

violation[] {
	input.organization.two_factor_requirement_enabled == false
}

title := "Two Factor Authentication is required at an organization level"
description := "Two factor authentication should be enabled and enforced for all users within the Github Organization to make it harder for malicious actors to gain access to the organizations settings and repositories & settings"
remarks := "More information from Github can be found here: https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-two-factor-authentication-for-your-organization/requiring-two-factor-authentication-in-your-organization"

controls := [
    {
        "class": "SAMA_CSF_1.0",
        "control-id": "3.3.5", 
        "statement-ids": [
            "4.e",
            "f.1.a",
        ]
    },
]
```

## Metadata

Plugins expect policies to contain a metadata section as comments, with a `# METADATA` line to indicate it. This metadata should be in a YAML format, and contain a title and description of the policy. Other configuration can be set also, like the schedule that a policy should run on, or the control that it is linked to.

Any other comments can be added as normal (before and after) with a line separator between them and the metadata.

Here is an example metadata:
```opa
# your custom comment

# METADATA
# title: <your-title>
# description: <your-description>
# custom:
#   controls:
#     - <control-id>
#   schedule: "<cron-string>"

# your custom comment
```