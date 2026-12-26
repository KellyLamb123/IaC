package lab5.cluster_admin_test

import rego.v1
import data.lab5.cluster_admin

base_role := data.opensearch.roles.cluster_admin

changed_role(patch) := object.union(base_role, patch)

denied(role) if {
    not cluster_admin.allow
        with input as {"role": "cluster_admin"}
        with data.opensearch.roles.cluster_admin as role
}

test_accepts_live_definition if {
    cluster_admin.allow with input as {"role": "cluster_admin"}
}

test_rejects_index_read if {
    denied(changed_role({
        "index_permissions": [
            {
                "index_patterns": ["logs*"],
                "allowed_actions": ["read"],
            },
        ],
    }))
}

test_rejects_index_write if {
    denied(changed_role({
        "index_permissions": [
            {
                "index_patterns": ["logs"],
                "allowed_actions": ["write"],
            },
        ],
    }))
}

test_rejects_missing_monitor if {
    denied(changed_role({
        "cluster_permissions": [
            "cluster:admin/settings/update",
        ],
    }))
}

test_rejects_missing_settings_update if {
    denied(changed_role({
        "cluster_permissions": ["cluster_monitor"],
    }))
}

test_rejects_extra_cluster_permissions if {
    actions := array.concat(
        base_role.cluster_permissions,
        ["cluster_all"],
    )
    denied(changed_role({"cluster_permissions": actions}))
}

test_rejects_other_role if {
    not cluster_admin.allow with input as {"role": "logs_reader"}
}

test_rejects_missing_index_permissions if {
    role := object.remove(base_role, ["index_permissions"])
    denied(role)
}