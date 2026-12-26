package lab5.reader_test

import rego.v1
import data.lab5.reader

base_role := data.opensearch.roles.logs_reader

changed_role(patch) := object.union(base_role, patch)

changed_permission(patch) := changed_role({
    "index_permissions": [
        object.union(base_role.index_permissions[0], patch),
    ],
})

denied(role) if {
    not reader.allow
        with input as {"role": "logs_reader"}
        with data.opensearch.roles.logs_reader as role
}

test_accepts_live_definition if {
    reader.allow with input as {"role": "logs_reader"}
}

test_rejects_write_access if {
    actions := array.concat(
        base_role.index_permissions[0].allowed_actions,
        ["write"],
    )
    denied(changed_permission({"allowed_actions": actions}))
}

test_rejects_cluster_permissions if {
    denied(changed_role({
        "cluster_permissions": ["cluster_monitor"],
    }))
}

test_rejects_all_indices if {
    denied(changed_permission({"index_patterns": ["*"]}))
}

test_rejects_additional_index if {
    permissions := array.concat(base_role.index_permissions, [
        {
            "index_patterns": ["metrics"],
            "allowed_actions": ["read"],
        },
    ])
    denied(changed_role({"index_permissions": permissions}))
}

test_rejects_empty_actions if {
    denied(changed_permission({"allowed_actions": []}))
}

test_rejects_other_role if {
    not reader.allow with input as {"role": "logs_writer"}
}

test_rejects_missing_index_permissions if {
    role := object.remove(base_role, ["index_permissions"])
    denied(role)
}