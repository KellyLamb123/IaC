package lab5.writer_test

import rego.v1
import data.lab5.writer

base_role := data.opensearch.roles.logs_writer

changed_role(patch) := object.union(base_role, patch)

changed_permission(patch) := changed_role({
    "index_permissions": [
        object.union(base_role.index_permissions[0], patch),
    ],
})

denied(role) if {
    not writer.allow
        with input as {"role": "logs_writer"}
        with data.opensearch.roles.logs_writer as role
}

test_accepts_live_definition if {
    writer.allow with input as {"role": "logs_writer"}
}

test_rejects_read_access if {
    actions := array.concat(
        base_role.index_permissions[0].allowed_actions,
        ["read"],
    )
    denied(changed_permission({"allowed_actions": actions}))
}

test_rejects_cluster_management if {
    actions := array.concat(
        base_role.cluster_permissions,
        ["cluster_monitor"],
    )
    denied(changed_role({"cluster_permissions": actions}))
}

test_rejects_wildcard_target if {
    denied(changed_permission({"index_patterns": ["logs*"]}))
}

test_rejects_additional_index if {
    permissions := array.concat(base_role.index_permissions, [
        {
            "index_patterns": ["metrics"],
            "allowed_actions": ["indices:data/write/index"],
        },
    ])
    denied(changed_role({"index_permissions": permissions}))
}

test_rejects_missing_document_write if {
    denied(changed_permission({
        "allowed_actions": ["indices:data/write/bulk*"],
    }))
}

test_rejects_missing_logs_stream if {
    not writer.allow
        with input as {"role": "logs_writer"}
        with data.opensearch.data_streams as []
}

test_rejects_other_role if {
    not writer.allow with input as {"role": "logs_reader"}
}