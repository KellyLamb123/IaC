package lab5.writer

import rego.v1

default allow := false

allow if {
    input.role == "logs_writer"

    is_array(data.opensearch.data_streams)
    "logs" in data.opensearch.data_streams

    role := data.opensearch.roles[input.role]
    valid_role(role)
}

valid_role(role) if {
    is_object(role)

    # На уровне кластера допускается только обработка bulk-записи.
    is_array(role.cluster_permissions)

    every action in role.cluster_permissions {
        action == "indices:data/write/bulk*"
    }

    # Доступ к tenants не предоставляется.
    is_array(role.tenant_permissions)
    count(role.tenant_permissions) == 0

    # Единственный объект доступа — logs.
    is_array(role.index_permissions)
    count(role.index_permissions) == 1

    permission := role.index_permissions[0]
    is_object(permission)
    permission.index_patterns == ["logs"]

    # Запись документов обязательна.
    is_array(permission.allowed_actions)
    "indices:data/write/index" in permission.allowed_actions

    # Чтение и административные действия отсутствуют.
    every action in permission.allowed_actions {
        action in {
            "indices:data/write/index",
            "indices:data/write/bulk*",
        }
    }
}