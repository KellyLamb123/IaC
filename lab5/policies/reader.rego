package lab5.reader

import rego.v1

default allow := false

allow if {
    input.role == "logs_reader"

    role := data.opensearch.roles[input.role]
    valid_role(role)
}

valid_role(role) if {
    is_object(role)

    # Кластерные разрешения отсутствуют.
    role.cluster_permissions == []

    # Доступ к tenants не предоставляется.
    role.tenant_permissions == []

    # Единственный блок доступа — индексы logs*.
    is_array(role.index_permissions)
    count(role.index_permissions) == 1

    permission := role.index_permissions[0]
    is_object(permission)
    permission.index_patterns == ["logs*"]

    # Разрешена только группа действий чтения.
    permission.allowed_actions == ["read"]
}