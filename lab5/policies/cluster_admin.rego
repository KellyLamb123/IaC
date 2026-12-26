package lab5.cluster_admin

import rego.v1

default allow := false

allow if {
    input.role == "cluster_admin"

    role := data.opensearch.roles[input.role]
    valid_role(role)
}

valid_role(role) if {
    is_object(role)

    # Обязательны просмотр состояния и настройка кластера.
    is_array(role.cluster_permissions)
    "cluster_monitor" in role.cluster_permissions
    "cluster:admin/settings/update" in role.cluster_permissions

    # Другие кластерные разрешения не допускаются.
    every action in role.cluster_permissions {
        action in {
            "cluster_monitor",
            "cluster:admin/settings/update",
        }
    }

    # Доступ к индексам и tenants отсутствует.
    role.index_permissions == []
    role.tenant_permissions == []
}