// Custom privileges checked server-side by the plugin's routes (_acl).
Shopware.Service('privileges').addPrivilegeMappingEntry({
    category: 'permissions',
    parent: 'settings',
    key: 's25_guard25',
    roles: {
        viewer: {
            // Security data only; user management needs Shopware's own "Users & permissions" role.
            privileges: ['s25_guard25:read'],
            dependencies: [],
        },
        editor: {
            privileges: ['s25_guard25:update'],
            dependencies: ['s25_guard25.viewer'],
        },
    },
});
