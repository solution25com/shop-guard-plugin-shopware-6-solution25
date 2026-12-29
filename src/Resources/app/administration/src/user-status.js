import template from './user-status.html.twig';

Shopware.Component.override('sw-users-permissions-user-listing', {
    template,
    inject: ['s25Guard25ApiService'],
    data() {
        return { s25Statuses: {} };
    },
    computed: {
        userColumns() {
            return [...this.$super('userColumns'), { property: 's25SecondFactor', label: this.$t('s25Guard25.users.column'), sortable: false }];
        },
    },
    methods: {
        async getList() {
            await this.$super('getList');
            this.s25Statuses = {};
            const ids = Array.from(this.user ?? []).map(user => user.id).slice(0, 100);
            if (!ids.length) return;
            try {
                const result = await this.s25Guard25ApiService.post('user-status', { ids });
                this.s25Statuses = Object.fromEntries(result.data.map(row => [row.user_id, Boolean(row.enabled)]));
            } catch {
                // Status column is informational; leave it empty on failure.
            }
        },
    },
});
