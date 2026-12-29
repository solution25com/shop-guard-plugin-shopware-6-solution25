// Reminds users who are still inside the enrollment grace period.
Shopware.Component.override('sw-admin', {
    created() {
        window.setTimeout(() => this.s25RemindEnrollment(), 1500);
    },
    methods: {
        async s25RemindEnrollment() {
            const loginService = Shopware.Service('loginService');
            if (!loginService.isLoggedIn() || sessionStorage.getItem('s25Guard25ReminderShown')) return;
            try {
                const status = await Shopware.Service('s25Guard25ApiService').get('2fa/status');
                if (status.enrolled || !status.required || !status.graceDeadline) return;
                sessionStorage.setItem('s25Guard25ReminderShown', '1');
                Shopware.Store.get('notification').createNotification({
                    variant: 'warning',
                    title: this.$t('s25Guard25.reminder.title'),
                    message: this.$t('s25Guard25.reminder.message', { deadline: new Date(`${status.graceDeadline.replace(' ', 'T')}Z`).toLocaleString() }),
                    autoClose: false,
                    actions: [{ label: this.$t('s25Guard25.reminder.action'), route: { name: 'sw.profile.index.s25TwoFactor' } }],
                });
            } catch {
                // Status is advisory; the server enforces the deadline.
            }
        },
    },
});
