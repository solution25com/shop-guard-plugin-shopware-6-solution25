// Shared helpers for the Administration security pages.
Shopware.Mixin.register('s25-guard25', {
    inject: ['s25Guard25ApiService', 'acl', 'loginService'],
    mixins: [Shopware.Mixin.getByName('notification')],
    methods: {
        s25Api(path, data = null, params = {}) {
            return data === null
                ? this.s25Guard25ApiService.get(path, params)
                : this.s25Guard25ApiService.post(path, data);
        },
        s25Fail(error) {
            const reason = error?.response?.data?.error;
            if (['license_inactive', 'feature_not_in_plan'].includes(reason)) return;
            const known = ['reauthentication_required', 'policy_requires_two_factor', 'encryption_key_missing', 'insufficient_privileges',
                'temporarily_unavailable', 'invalid_or_expired_enrollment', 'invalid_code'];
            this.createNotificationError({
                message: this.$t(known.includes(reason) ? `s25Guard25.errors.${reason}` : 's25Guard25.errors.generic'),
            });
        },
        s25Date(value) {
            if (!value) return '—';
            const text = String(value).replace(' ', 'T');
            const date = new Date(/(Z|[+-]\d\d:?\d\d)$/i.test(text) ? text : `${text}Z`);
            return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
        },
        s25Context(context) {
            return Object.entries(context || {}).map(([key, value]) => `${key}: ${value}`).join(' · ');
        },
        async s25Copy(text) {
            try {
                await navigator.clipboard.writeText(text);
                this.createNotificationSuccess({ message: this.$t('s25Guard25.copied') });
            } catch {
                // Clipboard unavailable (insecure context): show the text so it can be copied manually.
                this.createNotificationInfo({ message: text });
            }
        },
        s25LockErrorCode(error) {
            return error?.response?.data?.errors?.[0]?.code || null;
        },
        // Readable title for a technical event name; unknown names fall back to a humanised form of the name.
        s25EventTitle(name) {
            const key = `s25Guard25.ui.eventNames.${name}`;
            if (name && this.$te(key)) return this.$t(key);
            const text = String(name || '').replace(/[._]+/g, ' ').trim();
            return text.charAt(0).toUpperCase() + text.slice(1);
        },
        s25Severity(event) {
            const value = String(event?.context?.severity || '').toLowerCase();
            return ['critical', 'high', 'medium', 'low', 'info'].includes(value) ? value : null;
        },
        s25Tone(value) {
            return {
                pass: 'pass', secure: 'pass', active: 'pass', sent: 'pass', unchanged: 'pass', protected: 'pass', enabled: 'pass',
                warning: 'warning', medium: 'warning', suppressed: 'warning', no_baseline: 'warning', inactive: 'warning', grace: 'warning',
                critical: 'critical', high: 'critical', failed: 'critical', changed: 'critical', missing: 'critical',
                info: 'info',
            }[value] || 'neutral';
        },
        // Who triggered an event: the actor/username plus the address, from the stored context.
        s25EventWho(event) {
            const c = event?.context || {};
            const cli = String(c.source || '').toUpperCase() === 'CLI' || String(c.actor || '').startsWith('CLI');
            const ip = c.client_ip || c.ip || '';
            const person = c.username || c.actor || c.user || c.target || '';
            const primary = cli ? this.$t('s25Guard25.ui.events.serverCommand') : (person || ip || '—');
            const secondary = cli ? String(c.actor || '').replace(/^CLI\s*\((.*)\)$/, '$1') : (person ? ip : '');
            return { primary, secondary };
        },
        s25ContextRows(context) {
            return Object.entries(context || {}).filter(([, v]) => v !== null && v !== '').map(([key, value]) => ({
                key, label: key.replace(/_/g, ' ').replace(/^./, ch => ch.toUpperCase()),
                value: typeof value === 'object' ? JSON.stringify(value) : String(value),
            }));
        },
        s25Duration(seconds) {
            if (seconds === null || seconds === undefined) return '—';
            const h = Math.floor(seconds / 3600);
            const m = Math.floor((seconds % 3600) / 60);
            const s = seconds % 60;
            return `${h ? `${h}h ` : ''}${m}m ${String(s).padStart(2, '0')}s`;
        },
        s25StatusVariant(status) {
            return { pass: 'positive', secure: 'positive', warning: 'attention', critical: 'critical', unknown: 'neutral' }[status] || 'neutral';
        },
    },
});
