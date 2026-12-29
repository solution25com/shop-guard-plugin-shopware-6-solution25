// Storefront protection (merged from guard25): IP bans after failed customer logins (login pages only), bans from the
// attack-probe firewall and manual bans (whole shop), and the recent failed customer logins. Administration logins keep
// their own lockout (Authentication page).
Shopware.Component.register('s25-guard25-storefront', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    data() {
        return { bans: [], failures: [], clientIp: null, filter: 'active', busy: false, showBan: false, form: { ip: '', hours: null, note: '' }, unbanTarget: null };
    },
    computed: {
        canManage() { return this.acl.can('s25_guard25:update'); },
        active() { return this.bans.filter(b => b.active); },
        counts() {
            const since = Date.now() - 86400000;
            return {
                active: this.active.length,
                site: this.active.filter(b => b.scope === 'site').length,
                login: this.active.filter(b => b.scope === 'login').length,
                failures: this.failures.filter(f => new Date(`${String(f.createdAt).replace(' ', 'T')}Z`).getTime() > since).length,
            };
        },
        shown() {
            if (this.filter === 'active') return this.active;
            if (this.filter === 'probe') return this.bans.filter(b => b.reason === 'probe');
            return this.bans;
        },
    },
    created() { this.load(); },
    methods: {
        async load() {
            try {
                const data = await this.s25Api('firewall');
                this.bans = data.bans;
                this.failures = data.failures;
                this.clientIp = data.clientIp;
            } catch (e) { this.s25Fail(e); }
        },
        openBan(ip = '') { this.form = { ip, hours: null, note: '' }; this.showBan = true; },
        async ban() {
            this.busy = true;
            try {
                await this.s25Api('firewall/ban', { ip: this.form.ip.trim(), hours: this.form.hours || null, note: this.form.note });
                this.createNotificationSuccess({ message: this.$t('s25Guard25.ui.storefront.banned', { ip: this.form.ip.trim() }) });
                this.showBan = false;
                await this.load();
            } catch (e) {
                this.createNotificationError({ message: e?.response?.data?.errors?.[0]?.detail || this.$t('s25Guard25.errors.generic') });
            } finally { this.busy = false; }
        },
        async unban() {
            const ip = this.unbanTarget;
            this.busy = true;
            try {
                await this.s25Api('firewall/unban', { ip });
                this.createNotificationSuccess({ message: this.$t('s25Guard25.ui.storefront.unbanned', { ip }) });
                await this.load();
            } catch (e) { this.s25Fail(e); } finally { this.busy = false; this.unbanTarget = null; }
        },
    },
    template: `
<s25-guard25-layout>
    <template #actions>
        <mt-button v-if="canManage" variant="primary" @click="openBan()">{{ $t('s25Guard25.ui.storefront.banIp') }}</mt-button>
    </template>
    <div class="s25-page-head">
        <div class="s25-page-head__text">
            <s25-guard25-brand />
            <h2>{{ $t('s25Guard25.tabs.storefront') }}</h2>
            <p>{{ $t('s25Guard25.ui.storefront.subtitle') }}</p>
        </div>
    </div>

    <section class="s25-metrics" :aria-label="$t('s25Guard25.tabs.storefront')">
        <div :class="'s25-metric' + (counts.active ? ' s25-metric--critical' : '')"><span class="s25-metric__label"><span class="s25-dot s25-dot--critical" aria-hidden="true"></span>{{ $t('s25Guard25.ui.storefront.activeBans') }}</span><span class="s25-metric__value">{{ counts.active }}</span></div>
        <div class="s25-metric"><span class="s25-metric__label">{{ $t('s25Guard25.ui.storefront.scope.site') }}</span><span class="s25-metric__value">{{ counts.site }}</span></div>
        <div class="s25-metric"><span class="s25-metric__label">{{ $t('s25Guard25.ui.storefront.scope.login') }}</span><span class="s25-metric__value">{{ counts.login }}</span></div>
        <div class="s25-metric"><span class="s25-metric__label">{{ $t('s25Guard25.ui.storefront.failures24h') }}</span><span class="s25-metric__value">{{ counts.failures }}</span></div>
    </section>

    <section class="s25-panel" aria-labelledby="s25-bans-title">
        <div class="s25-panel__head">
            <h3 id="s25-bans-title" class="s25-panel__title">{{ $t('s25Guard25.ui.storefront.bans') }} <small>· {{ shown.length }}</small></h3>
            <div class="s25-segmented s25-segmented--sm" role="group" :aria-label="$t('s25Guard25.ui.storefront.bans')">
                <button v-for="f in ['active', 'probe', 'all']" :key="f" type="button" :aria-pressed="filter === f ? 'true' : 'false'" @click="filter = f">{{ $t('s25Guard25.ui.storefront.filter.' + f) }}</button>
            </div>
        </div>
        <p v-if="!shown.length" class="s25-empty">{{ $t('s25Guard25.ui.storefront.noBans') }}</p>
        <div v-else class="s25-table-wrap">
            <table class="s25-table">
                <thead><tr>
                    <th>{{ $t('s25Guard25.ui.storefront.col.ip') }}</th><th>{{ $t('s25Guard25.ui.storefront.col.status') }}</th><th>{{ $t('s25Guard25.ui.storefront.col.blocks') }}</th>
                    <th>{{ $t('s25Guard25.ui.storefront.col.reason') }}</th><th>{{ $t('s25Guard25.ui.storefront.col.count') }}</th><th>{{ $t('s25Guard25.ui.storefront.col.until') }}</th>
                    <th>{{ $t('s25Guard25.ui.storefront.col.note') }}</th><th v-if="canManage"><span class="s25-sr">{{ $t('s25Guard25.ui.storefront.unban') }}</span></th>
                </tr></thead>
                <tbody><tr v-for="b in shown" :key="b.id">
                    <td class="s25-mono">{{ b.ip }}</td>
                    <td><span :class="'s25-pill s25-pill--' + (b.active ? 'critical' : 'neutral')">{{ $t(b.active ? 's25Guard25.ui.storefront.blocked' : 's25Guard25.ui.storefront.expired') }}</span></td>
                    <td>{{ $t('s25Guard25.ui.storefront.scope.' + b.scope) }}</td>
                    <td>{{ $t('s25Guard25.ui.storefront.reason.' + b.reason) }}</td>
                    <td>{{ b.lockoutCount }}</td>
                    <td class="s25-nowrap">{{ b.expiresAt ? s25Date(b.expiresAt) : $t('s25Guard25.ui.storefront.permanent') }}<span class="s25-sub">{{ $t('s25Guard25.ui.storefront.since', { date: s25Date(b.lastLockoutAt) }) }}</span></td>
                    <td class="s25-wrap">{{ b.note || '—' }}</td>
                    <td v-if="canManage" class="s25-actions"><mt-button size="small" variant="secondary" :disabled="busy" @click="unbanTarget = b.ip">{{ $t('s25Guard25.ui.storefront.unban') }}</mt-button></td>
                </tr></tbody>
            </table>
        </div>
    </section>

    <section class="s25-panel" aria-labelledby="s25-failures-title">
        <div class="s25-panel__head"><h3 id="s25-failures-title" class="s25-panel__title">{{ $t('s25Guard25.ui.storefront.failures') }} <small>· {{ failures.length }}</small></h3></div>
        <p v-if="!failures.length" class="s25-empty">{{ $t('s25Guard25.ui.storefront.noFailures') }}</p>
        <div v-else class="s25-table-wrap">
            <table class="s25-table">
                <thead><tr><th>{{ $t('s25Guard25.ui.storefront.col.time') }}</th><th>{{ $t('s25Guard25.ui.storefront.col.ip') }}</th><th>{{ $t('s25Guard25.ui.storefront.col.identifier') }}</th><th v-if="canManage"><span class="s25-sr">{{ $t('s25Guard25.ui.storefront.banIp') }}</span></th></tr></thead>
                <tbody><tr v-for="(f, i) in failures" :key="i">
                    <td class="s25-nowrap">{{ s25Date(f.createdAt) }}</td>
                    <td class="s25-mono">{{ f.ip }}</td>
                    <td class="s25-wrap">{{ f.identifier || '—' }}</td>
                    <td v-if="canManage" class="s25-actions"><mt-button v-if="!f.ip.endsWith('/64')" size="small" variant="secondary" @click="openBan(f.ip)">{{ $t('s25Guard25.ui.storefront.banIp') }}</mt-button></td>
                </tr></tbody>
            </table>
        </div>
    </section>

    <sw-modal v-if="showBan" :title="$t('s25Guard25.ui.storefront.banIp')" variant="small" @modal-close="showBan = false">
        <p class="s25-muted">{{ $t('s25Guard25.ui.storefront.banHelp') }}</p>
        <mt-text-field v-model="form.ip" :label="$t('s25Guard25.ui.storefront.col.ip')" placeholder="203.0.113.10" required />
        <mt-number-field v-model="form.hours" number-type="int" :min="1" :label="$t('s25Guard25.ui.storefront.hours')" :help-text="$t('s25Guard25.ui.storefront.hoursHelp')" />
        <mt-text-field v-model="form.note" :label="$t('s25Guard25.ui.storefront.col.note')" />
        <p v-if="clientIp" class="s25-muted">{{ $t('s25Guard25.ui.storefront.yourIp', { ip: clientIp }) }}</p>
        <template #modal-footer>
            <mt-button size="small" variant="secondary" @click="showBan = false">{{ $t('global.default.cancel') }}</mt-button>
            <mt-button size="small" variant="primary" :disabled="!form.ip.trim() || busy" @click="ban">{{ $t('s25Guard25.ui.storefront.banIp') }}</mt-button>
        </template>
    </sw-modal>

    <sw-modal v-if="unbanTarget" :title="$t('s25Guard25.ui.storefront.unban')" variant="small" @modal-close="unbanTarget = null">
        <p>{{ $t('s25Guard25.ui.storefront.unbanConfirm', { ip: unbanTarget }) }}</p>
        <template #modal-footer>
            <mt-button size="small" variant="secondary" @click="unbanTarget = null">{{ $t('global.default.cancel') }}</mt-button>
            <mt-button size="small" variant="primary" :disabled="busy" @click="unban">{{ $t('s25Guard25.ui.storefront.unban') }}</mt-button>
        </template>
    </sw-modal>
</s25-guard25-layout>`,
});
