const { Criteria } = Shopware.Data;

Shopware.Component.register('s25-guard25-authentication', {
    inject: ['repositoryFactory'],
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    data() {
        return { myCode: '', users: [], userStatuses: {}, userSearch: '', locks: [], busy: false, resetTarget: null, sessionsTarget: null, endAllTarget: null, allowlist: null };
    },
    computed: {
        canReset() { return this.acl.can('user:update'); },
        canSeeSessions() { return this.acl.can('user:read') && this.acl.can('s25_guard25:read'); },
        currentUserId() { return Shopware.Store.get('session').currentUser?.id; },
        userState() {
            return (user) => {
                const row = this.userStatuses[user.id];
                if (row?.enabled) return 'enabled';
                return row?.grace_deadline ? 'grace' : 'missing';
            };
        },
        summary() {
            const counts = { enabled: 0, grace: 0, missing: 0 };
            this.users.forEach((user) => { counts[this.userState(user)] += 1; });
            return counts;
        },
    },
    created() {
        if (this.acl.can('user:read')) this.loadUsers();
        if (this.acl.can('s25_guard25:read')) {
            this.loadLocks();
            this.loadAllowlist();
        }
    },
    methods: {
        async loadUsers() {
            const criteria = new Criteria(1, 100);
            criteria.addSorting(Criteria.sort('username'));
            if (this.userSearch) criteria.setTerm(this.userSearch);
            try {
                this.users = Array.from(await this.repositoryFactory.create('user').search(criteria));
                const ids = this.users.map(user => user.id);
                const result = ids.length ? await this.s25Api('user-status', { ids }) : { data: [] };
                this.userStatuses = Object.fromEntries(result.data.map(row => [row.user_id, row]));
            } catch (e) { this.s25Fail(e); }
        },
        async loadLocks() {
            try { this.locks = (await this.s25Api('locks')).data; } catch (e) { this.s25Fail(e); }
        },
        resetUser(user) {
            if (!this.myCode) {
                this.createNotificationInfo({ message: this.$t('s25Guard25.users.codeHint') });
                return;
            }
            this.resetTarget = user;
        },
        async confirmReset() {
            const user = this.resetTarget;
            this.busy = true;
            try {
                await this.s25Api(`2fa/reset/${user.id}`, { code: this.myCode });
                this.createNotificationSuccess({ message: this.$t('s25Guard25.users.resetDone', { username: user.username }) });
                await this.loadUsers();
            } catch (e) { this.s25Fail(e); } finally { this.busy = false; this.resetTarget = null; }
        },
        async loadAllowlist() {
            try { this.allowlist = await this.s25Api('admin-allowlist'); } catch (e) { this.s25Fail(e); }
        },
        async confirmEndAll() {
            const user = this.endAllTarget;
            this.busy = true;
            try {
                const result = await this.s25Api(`sessions/user/${user.id}/end`, {});
                this.createNotificationSuccess({ message: this.$tc('s25Guard25.ui.sessions.endedCount', result.ended, { count: result.ended }) });
            } catch (e) { this.s25Fail(e); } finally { this.busy = false; this.endAllTarget = null; }
        },
        async removeLock(ip) {
            this.busy = true;
            try { await this.s25Api('lock/remove', { ip }); await this.loadLocks(); } catch (e) { this.s25Fail(e); } finally { this.busy = false; }
        },
    },
    template: `
<s25-guard25-layout>
    <div class="s25-page-head">
        <div class="s25-page-head__text">
            <s25-guard25-brand />
            <h2>{{ $t('s25Guard25.tabs.authentication') }}</h2>
            <p>{{ $t('s25Guard25.ui.auth.subtitle') }}</p>
        </div>
    </div>

    <div class="s25-row-split">
        <div style="flex: 3 1 420px; min-width: 0;">
            <s25-guard25-my-two-factor @code="myCode = $event" />
            <p v-if="canReset" class="s25-muted" style="margin: 8px 4px 0;">{{ $t('s25Guard25.ui.auth.codeUse') }}</p>
            <s25-guard25-sessions style="margin-top: 16px;" />
        </div>
        <section v-if="acl.can('s25_guard25:read')" class="s25-panel" style="flex: 2 1 300px;" aria-labelledby="s25-locks-title">
            <div class="s25-panel__head" style="display: block;">
                <h3 id="s25-locks-title" class="s25-panel__title">{{ $t('s25Guard25.ui.auth.blockedTitle') }} <small>· {{ locks.length }}</small></h3>
                <p class="s25-panel__sub">{{ $t('s25Guard25.ui.auth.blockedHelp') }}</p>
            </div>
            <p v-if="!locks.length" class="s25-empty">{{ $t('s25Guard25.locks.empty') }}</p>
            <ul v-else class="s25-feed s25-feed--lined">
                <li v-for="lock in locks" :key="lock.ip" style="align-items: center;">
                    <span class="s25-feed__main"><code class="s25-mono">{{ lock.ip }}</code>
                        <span class="s25-sub">{{ $t('s25Guard25.ui.auth.failures', { count: lock.failures }) }} · {{ $t('s25Guard25.ui.auth.until', { date: s25Date(lock.locked_until) }) }}</span></span>
                    <mt-button v-if="acl.can('s25_guard25:update')" size="small" variant="secondary" :disabled="busy" @click="removeLock(lock.ip)">{{ $t('s25Guard25.locks.remove') }}</mt-button>
                </li>
            </ul>
        </section>
    </div>

    <section v-if="allowlist" class="s25-panel" aria-labelledby="s25-allowlist-title">
        <div class="s25-panel__head">
            <div style="flex: 1 1 260px;">
                <h3 id="s25-allowlist-title" class="s25-panel__title">{{ $t('s25Guard25.ui.auth.allowlistTitle') }}</h3>
                <p class="s25-panel__sub">{{ $t('s25Guard25.ui.auth.allowlistHelp') }}</p>
            </div>
            <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center;">
                <span :class="'s25-pill s25-pill--' + (allowlist.enforced ? 'pass' : (allowlist.environmentOff ? 'warning' : 'neutral'))">
                    {{ allowlist.enforced ? $t('s25Guard25.ui.auth.allowlistOn') : (allowlist.environmentOff ? $t('s25Guard25.ui.auth.allowlistEnvOff') : $t('s25Guard25.ui.auth.allowlistOff')) }}
                </span>
                <span v-if="allowlist.networks" class="s25-pill s25-pill--neutral">{{ $tc('s25Guard25.ui.auth.allowlistNetworks', allowlist.networks, { count: allowlist.networks }) }}</span>
                <mt-button size="small" variant="secondary" @click="$router.push({ name: 's25.guard25.configuration' })">{{ $t('s25Guard25.ui.auth.allowlistEdit') }}</mt-button>
            </div>
        </div>
        <p v-if="allowlist.clientIp && allowlist.networks" class="s25-muted" style="margin: 0 20px 16px;">
            {{ $t('s25Guard25.ui.auth.allowlistYou', { ip: allowlist.clientIp }) }}
            <span :class="'s25-dot s25-dot--' + (allowlist.clientAllowed ? 'pass' : 'critical')">{{ allowlist.clientAllowed ? $t('s25Guard25.ui.auth.allowlistYouIn') : $t('s25Guard25.ui.auth.allowlistYouOut') }}</span>
        </p>
    </section>

    <section v-if="acl.can('user:read')" class="s25-panel" aria-labelledby="s25-users-title">
        <div class="s25-panel__head">
            <div style="flex: 1 1 260px;">
                <h3 id="s25-users-title" class="s25-panel__title">{{ $t('s25Guard25.users.title') }}</h3>
                <p class="s25-panel__sub">{{ $t(canReset ? 's25Guard25.ui.auth.usersHelp' : 's25Guard25.users.introReadonly') }}</p>
            </div>
            <div style="display: flex; gap: 6px; flex-wrap: wrap;">
                <span class="s25-pill s25-pill--pass">{{ $t('s25Guard25.ui.auth.countActive', { count: summary.enabled }) }}</span>
                <span v-if="summary.grace" class="s25-pill s25-pill--warning">{{ $t('s25Guard25.ui.auth.countGrace', { count: summary.grace }) }}</span>
                <span v-if="summary.missing" class="s25-pill s25-pill--critical">{{ $t('s25Guard25.ui.auth.countMissing', { count: summary.missing }) }}</span>
            </div>
            <label class="s25-search" style="flex: 1 1 220px; height: 40px;">
                <mt-icon name="regular-search" size="16px" aria-hidden="true" />
                <span class="s25-sr">{{ $t('s25Guard25.users.search') }}</span>
                <input v-model="userSearch" type="search" :placeholder="$t('s25Guard25.users.search')" @change="loadUsers" @keyup.enter="loadUsers">
            </label>
        </div>
        <div class="s25-table-wrap">
            <table class="s25-table">
                <thead><tr><th>{{ $t('s25Guard25.users.username') }}</th><th>{{ $t('s25Guard25.users.role') }}</th><th>{{ $t('s25Guard25.users.column') }}</th><th v-if="canReset || canSeeSessions"><span class="s25-sr">{{ $t('s25Guard25.users.reset') }}</span></th></tr></thead>
                <tbody>
                    <tr v-for="user in users" :key="user.id">
                        <td><span class="s25-user"><span class="s25-avatar" aria-hidden="true">{{ (user.username || '?').charAt(0).toUpperCase() }}</span>{{ user.username }}<span v-if="user.id === currentUserId" class="s25-muted">({{ $t('s25Guard25.ui.auth.you') }})</span></span></td>
                        <td>{{ user.admin ? $t('s25Guard25.users.admin') : $t('s25Guard25.users.member') }}</td>
                        <td>
                            <span v-if="userState(user) === 'enabled'" class="s25-dot s25-dot--pass">{{ $t('s25Guard25.users.enabled') }}</span>
                            <span v-else-if="userState(user) === 'grace'" class="s25-dot s25-dot--warning">{{ $t('s25Guard25.users.grace', { deadline: s25Date(userStatuses[user.id].grace_deadline) }) }}</span>
                            <span v-else class="s25-dot s25-dot--critical">{{ $t('s25Guard25.users.notEnrolled') }}</span>
                        </td>
                        <td v-if="canReset || canSeeSessions" class="s25-actions">
                            <mt-button v-if="canSeeSessions" size="small" variant="secondary" @click="sessionsTarget = user">{{ $t('s25Guard25.ui.auth.sessions') }}</mt-button>
                            <mt-button v-if="canReset && user.id !== currentUserId" size="small" variant="secondary" :disabled="busy" @click="endAllTarget = user">{{ $t('s25Guard25.ui.auth.endAll') }}</mt-button>
                            <mt-button v-if="canReset && userStatuses[user.id]?.enabled && user.id !== currentUserId" size="small" variant="critical" :disabled="busy" @click="resetUser(user)">{{ $t('s25Guard25.users.reset') }}</mt-button>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
    </section>

    <sw-modal v-if="resetTarget" :title="$t('s25Guard25.users.reset')" variant="small" @modal-close="resetTarget = null">
        <p>{{ $t('s25Guard25.users.confirmReset', { username: resetTarget.username }) }}</p>
        <template #modal-footer>
            <mt-button size="small" variant="secondary" @click="resetTarget = null">{{ $t('global.default.cancel') }}</mt-button>
            <mt-button size="small" variant="critical" :disabled="busy" @click="confirmReset">{{ $t('s25Guard25.users.reset') }}</mt-button>
        </template>
    </sw-modal>

    <sw-modal v-if="sessionsTarget" :title="$t('s25Guard25.ui.auth.sessionsOf', { username: sessionsTarget.username })" @modal-close="sessionsTarget = null">
        <s25-guard25-sessions :user-id="sessionsTarget.id" bare />
        <template #modal-footer>
            <mt-button size="small" variant="secondary" @click="sessionsTarget = null">{{ $t('global.default.close') }}</mt-button>
        </template>
    </sw-modal>

    <sw-modal v-if="endAllTarget" :title="$t('s25Guard25.ui.auth.endAll')" variant="small" @modal-close="endAllTarget = null">
        <p>{{ $t('s25Guard25.ui.auth.confirmEndAll', { username: endAllTarget.username }) }}</p>
        <template #modal-footer>
            <mt-button size="small" variant="secondary" @click="endAllTarget = null">{{ $t('global.default.cancel') }}</mt-button>
            <mt-button size="small" variant="critical" :disabled="busy" @click="confirmEndAll">{{ $t('s25Guard25.ui.auth.endAll') }}</mt-button>
        </template>
    </sw-modal>
</s25-guard25-layout>`,
});
