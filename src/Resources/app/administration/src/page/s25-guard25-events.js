const CATEGORIES = ['admin_login', 'two_factor', 'password', 'configuration', 'config_lock', 'admin', 'plugin', 'extension', 'scan', 'firewall', 'storefront_login', 'session', 'shop', 'content'];

Shopware.Component.register('s25-guard25-events', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    data() {
        return {
            events: [], filter: '', hasMore: false, loading: false, open: {}, view: 'shop',
            cloud: { loaded: false, loading: false, available: false, reason: null, forwarding: true, events: [], next: null, open: {} },
        };
    },
    computed: {
        categories() { return CATEGORIES; },
        activeCategory() {
            const match = CATEGORIES.find(c => this.filter === `${c}.`);
            return match || (this.filter ? null : 'all');
        },
    },
    created() { this.load(true); },
    methods: {
        async load(reset) {
            const params = { limit: 50 };
            if (!reset && this.events.length) params.before = this.events[this.events.length - 1].id;
            if (this.filter) params.event = this.filter;
            this.loading = true;
            try {
                const rows = (await this.s25Api('audit', null, params)).data;
                this.events = reset ? rows : [...this.events, ...rows];
                this.hasMore = rows.length === 50;
                if (reset) this.open = {};
            } catch (e) { this.s25Fail(e); } finally { this.loading = false; }
        },
        pick(category) {
            this.filter = category === 'all' ? '' : `${category}.`;
            this.load(true);
        },
        show(view) {
            this.view = view;
            if (view === 'cloud' && !this.cloud.loaded) this.loadCloud(true);
        },
        async loadCloud(reset) {
            const params = { limit: 50 };
            if (!reset && this.cloud.next) params.before = this.cloud.next;
            this.cloud.loading = true;
            try {
                const page = await this.s25Api('cloud-activity', null, params);
                this.cloud.available = page.available;
                this.cloud.reason = page.available ? null : (page.reason || 'unavailable');
                this.cloud.forwarding = page.forwarding !== false;
                if (page.available) {
                    this.cloud.events = reset ? page.events : [...this.cloud.events, ...page.events];
                    this.cloud.next = page.next || null;
                    if (reset) this.cloud.open = {};
                }
            } catch (e) {
                const reason = e?.response?.data?.error;
                this.cloud.available = false;
                this.cloud.reason = reason === 'feature_not_in_plan' ? 'not_in_plan' : (reason === 'license_inactive' ? 'unlicensed' : 'unavailable');
                if (!['feature_not_in_plan', 'license_inactive'].includes(reason)) this.s25Fail(e);
            } finally {
                this.cloud.loaded = true;
                this.cloud.loading = false;
            }
        },
    },
    template: `
<s25-guard25-layout>
    <div class="s25-page-head">
        <div class="s25-page-head__text">
            <s25-guard25-brand />
            <h2>{{ $t('s25Guard25.audit.title') }}</h2>
            <p>{{ $t('s25Guard25.ui.events.subtitle') }}</p>
        </div>
    </div>

    <div class="s25-segmented" role="group" :aria-label="$t('s25Guard25.ui.cloudHistory.views')">
        <button type="button" :aria-pressed="view === 'shop' ? 'true' : 'false'" @click="show('shop')">{{ $t('s25Guard25.ui.cloudHistory.shopTab') }}</button>
        <button type="button" :aria-pressed="view === 'cloud' ? 'true' : 'false'" @click="show('cloud')">{{ $t('s25Guard25.ui.cloudHistory.tab') }}</button>
    </div>

    <template v-if="view === 'shop'">
    <section class="s25-panel s25-panel__body" style="display: flex; flex-direction: column; gap: 14px;" :aria-label="$t('s25Guard25.audit.filter')">
        <div class="s25-toolbar">
            <label class="s25-search">
                <mt-icon name="regular-search" size="16px" aria-hidden="true" />
                <span class="s25-sr">{{ $t('s25Guard25.ui.events.search') }}</span>
                <input v-model="filter" type="search" :aria-label="$t('s25Guard25.audit.filter')" :placeholder="$t('s25Guard25.ui.events.searchPlaceholder')" @change="load(true)" @keyup.enter="load(true)">
            </label>
            <mt-button variant="secondary" :is-loading="loading" @click="load(true)">
                <mt-icon name="regular-sync" size="16px" aria-hidden="true" style="margin-right: 6px;" />{{ $t('s25Guard25.refresh') }}
            </mt-button>
        </div>
        <div class="s25-chips" role="group" :aria-label="$t('s25Guard25.ui.events.quick')">
            <button type="button" :aria-pressed="activeCategory === 'all' ? 'true' : 'false'" @click="pick('all')">{{ $t('s25Guard25.ui.events.categories.all') }}</button>
            <button v-for="c in categories" :key="c" type="button" :aria-pressed="activeCategory === c ? 'true' : 'false'" @click="pick(c)">{{ $t('s25Guard25.ui.events.categories.' + c) }}</button>
        </div>
    </section>

    <section class="s25-panel" :aria-label="$t('s25Guard25.audit.title')">
        <p v-if="!events.length" class="s25-empty">{{ $t('s25Guard25.audit.empty') }}</p>
        <div v-else class="s25-table-wrap">
            <table class="s25-table">
                <thead><tr>
                    <th>{{ $t('s25Guard25.audit.time') }}</th><th>{{ $t('s25Guard25.ui.events.severity') }}</th><th>{{ $t('s25Guard25.audit.event') }}</th>
                    <th>{{ $t('s25Guard25.ui.events.who') }}</th><th><span class="s25-sr">{{ $t('s25Guard25.ui.events.details') }}</span></th>
                </tr></thead>
                <tbody>
                    <template v-for="event in events" :key="event.id">
                        <tr :class="{ 'is-expanded': open[event.id] }">
                            <td class="s25-nowrap">{{ s25Date(event.occurred_at) }}</td>
                            <td><span v-if="s25Severity(event)" :class="'s25-pill s25-pill--' + s25Tone(s25Severity(event))">{{ $t('s25Guard25.ui.events.severities.' + s25Severity(event)) }}</span><span v-else class="s25-muted">—</span></td>
                            <td><strong>{{ s25EventTitle(event.event) }}</strong><code class="s25-mono s25-sub">{{ event.event }}</code></td>
                            <td class="s25-wrap">{{ s25EventWho(event).primary }}<span v-if="s25EventWho(event).secondary" class="s25-sub">{{ s25EventWho(event).secondary }}</span></td>
                            <td class="s25-actions">
                                <button type="button" class="s25-icon-button s25-icon-button--ghost" :aria-expanded="open[event.id] ? 'true' : 'false'"
                                    :aria-label="$t('s25Guard25.ui.events.details') + ': ' + s25EventTitle(event.event)" @click="open[event.id] = !open[event.id]">
                                    <mt-icon :name="open[event.id] ? 'regular-chevron-up-xs' : 'regular-chevron-down-xs'" size="16px" aria-hidden="true" />
                                </button>
                            </td>
                        </tr>
                        <tr v-if="open[event.id]" class="is-expanded">
                            <td colspan="5" style="border-top: 0; padding-top: 0;">
                                <dl v-if="s25ContextRows(event.context).length" class="s25-facts" style="background: #fff; border: 1px solid #e9ecf1; border-radius: 8px; padding: 14px 16px;">
                                    <div v-for="row in s25ContextRows(event.context)" :key="row.key"><dt>{{ row.label }}</dt><dd>{{ row.value }}</dd></div>
                                </dl>
                                <p v-else class="s25-muted" style="margin: 0;">{{ $t('s25Guard25.ui.events.noDetails') }}</p>
                            </td>
                        </tr>
                    </template>
                </tbody>
            </table>
        </div>
        <div v-if="hasMore" class="s25-panel__foot" style="display: flex; justify-content: center;">
            <mt-button variant="secondary" :is-loading="loading" @click="load(false)">{{ $t('s25Guard25.audit.older') }}</mt-button>
        </div>
    </section>
    </template>

    <template v-else>
    <section v-if="!cloud.loaded" class="s25-panel s25-panel__body" role="status" :aria-label="$t('s25Guard25.ui.loading')">
        <mt-loader size="32px" />
    </section>
    <section v-else-if="!cloud.available" :class="'s25-panel' + (cloud.reason === 'unavailable' || cloud.reason === 'rate_limited' ? ' s25-panel--warning' : '')" role="status">
        <div class="s25-issue">
            <span :class="'s25-icon-tile s25-icon-tile--' + (cloud.reason === 'unavailable' || cloud.reason === 'rate_limited' ? 'warning' : 'neutral')">
                <mt-icon :name="cloud.reason === 'not_in_plan' || cloud.reason === 'unlicensed' ? 'regular-lock' : 'regular-exclamation-circle'" size="18px" aria-hidden="true" />
            </span>
            <div class="s25-issue__body">
                <div class="s25-issue__title"><strong>{{ $t('s25Guard25.ui.cloudHistory.states.' + cloud.reason + '.title') }}</strong></div>
                <p class="s25-issue__text">{{ $t('s25Guard25.ui.cloudHistory.states.' + cloud.reason + '.text') }}</p>
                <div class="s25-issue__actions">
                    <router-link v-if="cloud.reason === 'not_in_plan' || cloud.reason === 'unlicensed'" :to="{ name: 's25.guard25.license' }" class="s25-link">{{ $t('s25Guard25.ui.gate.viewLicense') }}</router-link>
                    <mt-button v-else size="small" variant="secondary" :is-loading="cloud.loading" @click="loadCloud(true)">{{ $t('s25Guard25.ui.cloudHistory.retry') }}</mt-button>
                </div>
            </div>
        </div>
    </section>
    <template v-else>
        <div v-if="!cloud.forwarding" class="s25-notice" role="status">
            <mt-icon name="regular-info-circle" size="16px" aria-hidden="true" />
            <span class="s25-notice__text">{{ $t('s25Guard25.ui.cloudHistory.forwardingOff') }}</span>
        </div>
        <section class="s25-panel" aria-labelledby="s25-cloud-history-title">
            <div class="s25-panel__head">
                <div class="s25-panel__title">
                    <h3 id="s25-cloud-history-title" class="s25-panel__title">{{ $t('s25Guard25.ui.cloudHistory.title') }}</h3>
                    <p class="s25-panel__sub">{{ $t('s25Guard25.ui.cloudHistory.subtitle') }}</p>
                </div>
                <mt-button size="small" variant="secondary" :is-loading="cloud.loading" @click="loadCloud(true)">
                    <mt-icon name="regular-sync" size="16px" aria-hidden="true" />{{ $t('s25Guard25.refresh') }}
                </mt-button>
            </div>
            <p v-if="!cloud.events.length" class="s25-empty">{{ $t('s25Guard25.ui.cloudHistory.empty') }}</p>
            <div v-else class="s25-table-wrap">
                <table class="s25-table">
                    <thead><tr>
                        <th>{{ $t('s25Guard25.audit.time') }}</th><th>{{ $t('s25Guard25.ui.events.severity') }}</th><th>{{ $t('s25Guard25.audit.event') }}</th>
                        <th>{{ $t('s25Guard25.ui.events.who') }}</th><th>{{ $t('s25Guard25.ui.cloudHistory.received') }}</th><th><span class="s25-sr">{{ $t('s25Guard25.ui.events.details') }}</span></th>
                    </tr></thead>
                    <tbody>
                        <template v-for="event in cloud.events" :key="event.id">
                            <tr :class="{ 'is-expanded': cloud.open[event.id] }">
                                <td class="s25-nowrap">{{ s25Date(event.occurredAt) }}</td>
                                <td><span v-if="s25Severity(event)" :class="'s25-pill s25-pill--' + s25Tone(s25Severity(event))">{{ $t('s25Guard25.ui.events.severities.' + s25Severity(event)) }}</span><span v-else class="s25-muted">—</span></td>
                                <td><strong>{{ s25EventTitle(event.event) }}</strong><code class="s25-mono s25-sub">{{ event.event }}</code></td>
                                <td class="s25-wrap">{{ s25EventWho(event).primary }}<span v-if="s25EventWho(event).secondary" class="s25-sub">{{ s25EventWho(event).secondary }}</span></td>
                                <td class="s25-nowrap s25-muted">{{ s25Date(event.receivedAt) }}</td>
                                <td class="s25-actions">
                                    <button type="button" class="s25-icon-button s25-icon-button--ghost" :aria-expanded="cloud.open[event.id] ? 'true' : 'false'"
                                        :aria-label="$t('s25Guard25.ui.events.details') + ': ' + s25EventTitle(event.event)" @click="cloud.open[event.id] = !cloud.open[event.id]">
                                        <mt-icon :name="cloud.open[event.id] ? 'regular-chevron-up-xs' : 'regular-chevron-down-xs'" size="16px" aria-hidden="true" />
                                    </button>
                                </td>
                            </tr>
                            <tr v-if="cloud.open[event.id]" class="is-expanded">
                                <td colspan="6">
                                    <dl v-if="s25ContextRows(event.context).length" class="s25-facts">
                                        <div v-for="row in s25ContextRows(event.context)" :key="row.key"><dt>{{ row.label }}</dt><dd>{{ row.value }}</dd></div>
                                    </dl>
                                    <p v-else class="s25-muted">{{ $t('s25Guard25.ui.events.noDetails') }}</p>
                                </td>
                            </tr>
                        </template>
                    </tbody>
                </table>
            </div>
            <div v-if="cloud.next" class="s25-panel__foot" style="display: flex; justify-content: center;">
                <mt-button variant="secondary" :is-loading="cloud.loading" @click="loadCloud(false)">{{ $t('s25Guard25.audit.older') }}</mt-button>
            </div>
        </section>
    </template>
    </template>
</s25-guard25-layout>`,
});
