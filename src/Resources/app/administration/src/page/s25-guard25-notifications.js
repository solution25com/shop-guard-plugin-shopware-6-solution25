const STATUSES = ['sent', 'suppressed', 'failed', 'pending'];

Shopware.Component.register('s25-guard25-notifications', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    data() { return { rows: [], allRows: [], status: '', busy: false, delivery: null, channels: null, channelBusy: false }; },
    computed: {
        statuses() { return STATUSES; },
        counts() {
            const counts = { sent: 0, suppressed: 0, failed: 0, pending: 0 };
            this.allRows.forEach((row) => {
                const key = row.status === 'sending' ? 'pending' : row.status;
                if (key in counts) counts[key] += 1;
            });
            return counts;
        },
        undelivered() { return this.allRows.filter(row => ['failed', 'suppressed'].includes(row.status)); },
        canRetry() { return this.acl.can('s25_guard25:update'); },
        channelRows() {
            const states = this.channels?.delivery?.channels || [];
            return (this.channels?.channels || []).map((channel) => {
                const remote = states.find(state => state.type === channel.type) || null;
                return { ...channel, state: remote?.state || 'unknown', lastDeliveredAt: remote?.lastDeliveredAt || null, lastError: remote?.lastError || null };
            });
        },
    },
    created() {
        this.load();
        this.loadChannels();
    },
    methods: {
        async load() {
            try {
                const response = await this.s25Api('notifications', null, { limit: 100 });
                const all = response.data;
                this.delivery = response.delivery || null;
                this.allRows = all;
                this.rows = this.status ? (await this.s25Api('notifications', null, { status: this.status, limit: 100 })).data : all;
            } catch (e) { this.s25Fail(e); }
        },
        async loadChannels() {
            try {
                this.channels = await this.s25Guard25ApiService.get('alert-channels');
            } catch {
                this.channels = null;
            }
        },
        channelTone(state) { return { ok: 'pass', failing: 'critical' }[state] || 'neutral'; },
        async testChannels() {
            this.channelBusy = true;
            try {
                const result = await this.s25Guard25ApiService.post('alert-channels/test', {});
                this.createNotificationSuccess({ message: this.$t('s25Guard25.ui.notifications.channels.testQueued', { count: result.queued }) });
                await this.loadChannels();
            } catch (e) {
                const code = e?.response?.data?.error;
                const key = `s25Guard25.ui.notifications.channels.error.${code}`;
                this.createNotificationError({ message: this.$t(code && this.$te(key) ? key : 's25Guard25.errors.generic') });
            } finally {
                this.channelBusy = false;
            }
        },
        pick(status) {
            this.status = this.status === status ? '' : status;
            this.load();
        },
        async test() {
            this.busy = true;
            try {
                const result = await this.s25Api('notifications/test', {});
                const counts = { queued: result.queued, sent: result.delivery.sent, suppressed: result.delivery.suppressed, failed: result.delivery.failed + result.delivery.retry };
                this.createNotificationInfo({ message: result.delivery.cloud
                    ? this.$t('s25Guard25.ui.notifications.testCloud', { count: result.delivery.cloud })
                    : this.$t('s25Guard25.notifications.testResult', counts) });
                await this.load();
            } catch (e) { this.s25Fail(e); } finally { this.busy = false; }
        },
        async retry(id) {
            this.busy = true;
            try { await this.s25Api(`notifications/${id}/retry`, {}); await this.load(); } catch (e) { this.s25Fail(e); } finally { this.busy = false; }
        },
        async retryAll() {
            this.busy = true;
            let queued = 0;
            try {
                for (const row of this.undelivered) {
                    await this.s25Api(`notifications/${row.id}/retry`, {});
                    queued += 1;
                }
                this.createNotificationInfo({ message: this.$t('s25Guard25.ui.notifications.retriedAll', { count: queued }) });
            } catch (e) { this.s25Fail(e); } finally { this.busy = false; await this.load(); }
        },
    },
    template: `
<s25-guard25-layout>
    <template #actions>
        <mt-button v-if="acl.can('system_config:read')" variant="secondary" @click="$router.push({ name: 's25.guard25.configuration', query: { category: 'notifications' } })">{{ $t('s25Guard25.ui.notifications.settings') }}</mt-button>
        <mt-button v-if="acl.can('s25_guard25:update')" variant="primary" style="margin-left: 8px;" :disabled="busy" @click="test">{{ $t('s25Guard25.notifications.test') }}</mt-button>
    </template>
    <div class="s25-page-head">
        <div class="s25-page-head__text">
            <s25-guard25-brand />
            <h2>{{ $t('s25Guard25.notifications.title') }}</h2>
            <p>{{ $t('s25Guard25.ui.notifications.subtitle') }}</p>
        </div>
    </div>

    <section v-if="delivery" :class="'s25-panel' + (delivery.channel !== 'cloud' && delivery.mailDisabled ? ' s25-panel--warning' : '')" role="status">
        <div class="s25-issue">
            <span :class="'s25-icon-tile s25-icon-tile--' + (delivery.channel === 'cloud' ? 'pass' : (delivery.mailDisabled ? 'warning' : 'neutral'))">
                <mt-icon :name="delivery.channel === 'cloud' ? 'regular-shield' : 'regular-envelope'" size="18px" aria-hidden="true" />
            </span>
            <div class="s25-issue__body">
                <div class="s25-issue__title"><strong>{{ $t('s25Guard25.ui.notifications.route.' + delivery.channel + 'Title') }}</strong></div>
                <p class="s25-issue__text">{{ $t('s25Guard25.ui.notifications.route.' + delivery.channel + 'Text') }}</p>
                <p v-if="delivery.mailDisabled" class="s25-issue__text">{{ $t('s25Guard25.ui.notifications.route.' + (delivery.channel === 'cloud' ? 'cloudMailDisabled' : 'mailDisabled')) }}</p>
            </div>
        </div>
    </section>

    <section v-if="channels" class="s25-panel" aria-labelledby="s25-channels-title">
        <div class="s25-panel__head">
            <h3 id="s25-channels-title" class="s25-panel__title">{{ $t('s25Guard25.ui.notifications.channels.title') }} <small>· {{ channelRows.length }}</small></h3>
            <div class="s25-issue__actions">
                <mt-button v-if="acl.can('system_config:read')" size="small" variant="secondary" @click="$router.push({ name: 's25.guard25.configuration', query: { category: 'notifications' } })">{{ $t('s25Guard25.ui.notifications.channels.settings') }}</mt-button>
                <mt-button v-if="canRetry" size="small" variant="secondary" :disabled="channelBusy || !channelRows.length" :is-loading="channelBusy" @click="testChannels">{{ $t('s25Guard25.ui.notifications.channels.test') }}</mt-button>
            </div>
        </div>
        <p class="s25-muted">{{ $t('s25Guard25.ui.notifications.channels.text') }}</p>
        <p v-if="!channelRows.length" class="s25-empty">{{ $t('s25Guard25.ui.notifications.channels.none') }}</p>
        <div v-else class="s25-table-wrap">
            <table class="s25-table">
                <thead><tr><th>{{ $t('s25Guard25.ui.notifications.channels.col.channel') }}</th><th>{{ $t('s25Guard25.ui.notifications.channels.col.host') }}</th><th>{{ $t('s25Guard25.ui.notifications.channels.col.state') }}</th></tr></thead>
                <tbody><tr v-for="channel in channelRows" :key="channel.type">
                    <td><strong>{{ $t('s25Guard25.ui.notifications.channels.type.' + channel.type) }}</strong><span v-if="channel.type === 'webhook'" class="s25-sub">{{ $t(channel.signed ? 's25Guard25.ui.notifications.channels.signed' : 's25Guard25.ui.notifications.channels.unsigned') }}</span></td>
                    <td class="s25-mono">{{ channel.host }}</td>
                    <td>
                        <span :class="'s25-pill s25-pill--' + channelTone(channel.state)">{{ $t('s25Guard25.ui.notifications.channels.state.' + channel.state) }}</span>
                        <span v-if="channel.lastDeliveredAt" class="s25-sub">{{ $t('s25Guard25.ui.notifications.channels.lastDelivered', { date: s25Date(channel.lastDeliveredAt) }) }}</span>
                        <span v-if="channel.lastError" class="s25-sub">{{ channel.lastError }}</span>
                    </td>
                </tr></tbody>
            </table>
        </div>
    </section>

    <section v-if="undelivered.length" class="s25-panel s25-panel--warning">
        <div class="s25-issue">
            <span class="s25-icon-tile s25-icon-tile--warning"><mt-icon name="regular-exclamation-circle" size="18px" aria-hidden="true" /></span>
            <div class="s25-issue__body">
                <div class="s25-issue__title"><strong>{{ $t('s25Guard25.ui.notifications.suppressedTitle') }}</strong></div>
                <p class="s25-issue__text">{{ $t('s25Guard25.ui.notifications.suppressedText', { count: undelivered.length }) }}</p>
                <p v-if="undelivered[0].last_error" class="s25-issue__text s25-wrap"><code class="s25-mono">{{ undelivered[0].last_error }}</code></p>
                <div v-if="canRetry" class="s25-issue__actions">
                    <mt-button size="small" variant="secondary" :disabled="busy" @click="retryAll">{{ $t('s25Guard25.ui.notifications.retryAll') }} ({{ undelivered.length }})</mt-button>
                </div>
            </div>
        </div>
    </section>

    <section class="s25-metrics" :aria-label="$t('s25Guard25.ui.notifications.lastN', { count: allRows.length })">
        <button v-for="key in statuses" :key="key" type="button" :class="['s25-metric', 's25-metric--button', { 'is-selected': status === key }]" :aria-pressed="status === key ? 'true' : 'false'" @click="pick(key)">
            <span class="s25-metric__label"><span :class="'s25-dot s25-dot--' + s25Tone(key)" aria-hidden="true"></span>{{ $t('s25Guard25.notifications.status.' + key) }}</span>
            <span class="s25-metric__value">{{ counts[key] }}</span>
            <span class="s25-metric__hint">{{ $t('s25Guard25.ui.notifications.lastN', { count: allRows.length }) }}</span>
        </button>
    </section>

    <section class="s25-panel" aria-labelledby="s25-history-title">
        <div class="s25-panel__head">
            <h3 id="s25-history-title" class="s25-panel__title">{{ $t('s25Guard25.notifications.history') }}
                <small v-if="status">· {{ $t('s25Guard25.ui.notifications.showing', { status: $t('s25Guard25.notifications.status.' + status) }) }}</small></h3>
            <button v-if="status" type="button" class="s25-link" @click="pick(status)">{{ $t('s25Guard25.ui.notifications.clear') }}</button>
        </div>
        <p v-if="!rows.length" class="s25-empty">{{ $t('s25Guard25.notifications.empty') }}</p>
        <div v-else class="s25-table-wrap">
            <table class="s25-table">
                <thead><tr><th>{{ $t('s25Guard25.audit.time') }}</th><th>{{ $t('s25Guard25.notifications.subject') }}</th><th>{{ $t('s25Guard25.notifications.recipient') }}</th><th>{{ $t('s25Guard25.overview.status') }}</th><th><span class="s25-sr">{{ $t('s25Guard25.notifications.retry') }}</span></th></tr></thead>
                <tbody><tr v-for="row in rows" :key="row.id">
                    <td class="s25-nowrap">{{ s25Date(row.created_at) }}</td>
                    <td style="min-width: 240px;"><strong>{{ row.subject }}</strong><span class="s25-sub">{{ row.type }} · {{ row.severity }}</span></td>
                    <td style="min-width: 200px; word-break: break-all;">{{ row.channel === 'cloud' ? $t('s25Guard25.ui.notifications.cloudRecipient') : row.recipient }}<span v-if="row.channel === 'cloud'" class="s25-sub">{{ $t('s25Guard25.ui.notifications.cloudRecipientHint') }}</span></td>
                    <td style="min-width: 180px;">
                        <span :class="'s25-pill s25-pill--' + s25Tone(row.status)">{{ $t('s25Guard25.notifications.status.' + row.status) }}</span>
                        <span class="s25-sub">{{ $t('s25Guard25.notifications.attempts') }}: {{ row.attempts }} · {{ s25Date(row.last_attempt_at) }}</span>
                        <span v-if="row.last_error" class="s25-sub s25-truncate" :title="row.last_error">{{ row.last_error }}</span>
                    </td>
                    <td class="s25-actions"><mt-button v-if="['failed', 'suppressed'].includes(row.status) && canRetry" size="small" variant="secondary" :disabled="busy" @click="retry(row.id)">{{ $t('s25Guard25.notifications.retry') }}</mt-button></td>
                </tr></tbody>
            </table>
        </div>
    </section>
</s25-guard25-layout>`,
});
