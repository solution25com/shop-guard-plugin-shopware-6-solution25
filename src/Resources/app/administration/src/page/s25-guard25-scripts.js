const STATUS_TONES = { new: 'critical', known: 'neutral', approved: 'pass' };

Shopware.Component.register('s25-guard25-scripts', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    data() {
        return { loading: true, outcome: null, inventory: null, local: null, filter: 'attention', busy: false, dialog: null, reason: '' };
    },
    computed: {
        canManage() { return this.acl.can('s25_guard25:update'); },
        scripts() { return this.inventory?.scripts || []; },
        inline() { return this.inventory?.inline || []; },
        learning() {
            const until = this.inventory?.learningUntil;
            return until && new Date(until).getTime() > Date.now() ? until : null;
        },
        shownScripts() {
            return this.filter === 'all' ? this.scripts : this.scripts.filter(s => s.status === 'new' || (!s.integrity && s.status !== 'approved'));
        },
        shownInline() {
            return this.filter === 'all' ? this.inline : this.inline.filter(i => i.status === 'new');
        },
        counts() {
            return {
                scripts: this.scripts.length,
                hosts: new Set(this.scripts.map(s => s.host)).size,
                fresh: this.scripts.filter(s => s.status === 'new').length + this.inline.filter(i => i.status === 'new').length,
                noIntegrity: this.scripts.filter(s => !s.integrity).length,
                checkoutInline: this.inline.filter(i => i.page === 'checkout').length,
            };
        },
        reasonValid() {
            const length = this.reason.trim().length;
            return !this.dialog?.approved || (length >= 3 && length <= 300);
        },
    },
    created() { this.load(); },
    methods: {
        async load() {
            this.loading = true;
            try {
                const data = await this.s25Api('scripts');
                this.outcome = data.outcome;
                this.inventory = data.inventory;
                this.local = data.local;
            } catch (e) {
                this.s25Fail(e);
            } finally {
                this.loading = false;
            }
        },
        tone(status) { return STATUS_TONES[status] || 'neutral'; },
        pageName(page) {
            const key = `s25Guard25.ui.scripts.pages.${page}`;
            return this.$te(key) ? this.$t(key) : page;
        },
        short(hash) { return `${String(hash).slice(0, 12)}…`; },
        open(items, approved, label) {
            this.reason = '';
            this.dialog = { items, approved, label };
        },
        close() {
            this.dialog = null;
            this.reason = '';
        },
        async submit() {
            if (!this.dialog || !this.reasonValid) return;
            this.busy = true;
            try {
                const payload = { items: this.dialog.items, approved: this.dialog.approved };
                if (this.dialog.approved) payload.reason = this.reason.trim();
                await this.s25Api('scripts/approve', payload);
                this.createNotificationSuccess({ message: this.$t(this.dialog.approved ? 's25Guard25.ui.scripts.approvedDone' : 's25Guard25.ui.scripts.removedDone') });
                this.close();
                await this.load();
            } catch (e) {
                const code = e?.response?.data?.error;
                const key = `s25Guard25.ui.scripts.error.${code}`;
                if (code && this.$te(key)) {
                    this.createNotificationError({ message: this.$t(key) });
                } else {
                    this.s25Fail(e);
                }
            } finally {
                this.busy = false;
            }
        },
    },
    template: `
<s25-guard25-layout>
    <template #actions>
        <mt-button variant="secondary" :disabled="loading" @click="load">{{ $t('s25Guard25.ui.scripts.refresh') }}</mt-button>
    </template>
    <div class="s25-page-head">
        <div class="s25-page-head__text">
            <s25-guard25-brand />
            <h2>{{ $t('s25Guard25.tabs.scripts') }}</h2>
            <p>{{ $t('s25Guard25.ui.scripts.subtitle') }}</p>
        </div>
    </div>

    <div v-if="loading && !outcome" class="s25-loader" role="status" :aria-label="$t('s25Guard25.ui.loading')"><mt-loader size="40px" /></div>

    <section v-else-if="outcome !== 'ok'" class="s25-panel s25-panel--warning" role="status">
        <div class="s25-issue">
            <span class="s25-icon-tile s25-icon-tile--warning"><mt-icon name="regular-exclamation-circle" size="18px" aria-hidden="true" /></span>
            <div class="s25-issue__body">
                <div class="s25-issue__title"><strong>{{ $t('s25Guard25.ui.scripts.unavailableTitle') }}</strong></div>
                <p class="s25-issue__text">{{ $t('s25Guard25.ui.scripts.outcome.' + (['not_in_plan', 'unlicensed', 'rate_limited'].includes(outcome) ? outcome : 'error')) }}</p>
            </div>
        </div>
    </section>

    <template v-else>
        <section v-if="learning" class="s25-panel" role="status">
            <div class="s25-issue">
                <span class="s25-icon-tile s25-icon-tile--neutral"><mt-icon name="regular-clock" size="18px" aria-hidden="true" /></span>
                <div class="s25-issue__body">
                    <div class="s25-issue__title"><strong>{{ $t('s25Guard25.ui.scripts.learningTitle') }}</strong></div>
                    <p class="s25-issue__text">{{ $t('s25Guard25.ui.scripts.learningText', { date: s25Date(learning) }) }}</p>
                </div>
            </div>
        </section>

        <section class="s25-metrics" :aria-label="$t('s25Guard25.tabs.scripts')">
            <div :class="'s25-metric' + (counts.fresh ? ' s25-metric--critical' : '')"><span class="s25-metric__label"><span :class="'s25-dot s25-dot--' + (counts.fresh ? 'critical' : 'pass')" aria-hidden="true"></span>{{ $t('s25Guard25.ui.scripts.metrics.new') }}</span><span class="s25-metric__value">{{ counts.fresh }}</span></div>
            <div class="s25-metric"><span class="s25-metric__label">{{ $t('s25Guard25.ui.scripts.metrics.scripts') }}</span><span class="s25-metric__value">{{ counts.scripts }}</span><span class="s25-metric__hint">{{ $t('s25Guard25.ui.scripts.metrics.hosts', { count: counts.hosts }) }}</span></div>
            <div class="s25-metric"><span class="s25-metric__label">{{ $t('s25Guard25.ui.scripts.metrics.noIntegrity') }}</span><span class="s25-metric__value">{{ counts.noIntegrity }}</span></div>
            <div class="s25-metric"><span class="s25-metric__label">{{ $t('s25Guard25.ui.scripts.metrics.checkoutInline') }}</span><span class="s25-metric__value">{{ counts.checkoutInline }}</span></div>
        </section>

        <section class="s25-panel" aria-labelledby="s25-scripts-title">
            <div class="s25-panel__head">
                <h3 id="s25-scripts-title" class="s25-panel__title">{{ $t('s25Guard25.ui.scripts.external') }} <small>· {{ shownScripts.length }}</small></h3>
                <div class="s25-segmented s25-segmented--sm" role="group" :aria-label="$t('s25Guard25.ui.scripts.external')">
                    <button v-for="f in ['attention', 'all']" :key="f" type="button" :aria-pressed="filter === f ? 'true' : 'false'" @click="filter = f">{{ $t('s25Guard25.ui.scripts.filter.' + f) }}</button>
                </div>
            </div>
            <p v-if="!shownScripts.length" class="s25-empty">{{ $t(scripts.length ? 's25Guard25.ui.scripts.nothingNew' : 's25Guard25.ui.scripts.noScripts') }}</p>
            <div v-else class="s25-table-wrap">
                <table class="s25-table">
                    <thead><tr>
                        <th>{{ $t('s25Guard25.ui.scripts.col.script') }}</th><th>{{ $t('s25Guard25.ui.scripts.col.pages') }}</th><th>{{ $t('s25Guard25.ui.scripts.col.integrity') }}</th>
                        <th>{{ $t('s25Guard25.ui.scripts.col.status') }}</th><th>{{ $t('s25Guard25.ui.scripts.col.seen') }}</th><th v-if="canManage"><span class="s25-sr">{{ $t('s25Guard25.ui.scripts.col.actions') }}</span></th>
                    </tr></thead>
                    <tbody><tr v-for="s in shownScripts" :key="s.src">
                        <td style="min-width: 260px;" class="s25-wrap"><span class="s25-mono">{{ s.src }}</span><span class="s25-sub">{{ s.host }}<template v-if="s.changedAt"> · {{ $t('s25Guard25.ui.scripts.changed', { date: s25Date(s.changedAt) }) }}</template></span></td>
                        <td>{{ s.pages.map(pageName).join(', ') || '—' }}</td>
                        <td><span :class="'s25-pill s25-pill--' + (s.integrity ? 'pass' : 'warning')">{{ $t(s.integrity ? 's25Guard25.ui.scripts.integrityYes' : 's25Guard25.ui.scripts.integrityNo') }}</span></td>
                        <td style="min-width: 160px;">
                            <span :class="'s25-pill s25-pill--' + tone(s.status)">{{ $t('s25Guard25.ui.scripts.status.' + s.status) }}</span>
                            <span v-if="s.reason" class="s25-sub s25-wrap">{{ s.reason }}</span>
                        </td>
                        <td class="s25-nowrap">{{ s25Date(s.lastSeenAt) }}<span class="s25-sub">{{ $t('s25Guard25.ui.scripts.firstSeen', { date: s25Date(s.firstSeenAt) }) }}</span></td>
                        <td v-if="canManage" class="s25-actions">
                            <template v-if="s.status === 'approved'">
                                <mt-button size="small" variant="secondary" :disabled="busy" @click="open([{ src: s.src }], false, s.src)">{{ $t('s25Guard25.ui.scripts.removeApproval') }}</mt-button>
                            </template>
                            <template v-else>
                                <mt-button size="small" variant="secondary" :disabled="busy" @click="open([{ src: s.src }], true, s.src)">{{ $t('s25Guard25.ui.scripts.approveScript') }}</mt-button>
                                <mt-button size="small" variant="secondary" :disabled="busy" @click="open([{ host: s.host }], true, s.host)">{{ $t('s25Guard25.ui.scripts.approveHost') }}</mt-button>
                            </template>
                        </td>
                    </tr></tbody>
                </table>
            </div>
        </section>

        <section class="s25-panel" aria-labelledby="s25-inline-title">
            <div class="s25-panel__head"><h3 id="s25-inline-title" class="s25-panel__title">{{ $t('s25Guard25.ui.scripts.inline') }} <small>· {{ shownInline.length }}</small></h3></div>
            <p class="s25-muted">{{ $t('s25Guard25.ui.scripts.inlineHelp') }}</p>
            <p v-if="!shownInline.length" class="s25-empty">{{ $t(inline.length ? 's25Guard25.ui.scripts.nothingNew' : 's25Guard25.ui.scripts.noInline') }}</p>
            <div v-else class="s25-table-wrap">
                <table class="s25-table">
                    <thead><tr>
                        <th>{{ $t('s25Guard25.ui.scripts.col.page') }}</th><th>{{ $t('s25Guard25.ui.scripts.col.shape') }}</th><th>{{ $t('s25Guard25.ui.scripts.col.status') }}</th>
                        <th>{{ $t('s25Guard25.ui.scripts.col.seen') }}</th><th v-if="canManage"><span class="s25-sr">{{ $t('s25Guard25.ui.scripts.col.actions') }}</span></th>
                    </tr></thead>
                    <tbody><tr v-for="i in shownInline" :key="i.page + i.hash">
                        <td>{{ pageName(i.page) }}</td>
                        <td class="s25-mono" :title="i.hash">{{ short(i.hash) }}</td>
                        <td style="min-width: 160px;">
                            <span :class="'s25-pill s25-pill--' + tone(i.status)">{{ $t('s25Guard25.ui.scripts.status.' + i.status) }}</span>
                            <span v-if="i.reason" class="s25-sub s25-wrap">{{ i.reason }}</span>
                        </td>
                        <td class="s25-nowrap">{{ s25Date(i.lastSeenAt) }}<span class="s25-sub">{{ $t('s25Guard25.ui.scripts.firstSeen', { date: s25Date(i.firstSeenAt) }) }}</span></td>
                        <td v-if="canManage" class="s25-actions">
                            <mt-button size="small" variant="secondary" :disabled="busy" @click="open([{ inline: i.hash }], i.status !== 'approved', short(i.hash))">
                                {{ $t(i.status === 'approved' ? 's25Guard25.ui.scripts.removeApproval' : 's25Guard25.ui.scripts.approveScript') }}
                            </mt-button>
                        </td>
                    </tr></tbody>
                </table>
            </div>
        </section>
    </template>

    <section v-if="local" class="s25-panel" aria-labelledby="s25-collect-title">
        <div class="s25-panel__head"><h3 id="s25-collect-title" class="s25-panel__title">{{ $t('s25Guard25.ui.scripts.collection') }}</h3></div>
        <p class="s25-muted">{{ local.lastReportAt ? $t('s25Guard25.ui.scripts.lastReport', { date: s25Date(local.lastReportAt) }) : $t('s25Guard25.ui.scripts.noReport') }}</p>
        <p v-if="!local.pages.length" class="s25-empty">{{ $t('s25Guard25.ui.scripts.noPages') }}</p>
        <div v-else class="s25-table-wrap">
            <table class="s25-table">
                <thead><tr><th>{{ $t('s25Guard25.ui.scripts.col.page') }}</th><th>{{ $t('s25Guard25.ui.scripts.col.observed') }}</th><th>{{ $t('s25Guard25.ui.scripts.col.external') }}</th><th>{{ $t('s25Guard25.ui.scripts.col.inlineCount') }}</th></tr></thead>
                <tbody><tr v-for="p in local.pages" :key="p.page">
                    <td>{{ pageName(p.page) }}</td>
                    <td class="s25-nowrap">{{ s25Date(p.observedAt) }}</td>
                    <td>{{ p.scripts }}</td>
                    <td>{{ p.inline }}</td>
                </tr></tbody>
            </table>
        </div>
    </section>

    <sw-modal v-if="dialog" :title="$t(dialog.approved ? 's25Guard25.ui.scripts.approveTitle' : 's25Guard25.ui.scripts.removeTitle')" variant="small" @modal-close="close">
        <p>{{ $t(dialog.approved ? 's25Guard25.ui.scripts.approveText' : 's25Guard25.ui.scripts.removeText', { item: dialog.label }) }}</p>
        <mt-textarea v-if="dialog.approved" v-model="reason" :label="$t('s25Guard25.ui.scripts.reason')" :help-text="$t('s25Guard25.ui.scripts.reasonHelp')" :maxlength="300" required />
        <template #modal-footer>
            <mt-button size="small" variant="secondary" @click="close">{{ $t('global.default.cancel') }}</mt-button>
            <mt-button size="small" variant="primary" :disabled="busy || !reasonValid" :is-loading="busy" @click="submit">
                {{ $t(dialog.approved ? 's25Guard25.ui.scripts.confirmApprove' : 's25Guard25.ui.scripts.confirmRemove') }}
            </mt-button>
        </template>
    </sw-modal>
</s25-guard25-layout>`,
});
