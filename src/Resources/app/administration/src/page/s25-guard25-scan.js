const STAGES = ['server', 'files', 'public', 'malware', 'cloud', 'content', 'passwords', 'vulnerabilities', 'users'];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const FILE_CHANGES = ['file_new', 'file_changed', 'file_deleted'];
const STAGE_TONES = { ok: 'pass', issues: 'warning', failed: 'critical', running: 'info', skipped: 'neutral', pending: 'neutral', notInPlan: 'neutral' };
const STAGE_ICONS = { ok: 'regular-check-circle', issues: 'regular-exclamation-triangle', failed: 'regular-times-circle', skipped: 'regular-minus-circle', pending: 'regular-clock', running: 'regular-sync', notInPlan: 'regular-minus-circle' };
const SEVERITY_TONES = { critical: 'critical', high: 'warning', medium: 'info', low: 'neutral' };
const SUBJECT_ROUTES = {
    customer: id => ({ name: 'sw.customer.detail', params: { id } }),
    admin_user: id => ({ name: 'sw.users.permissions.user.detail', params: { id } }),
    integration: () => ({ name: 'sw.integration.index' }),
    plugin: () => ({ name: 'sw.extension.my-extensions.listing.app' }),
    product: id => ({ name: 'sw.product.detail', params: { id } }),
    category: id => ({ name: 'sw.category.detail', params: { id } }),
    cms_page: id => ({ name: 'sw.cms.detail', params: { id } }),
    mail_template: id => ({ name: 'sw.mail.template.detail', params: { id } }),
};
const parseUtc = value => new Date(`${String(value).replace(' ', 'T')}Z`);

Shopware.Component.register('s25-guard25-scan', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    data() {
        return {
            status: null, issues: { total: 0, items: [] }, statusFilter: 'open', severityFilter: null, page: 1, limit: 25,
            loading: false, starting: false, busy: false, confirmAccept: false, reportStage: null, timer: null,
        };
    },
    computed: {
        canManage() { return this.acl.can('s25_guard25:update'); },
        scan() { return this.status?.scan || null; },
        running() { return this.scan?.status === 'running'; },
        stages() {
            const stored = this.scan?.stages || {};
            const availability = this.status?.stageAvailability || {};
            return STAGES.map((name) => {
                const available = availability[name] !== false;
                const s = available ? (stored[name] || { status: 'pending', issues: 0, note: null }) : { status: 'notInPlan', issues: 0, note: null };
                return { name, available, status: s.status, issues: s.issues || 0, note: s.note, finishedAt: available ? s.finishedAt || null : null,
                    carried: available && !!s.carried, tone: STAGE_TONES[s.status] || 'neutral', icon: STAGE_ICONS[s.status] || STAGE_ICONS.pending };
            });
        },
        severities() { return SEVERITIES.map(s => ({ id: s, count: this.status?.openCounts?.[s] || 0 })); },
        statusOptions() { return ['open', 'ignored', 'resolved'].map(id => ({ id, count: this.status?.statusCounts?.[id] || 0 })); },
        pages() { return Math.max(1, Math.ceil(this.issues.total / this.limit)); },
        reportStageData() { return this.stages.find(s => s.name === this.reportStage) || null; },
        lastScanText() {
            if (!this.scan) return this.$t('s25Guard25.ui.scan.neverRun');
            const mode = this.$t('s25Guard25.ui.scan.mode.' + this.scan.mode);
            if (this.running) return this.$t('s25Guard25.ui.scan.running', { mode, date: this.s25Date(this.scan.started_at) });
            const seconds = this.scan.finished_at ? Math.max(0, Math.round((parseUtc(this.scan.finished_at) - parseUtc(this.scan.started_at)) / 1000)) : null;
            return this.$t('s25Guard25.ui.scan.last', {
                mode, trigger: this.$t('s25Guard25.ui.scan.trigger.' + this.scan.trigger_source), date: this.s25Date(this.scan.finished_at || this.scan.started_at),
            }) + (seconds === null ? '' : ' · ' + this.s25Duration(seconds));
        },
    },
    created() { this.load(); },
    beforeUnmount() { clearTimeout(this.timer); },
    methods: {
        async load() { await Promise.all([this.loadStatus(), this.loadIssues()]); },
        async loadStatus() {
            const wasRunning = this.running;
            try { this.status = await this.s25Api('scan/status'); } catch (e) { this.s25Fail(e); }
            clearTimeout(this.timer);
            if (this.running) {
                this.timer = setTimeout(() => this.loadStatus(), 3000);
            } else if (wasRunning) {
                this.loadIssues();
            }
        },
        async loadIssues() {
            this.loading = true;
            const params = { status: this.statusFilter, page: this.page, limit: this.limit };
            if (this.severityFilter) params.severity = this.severityFilter;
            try { this.issues = await this.s25Api('scan/issues', null, params); } catch (e) { this.s25Fail(e); } finally { this.loading = false; }
        },
        setStatus(id) { this.statusFilter = id; this.page = 1; this.loadIssues(); },
        setSeverity(id) { this.severityFilter = this.severityFilter === id ? null : id; this.page = 1; this.loadIssues(); },
        goTo(page) { this.page = Math.min(this.pages, Math.max(1, page)); this.loadIssues(); },
        async start(mode, stage = null) {
            this.starting = true;
            try {
                const result = await this.s25Api('scan/start', stage ? { mode, stage } : { mode });
                this.createNotificationInfo({ message: this.$t(result.alreadyRunning ? 's25Guard25.ui.scan.alreadyRunning' : 's25Guard25.ui.scan.started') });
                await this.loadStatus();
            } catch (e) { this.s25Fail(e); } finally { this.starting = false; }
        },
        async action(issue, action) {
            this.busy = true;
            try {
                await this.s25Api(`scan/issue/${issue.id}/${action}`, {});
                this.createNotificationSuccess({ message: this.$t('s25Guard25.ui.scan.done.' + action) });
                await this.load();
            } catch (e) { this.s25Fail(e); } finally { this.busy = false; }
        },
        async acceptAll() {
            this.busy = true;
            try {
                const result = await this.s25Api('scan/accept-file-changes', {});
                this.createNotificationSuccess({ message: this.$t('s25Guard25.ui.scan.acceptedAll', { count: result.accepted }) });
                this.confirmAccept = false;
                await this.load();
            } catch (e) { this.s25Fail(e); } finally { this.busy = false; }
        },
        isFileChange(issue) { return FILE_CHANGES.includes(issue.type); },
        severityTone(severity) { return SEVERITY_TONES[severity] || 'neutral'; },
        subjectRoute(issue) {
            const route = SUBJECT_ROUTES[issue.subjectType];
            return route && issue.subjectId ? route(issue.subjectId) : null;
        },
        safeLink(url) { return typeof url === 'string' && /^https:\/\/[^\s"'<>]+$/.test(url) ? url : null; },
        linkLabel(issue) {
            return issue.details?.cve || this.$t('s25Guard25.ui.scan.advisory');
        },
        age(value) {
            const days = Math.floor((Date.now() - parseUtc(value).getTime()) / 86400000);
            if (days < 1) return this.$t('s25Guard25.ui.scan.today');
            return this.$tc('s25Guard25.ui.scan.days', days, { count: days });
        },
    },
    template: `
<s25-guard25-layout>
    <template #actions>
        <template v-if="canManage">
            <mt-button variant="secondary" :disabled="running" :is-loading="starting" @click="start('quick')">{{ $t('s25Guard25.ui.scan.quick') }}</mt-button>
            <mt-button variant="primary" :disabled="running" :is-loading="starting" style="margin-left: 8px;" @click="start('full')">{{ $t('s25Guard25.ui.scan.full') }}</mt-button>
        </template>
    </template>
    <div class="s25-page-head">
        <div class="s25-page-head__text">
            <s25-guard25-brand />
            <h2>{{ $t('s25Guard25.tabs.scan') }}</h2>
            <p>{{ $t('s25Guard25.ui.scan.subtitle') }}</p>
        </div>
    </div>
    <mt-banner v-if="status && !status.automatic" variant="info">
        {{ $t('s25Guard25.ui.scan.manualOnly') }}
        <router-link :to="{ name: 's25.guard25.configuration', query: { category: 'scan' } }">{{ $t('s25Guard25.ui.scan.openSettings') }}</router-link>
    </mt-banner>

    <section class="s25-metrics" :aria-label="$t('s25Guard25.ui.scan.openFindings')">
        <button v-for="s in severities" :key="s.id" type="button"
            :class="['s25-metric', 's25-metric--button', { 'is-selected': severityFilter === s.id, 's25-metric--critical': s.id === 'critical' && s.count > 0 }]"
            :aria-pressed="severityFilter === s.id ? 'true' : 'false'" @click="setSeverity(s.id)">
            <span class="s25-metric__label"><span :class="'s25-dot s25-dot--' + severityTone(s.id)" aria-hidden="true"></span>{{ $t('s25Guard25.ui.scan.severity.' + s.id) }}</span>
            <span class="s25-metric__value">{{ s.count }}</span>
            <span class="s25-metric__hint">{{ $t('s25Guard25.ui.scan.openFindings') }}</span>
        </button>
    </section>

    <section class="s25-panel" aria-labelledby="s25-scan-checks">
        <div class="s25-panel__head">
            <h3 id="s25-scan-checks" class="s25-panel__title">{{ $t('s25Guard25.ui.scan.checks') }}</h3>
            <span class="s25-muted">{{ lastScanText }}</span>
        </div>
        <ol class="s25-stages">
            <li v-for="stage in stages" :key="stage.name">
                <button type="button" :class="['s25-stage', { 'is-carried': stage.carried, 'is-unavailable': !stage.available }]" :disabled="!stage.available"
                    :title="stage.available ? null : $t('s25Guard25.ui.scan.notInPlanHelp')" @click="reportStage = stage.name">
                    <span :class="['s25-icon-tile', 's25-icon-tile--' + stage.tone, { 's25-spin': stage.status === 'running' }]"><mt-icon :name="stage.icon" size="18px" aria-hidden="true" /></span>
                    <span class="s25-stage__text">
                        <strong>{{ $t('s25Guard25.ui.scan.stage.' + stage.name) }}</strong>
                        <span class="s25-sub">{{ $t('s25Guard25.ui.scan.stageStatus.' + stage.status) }}<template v-if="stage.status === 'issues'"> · {{ stage.issues }}</template></span>
                        <span v-if="stage.note" class="s25-sub s25-wrap">{{ stage.note }}</span>
                    </span>
                </button>
            </li>
        </ol>
        <p class="s25-muted s25-stages__hint">{{ $t('s25Guard25.ui.scan.clickHint') }}</p>
    </section>

    <section class="s25-panel" aria-labelledby="s25-scan-findings">
        <div class="s25-panel__head">
            <h3 id="s25-scan-findings" class="s25-panel__title">{{ $t('s25Guard25.ui.scan.findings') }} <small>· {{ issues.total }}</small></h3>
            <div class="s25-toolbar">
                <div class="s25-segmented s25-segmented--sm" role="group" :aria-label="$t('s25Guard25.ui.scan.statusFilter')">
                    <button v-for="o in statusOptions" :key="o.id" type="button" :aria-pressed="statusFilter === o.id ? 'true' : 'false'" @click="setStatus(o.id)">
                        {{ $t('s25Guard25.ui.scan.status.' + o.id) }} · {{ o.count }}
                    </button>
                </div>
                <mt-button v-if="canManage && status && status.openFileChanges > 0" size="small" variant="secondary" :disabled="busy" @click="confirmAccept = true">
                    {{ $t('s25Guard25.ui.scan.acceptAll') }}
                </mt-button>
            </div>
        </div>
        <p v-if="!issues.items.length" class="s25-empty">{{ $t(statusFilter === 'open' && !severityFilter ? 's25Guard25.ui.scan.emptyOpen' : 's25Guard25.ui.scan.empty') }}</p>
        <div v-else class="s25-table-wrap">
            <table class="s25-table">
                <thead><tr>
                    <th>{{ $t('s25Guard25.ui.scan.col.severity') }}</th><th>{{ $t('s25Guard25.ui.scan.col.finding') }}</th><th>{{ $t('s25Guard25.ui.scan.col.affects') }}</th>
                    <th>{{ $t('s25Guard25.ui.scan.col.check') }}</th><th>{{ $t('s25Guard25.ui.scan.col.openFor') }}</th><th v-if="canManage"><span class="s25-sr">{{ $t('s25Guard25.ui.scan.col.actions') }}</span></th>
                </tr></thead>
                <tbody><tr v-for="issue in issues.items" :key="issue.id">
                    <td><span :class="'s25-pill s25-pill--' + severityTone(issue.severity)">{{ $t('s25Guard25.ui.scan.severity.' + issue.severity) }}</span></td>
                    <td class="s25-wrap">
                        {{ issue.title }}
                        <code v-if="issue.details && issue.details.excerpt" class="s25-code s25-scan-excerpt">{{ issue.details.excerpt }}</code>
                        <a v-if="issue.details && safeLink(issue.details.link)" class="s25-link s25-sub" :href="safeLink(issue.details.link)" target="_blank" rel="noopener noreferrer">{{ linkLabel(issue) }}</a>
                    </td>
                    <td class="s25-wrap">
                        <router-link v-if="subjectRoute(issue)" class="s25-link" :to="subjectRoute(issue)">{{ issue.subjectLabel }}</router-link>
                        <span v-else>{{ issue.subjectLabel || '—' }}</span>
                    </td>
                    <td><button type="button" class="s25-link s25-link--button" @click="reportStage = issue.stage">{{ $t('s25Guard25.ui.scan.stage.' + issue.stage) }}</button></td>
                    <td class="s25-nowrap" :title="s25Date(issue.firstDetectedAt)">{{ age(issue.firstDetectedAt) }}</td>
                    <td v-if="canManage" class="s25-actions">
                        <mt-button v-if="issue.status === 'open' && isFileChange(issue)" size="small" variant="secondary" :disabled="busy" @click="action(issue, 'accept')">{{ $t('s25Guard25.ui.scan.action.accept') }}</mt-button>
                        <mt-button v-else-if="issue.status === 'open'" size="small" variant="secondary" :disabled="busy" @click="action(issue, 'ignore')">{{ $t('s25Guard25.ui.scan.action.ignore') }}</mt-button>
                        <mt-button v-else-if="issue.status === 'ignored'" size="small" variant="secondary" :disabled="busy" @click="action(issue, 'reopen')">{{ $t('s25Guard25.ui.scan.action.reopen') }}</mt-button>
                    </td>
                </tr></tbody>
            </table>
        </div>
        <div v-if="pages > 1" class="s25-pager">
            <mt-button size="small" variant="secondary" :disabled="page <= 1 || loading" @click="goTo(page - 1)">{{ $t('s25Guard25.ui.scan.previous') }}</mt-button>
            <span class="s25-muted">{{ $t('s25Guard25.ui.scan.page', { page, pages }) }}</span>
            <mt-button size="small" variant="secondary" :disabled="page >= pages || loading" @click="goTo(page + 1)">{{ $t('s25Guard25.ui.scan.next') }}</mt-button>
        </div>
    </section>

    <s25-guard25-scan-report v-if="reportStageData" :stage="reportStageData" :can-manage="canManage" :scan-running="running"
        @run="start('full', $event)" @changed="load" @close="reportStage = null" />

    <sw-modal v-if="confirmAccept" :title="$t('s25Guard25.ui.scan.acceptAll')" variant="small" @modal-close="confirmAccept = false">
        <p>{{ $t('s25Guard25.ui.scan.acceptAllConfirm') }}</p>
        <template #modal-footer>
            <mt-button size="small" variant="secondary" @click="confirmAccept = false">{{ $t('global.default.cancel') }}</mt-button>
            <mt-button size="small" variant="primary" :disabled="busy" @click="acceptAll">{{ $t('s25Guard25.ui.scan.acceptAll') }}</mt-button>
        </template>
    </sw-modal>
</s25-guard25-layout>`,
});
