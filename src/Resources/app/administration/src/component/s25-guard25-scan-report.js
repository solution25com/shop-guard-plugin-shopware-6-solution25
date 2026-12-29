const SEVERITY_TONES = { critical: 'critical', high: 'warning', medium: 'info', low: 'neutral' };
const FILE_CHANGES = ['file_new', 'file_changed', 'file_deleted'];

Shopware.Component.register('s25-guard25-scan-report', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    emits: ['close', 'changed', 'run'],
    props: {
        stage: { type: Object, required: true },
        canManage: { type: Boolean, default: false },
        scanRunning: { type: Boolean, default: false },
    },
    data() { return { items: [], cloud: null, loading: true, busy: false }; },
    computed: {
        isCloud() { return this.stage.name === 'cloud'; },
        quota() {
            return this.cloud ? this.$t('s25Guard25.ui.scan.cloud.today', { count: this.cloud.lookupsToday }) : '';
        },
    },
    watch: {
        'stage.status'(status, previous) {
            if (['pending', 'running'].includes(previous) && !['pending', 'running'].includes(status)) {
                this.$emit('changed');
                this.load();
            }
        },
    },
    created() { this.load(); },
    methods: {
        async load() {
            this.loading = true;
            try {
                const [issues, cloud] = await Promise.all([
                    this.s25Api('scan/issues', null, { status: 'active', stage: this.stage.name, limit: 100 }),
                    this.isCloud ? this.s25Api('scan/cloud-log').catch(() => null) : Promise.resolve(null),
                ]);
                this.items = issues.items;
                this.cloud = cloud;
            } catch (e) { this.s25Fail(e); } finally { this.loading = false; }
        },
        async action(issue, action) {
            this.busy = true;
            try {
                await this.s25Api(`scan/issue/${issue.id}/${action}`, {});
                this.createNotificationSuccess({ message: this.$t('s25Guard25.ui.scan.done.' + action) });
                this.$emit('changed');
                await this.load();
            } catch (e) { this.s25Fail(e); } finally { this.busy = false; }
        },
        severityTone(severity) { return SEVERITY_TONES[severity] || 'neutral'; },
        isFileChange(issue) { return FILE_CHANGES.includes(issue.type); },
        verdict(lookup) {
            if (lookup.malicious > 0) return { tone: 'critical', text: this.$t('s25Guard25.ui.scan.cloud.malicious', { count: lookup.malicious }) };
            if (lookup.suspicious > 0) return { tone: 'warning', text: this.$t('s25Guard25.ui.scan.cloud.suspicious', { count: lookup.suspicious }) };
            if (lookup.verdict === 'clean') return { tone: 'pass', text: this.$t('s25Guard25.ui.scan.cloud.clean') };
            return { tone: 'neutral', text: this.$t('s25Guard25.ui.scan.cloud.unknown') };
        },
    },
    template: `
<sw-modal class="s25-scan-report" variant="large" :title="$t('s25Guard25.ui.scan.reportTitle', { check: $t('s25Guard25.ui.scan.stage.' + stage.name) })" @modal-close="$emit('close')">
    <div class="s25-issue s25-scan-report__summary">
        <span :class="'s25-icon-tile s25-icon-tile--' + stage.tone"><mt-icon :name="stage.icon" size="18px" aria-hidden="true" /></span>
        <div class="s25-issue__body">
            <div class="s25-issue__title"><strong>{{ $t('s25Guard25.ui.scan.stageStatus.' + stage.status) }}</strong>
                <span v-if="stage.carried" class="s25-pill s25-pill--neutral">{{ $t('s25Guard25.ui.scan.earlierResult') }}</span></div>
            <p class="s25-issue__text">{{ stage.available === false ? $t('s25Guard25.ui.scan.notInPlanHelp') : stage.note || $t('s25Guard25.ui.scan.help.' + stage.name) }}</p>
            <p v-if="stage.finishedAt" class="s25-issue__text s25-muted">{{ $t('s25Guard25.ui.scan.checkedAt', { date: s25Date(stage.finishedAt) }) }}</p>
        </div>
        <mt-button v-if="canManage && stage.available !== false" size="small" variant="primary" :disabled="scanRunning" @click="$emit('run', stage.name)">
            {{ $t(scanRunning ? 's25Guard25.ui.scan.runningShort' : 's25Guard25.ui.scan.runCheck') }}
        </mt-button>
    </div>

    <p v-if="loading" class="s25-empty">{{ $t('s25Guard25.ui.scan.loading') }}</p>
    <template v-else>
        <h3 class="s25-scan-report__heading">{{ $t('s25Guard25.ui.scan.findings') }} · {{ items.length }}</h3>
        <p v-if="!items.length" class="s25-empty">{{ $t('s25Guard25.ui.scan.noFindingsForCheck') }}</p>
        <div v-else class="s25-table-wrap">
            <table class="s25-table">
                <thead><tr><th>{{ $t('s25Guard25.ui.scan.col.severity') }}</th><th>{{ $t('s25Guard25.ui.scan.col.finding') }}</th><th>{{ $t('s25Guard25.ui.scan.col.affects') }}</th><th v-if="canManage"><span class="s25-sr">{{ $t('s25Guard25.ui.scan.col.actions') }}</span></th></tr></thead>
                <tbody><tr v-for="issue in items" :key="issue.id">
                    <td class="s25-nowrap"><span :class="'s25-pill s25-pill--' + severityTone(issue.severity)">{{ $t('s25Guard25.ui.scan.severity.' + issue.severity) }}</span>
                        <span v-if="issue.status === 'ignored'" class="s25-sub">{{ $t('s25Guard25.ui.scan.status.ignored') }}</span></td>
                    <td class="s25-wrap">{{ issue.title }}<code v-if="issue.details && issue.details.excerpt" class="s25-code s25-scan-excerpt">{{ issue.details.excerpt }}</code></td>
                    <td class="s25-wrap">{{ issue.subjectLabel || '—' }}</td>
                    <td v-if="canManage" class="s25-actions">
                        <mt-button v-if="issue.status === 'open' && isFileChange(issue)" size="small" variant="secondary" :disabled="busy" @click="action(issue, 'accept')">{{ $t('s25Guard25.ui.scan.action.accept') }}</mt-button>
                        <mt-button v-else-if="issue.status === 'open'" size="small" variant="secondary" :disabled="busy" @click="action(issue, 'ignore')">{{ $t('s25Guard25.ui.scan.action.ignore') }}</mt-button>
                        <mt-button v-else size="small" variant="secondary" :disabled="busy" @click="action(issue, 'reopen')">{{ $t('s25Guard25.ui.scan.action.reopen') }}</mt-button>
                    </td>
                </tr></tbody>
            </table>
        </div>

        <template v-if="isCloud && cloud">
            <h3 class="s25-scan-report__heading">{{ $t('s25Guard25.ui.scan.cloud.title') }}</h3>
            <p class="s25-muted">{{ quota }} · {{ $t('s25Guard25.ui.scan.cloud.privacy') }}</p>
            <p v-if="!cloud.lookups.length" class="s25-empty">{{ $t('s25Guard25.ui.scan.cloud.none') }}</p>
            <div v-else class="s25-table-wrap">
                <table class="s25-table">
                    <thead><tr><th>{{ $t('s25Guard25.ui.scan.cloud.file') }}</th><th>{{ $t('s25Guard25.ui.scan.cloud.result') }}</th><th>{{ $t('s25Guard25.ui.scan.cloud.checked') }}</th></tr></thead>
                    <tbody><tr v-for="lookup in cloud.lookups" :key="lookup.sha256">
                        <td class="s25-wrap">
                            <div v-for="path in lookup.paths" :key="path" class="s25-mono">{{ path }}</div>
                            <span v-if="!lookup.paths.length" class="s25-muted">{{ $t('s25Guard25.ui.scan.cloud.gone') }}</span>
                            <span class="s25-sub s25-mono" :title="lookup.sha256">{{ lookup.sha256.slice(0, 16) }}…</span>
                        </td>
                        <td class="s25-nowrap"><span :class="'s25-pill s25-pill--' + verdict(lookup).tone">{{ verdict(lookup).text }}</span></td>
                        <td class="s25-nowrap">{{ s25Date(lookup.checkedAt) }}</td>
                    </tr></tbody>
                </table>
            </div>
        </template>
    </template>

    <template #modal-footer>
        <mt-button size="small" variant="secondary" @click="$emit('close')">{{ $t('global.default.close') }}</mt-button>
    </template>
</sw-modal>`,
});
