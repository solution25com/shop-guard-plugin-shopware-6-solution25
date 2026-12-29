Shopware.Component.register('s25-guard25-config-protection', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    props: {
        lock: { type: Object, required: true },
        integrity: { type: Object, required: false, default: null },
        variant: { type: String, required: false, default: 'strip' },
        compact: { type: Boolean, required: false, default: false },
    },
    emits: ['expired'],
    data() { return { now: Date.now(), loadedAt: Date.now(), timer: null, showCommands: false, showDetails: false }; },
    computed: {
        invalid() { return ['invalid', 'unavailable'].includes(this.lock.source); },
        mode() { return this.invalid ? 'invalid' : this.lock.mode; },
        tone() { return { locked: 'pass', temporary: 'warning', unlocked: 'critical', invalid: 'critical' }[this.mode]; },
        icon() { return this.mode === 'locked' ? 'regular-lock' : (this.mode === 'invalid' ? 'regular-exclamation-circle' : 'regular-lock-open'); },
        remaining() {
            if (this.lock.remainingSeconds === null || this.lock.remainingSeconds === undefined) return null;
            return Math.max(0, this.lock.remainingSeconds - Math.floor((this.now - this.loadedAt) / 1000));
        },
        remainingText() { return this.remaining === null ? '—' : this.s25Duration(this.remaining); },
        countdown() {
            if (this.remaining === null) return '—';
            const h = Math.floor(this.remaining / 3600);
            const m = Math.floor((this.remaining % 3600) / 60);
            const s = String(this.remaining % 60).padStart(2, '0');
            return h ? `${h}:${String(m).padStart(2, '0')}:${s}` : `${m}:${s}`;
        },
        bandTitle() {
            return this.invalid ? this.$t('s25Guard25.lock.invalidTitle') : this.$t(`s25Guard25.ui.band.${this.mode}Title`);
        },
        bandText() {
            if (this.invalid) return this.$t('s25Guard25.lock.invalidText');
            if (this.mode === 'temporary') return this.$t('s25Guard25.ui.band.temporaryText', { expires: this.s25Date(this.lock.expiresAt) });
            return this.$t(`s25Guard25.ui.band.${this.mode}Text`);
        },
        stripTitle() {
            if (this.mode === 'temporary') return this.$t('s25Guard25.ui.strip.temporary', { expires: this.s25Date(this.lock.expiresAt) });
            return this.$t(`s25Guard25.ui.strip.${this.mode}`);
        },
        lockCommand() { return this.lock.commands?.lock || 'bin/console solution25:guard25:config:lock'; },
        integrityTone() { return this.integrity ? (this.integrity.status === 'failed' ? 'critical' : this.integrity.status) : null; },
        commands() {
            const c = this.lock.commands || {};
            const order = this.lock.mode === 'locked' ? ['status', 'temporaryUnlock', 'set'] : ['lock', 'status', 'set'];
            return order.filter(key => c[key]).map(key => ({ key, command: c[key] }));
        },
    },
    watch: {
        lock() { this.loadedAt = Date.now(); this.now = Date.now(); },
        remaining(value) { if (value === 0) this.$emit('expired'); },
    },
    created() { this.timer = window.setInterval(() => { this.now = Date.now(); }, 1000); },
    beforeUnmount() { window.clearInterval(this.timer); },
    template: `
<section :class="[variant === 'band' ? 's25-band s25-band--' + mode : 's25-panel s25-strip s25-strip--' + mode, 's25-config-protection', 's25-config-protection--' + mode]"
    :aria-label="$t('s25Guard25.lock.cardTitle')">
    <template v-if="variant === 'band'">
        <div class="s25-band__icon"><mt-icon :name="icon" size="26px" aria-hidden="true" /></div>
        <div class="s25-band__text">
            <h2>{{ bandTitle }}</h2>
            <p>{{ bandText }}</p>
            <p v-if="mode === 'unlocked'">{{ $t('s25Guard25.ui.lockRecommendation') }} <code class="s25-mono">{{ lockCommand }}</code></p>
        </div>
        <div v-if="mode === 'temporary'" class="s25-band__count" role="timer">
            <span>{{ $t('s25Guard25.ui.band.locksIn') }}</span><strong>{{ countdown }}</strong>
        </div>
        <dl v-else class="s25-band__facts">
            <dt>{{ $t('s25Guard25.ui.band.adminEditing') }}</dt>
            <dt>{{ $t('s25Guard25.ui.band.apiWrites') }}</dt>
            <dt>{{ $t('s25Guard25.ui.band.integrity') }}</dt>
            <dd :class="lock.administrationEditing ? 's25-band__bad' : ''">{{ lock.administrationEditing ? $t('s25Guard25.lock.allowed') : $t('s25Guard25.lock.blocked') }}</dd>
            <dd :class="lock.adminApiWrites ? 's25-band__bad' : ''">{{ lock.adminApiWrites ? $t('s25Guard25.lock.allowed') : $t('s25Guard25.lock.blocked') }}</dd>
            <dd :class="integrityTone === 'pass' ? 's25-band__good' : (integrityTone === 'critical' ? 's25-band__bad' : '')">{{ integrity ? $t('s25Guard25.status.' + integrityTone) : '—' }}</dd>
        </dl>
        <div class="s25-band__actions">
            <button type="button" class="s25-band__button" :aria-expanded="showCommands ? 'true' : 'false'" @click="showCommands = !showCommands">
                <mt-icon name="regular-window-terminal" size="16px" aria-hidden="true" />{{ $t('s25Guard25.ui.band.serverCommands') }}
            </button>
            <button type="button" class="s25-band__button" :aria-expanded="showDetails ? 'true' : 'false'" @click="showDetails = !showDetails">
                {{ showDetails ? $t('s25Guard25.ui.band.hideLockDetails') : $t('s25Guard25.ui.band.lockDetails') }}
            </button>
        </div>
    </template>

    <template v-else>
        <span :class="'s25-icon-tile s25-icon-tile--lg s25-icon-tile--' + tone"><mt-icon :name="icon" size="20px" aria-hidden="true" /></span>
        <div class="s25-strip__text">
            <strong>{{ stripTitle }}</strong>
            <p>
                <template v-if="mode === 'temporary'">{{ $t('s25Guard25.lock.remaining') }}: <strong>{{ remainingText }}</strong> · </template>
                <template v-if="lock.changedAt">{{ $t('s25Guard25.ui.strip.lastChange', { date: s25Date(lock.changedAt), actor: lock.changedBy }) }}</template>
                <template v-if="integrity"> · {{ $t('s25Guard25.lock.integrity') }}: <span :class="'s25-dot s25-dot--' + integrityTone">{{ $t('s25Guard25.status.' + integrityTone) }}</span></template>
            </p>
            <p v-if="mode === 'unlocked'">{{ $t('s25Guard25.ui.lockRecommendation') }} <code class="s25-mono">{{ lockCommand }}</code></p>
        </div>
        <mt-button variant="secondary" :aria-expanded="showCommands ? 'true' : 'false'" @click="showCommands = !showCommands">
            {{ $t('s25Guard25.ui.band.serverCommands') }}
        </mt-button>
        <mt-button variant="secondary" :aria-expanded="showDetails ? 'true' : 'false'" @click="showDetails = !showDetails">
            {{ showDetails ? $t('s25Guard25.ui.band.hideLockDetails') : $t('s25Guard25.ui.band.lockDetails') }}
        </mt-button>
    </template>

    <div v-if="showCommands || showDetails" :class="variant === 'band' ? 's25-band__drawer' : 's25-strip__drawer'">
        <dl v-if="showDetails" class="s25-facts">
            <div><dt>{{ $t('s25Guard25.overview.status') }}</dt><dd><span :class="'s25-pill s25-pill--' + tone">{{ $t('s25Guard25.lock.state.' + lock.mode) }}</span> {{ $t('s25Guard25.lock.mode.' + lock.mode) }}</dd></div>
            <div><dt>{{ $t('s25Guard25.lock.adminEditing') }}</dt><dd>{{ lock.administrationEditing ? $t('s25Guard25.lock.allowed') : $t('s25Guard25.lock.blocked') }}</dd></div>
            <div><dt>{{ $t('s25Guard25.lock.apiWrites') }}</dt><dd>{{ lock.adminApiWrites ? $t('s25Guard25.lock.allowed') : $t('s25Guard25.lock.blocked') }}</dd></div>
            <div><dt>{{ $t('s25Guard25.lock.cliManagement') }}</dt><dd>{{ $t('s25Guard25.lock.allowed').replace(/\\s*\\(.*\\)/, '') }}</dd></div>
            <div><dt>{{ $t('s25Guard25.lock.source') }}</dt><dd>{{ $t('s25Guard25.lock.sources.' + lock.source) }}</dd></div>
            <div><dt>{{ $t('s25Guard25.lock.lastChange') }}</dt><dd>{{ lock.changedAt ? s25Date(lock.changedAt) + ' · ' + lock.changedBy : '—' }}</dd></div>
            <template v-if="lock.mode === 'temporary'">
                <div><dt>{{ $t('s25Guard25.lock.expires') }}</dt><dd>{{ s25Date(lock.expiresAt) }}</dd></div>
                <div><dt>{{ $t('s25Guard25.lock.remaining') }}</dt><dd><strong>{{ remainingText }}</strong></dd></div>
            </template>
            <div v-if="integrity"><dt>{{ $t('s25Guard25.lock.integrity') }}</dt><dd><span :class="'s25-pill s25-pill--' + integrityTone">{{ $t('s25Guard25.status.' + integrityTone) }}</span> {{ integrity.explanation }}</dd></div>
            <div><dt>{{ $t('s25Guard25.lock.recommendation') }}</dt><dd>{{ lock.recommendation }}</dd></div>
        </dl>
        <template v-if="showCommands">
            <p class="s25-muted" style="margin: 0;">{{ $t('s25Guard25.lock.commands') }}</p>
            <div class="s25-commands">
                <div v-for="item in commands" :key="item.key" class="s25-command">
                    <span class="s25-command__text"><span class="s25-command__label">{{ $t('s25Guard25.lock.cmd.' + item.key) }}</span><code>{{ item.command }}</code></span>
                    <button type="button" class="s25-icon-button" :aria-label="$t('s25Guard25.copy') + ': ' + $t('s25Guard25.lock.cmd.' + item.key)" @click="s25Copy(item.command)">
                        <mt-icon name="regular-copy" size="16px" aria-hidden="true" />
                    </button>
                </div>
            </div>
            <p class="s25-muted" style="margin: 0;">{{ $t('s25Guard25.lock.readOnlyCard') }}</p>
        </template>
    </div>
</section>`,
});
