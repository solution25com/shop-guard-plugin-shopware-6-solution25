import QRCode from 'qrcode';

// The signed-in user's own second factor: enroll, regenerate codes, disable.
Shopware.Component.register('s25-guard25-my-two-factor', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    emits: ['code'],
    data() {
        return { status: null, enrollment: null, qr: '', code: '', recoveryCodes: [], busy: false };
    },
    created() {
        this.load();
    },
    watch: {
        code(value) { this.$emit('code', value); },
    },
    methods: {
        async load() {
            try { this.status = await this.s25Api('2fa/status'); } catch (e) { this.s25Fail(e); }
        },
        async run(action) {
            if (this.busy) return;
            this.busy = true;
            try { await action(); } catch (e) { this.s25Fail(e); } finally { this.code = ''; this.busy = false; }
        },
        start() {
            return this.run(async () => {
                this.enrollment = await this.s25Api('2fa/enroll', {});
                this.qr = await QRCode.toDataURL(this.enrollment.uri, { width: 220, margin: 2 });
            });
        },
        confirm() {
            return this.run(async () => {
                const result = await this.s25Api('2fa/confirm', { code: this.code, refreshToken: this.loginService.getBearerAuthentication('refresh') });
                this.recoveryCodes = result.recoveryCodes;
                this.enrollment = null;
                this.qr = '';
                await this.load();
            });
        },
        regenerate() {
            return this.run(async () => {
                this.recoveryCodes = (await this.s25Api('2fa/recovery-codes', { code: this.code })).recoveryCodes;
                await this.load();
            });
        },
        disable() {
            return this.run(async () => {
                await this.s25Api('2fa/disable', { code: this.code });
                this.createNotificationSuccess({ message: this.$t('s25Guard25.me.disabledNotice') });
                await this.load();
            });
        },
        download() {
            const link = document.createElement('a');
            link.href = URL.createObjectURL(new Blob([`${this.recoveryCodes.join('\n')}\n`], { type: 'text/plain' }));
            link.download = 'shopware-recovery-codes.txt';
            link.click();
            URL.revokeObjectURL(link.href);
        },
    },
    template: `
<section class="s25-panel s25-panel__body s25-twofa s25-guard25-my-two-factor" aria-labelledby="s25-twofa-title">
    <div class="s25-twofa__head">
        <span :class="'s25-icon-tile s25-icon-tile--lg s25-icon-tile--' + (status && status.enrolled ? 'pass' : 'warning')"><mt-icon name="regular-shield" size="20px" aria-hidden="true" /></span>
        <div style="flex: 1 1 0; min-width: 160px;">
            <h3 id="s25-twofa-title">{{ $t('s25Guard25.me.title') }}</h3>
            <p v-if="status">{{ $t(status.enrolled ? 's25Guard25.me.enabled' : 's25Guard25.me.notEnrolled') }}<template v-if="status.enrolled"> · {{ $t('s25Guard25.ui.auth.since') }}</template></p>
        </div>
        <span v-if="status" :class="'s25-pill s25-pill--' + (status.enrolled ? 'pass' : (status.required ? 'critical' : 'neutral'))">
            {{ status.enrolled ? $t('s25Guard25.users.enabled') : $t('s25Guard25.users.notEnrolled') }}
        </span>
    </div>
    <template v-if="status">
        <div v-if="status.enrolled" class="s25-twofa__stats">
            <div><span>{{ $t('s25Guard25.ui.auth.codesLeft') }}</span><strong>{{ status.recoveryCodesLeft }}</strong></div>
            <div><span>{{ $t('s25Guard25.ui.auth.policy') }}</span><strong style="font-size: 15px; font-weight: 600;">{{ status.required ? $t('s25Guard25.ui.auth.policyRequired') : $t('s25Guard25.ui.auth.policyOptional') }}</strong></div>
        </div>
        <mt-banner v-if="!status.enrolled && status.required" variant="attention">
            {{ status.graceDeadline ? $t('s25Guard25.reminder.message', { deadline: s25Date(status.graceDeadline) }) : $t('s25Guard25.me.requiredNow') }}
        </mt-banner>
        <mt-banner v-if="status.enrolled && status.recoveryCodesLeft <= 2" variant="attention">{{ $t('s25Guard25.me.lowCodes') }}</mt-banner>
    </template>
    <div v-if="recoveryCodes.length" style="display: flex; flex-direction: column; gap: 12px;">
        <mt-banner variant="attention">{{ $t('s25Guard25.me.saveCodes') }}</mt-banner>
        <pre class="s25-twofa__codes">{{ recoveryCodes.join('\\n') }}</pre>
        <div class="s25-twofa__actions">
            <mt-button variant="secondary" @click="download">{{ $t('s25Guard25.me.download') }}</mt-button>
            <mt-button variant="primary" @click="recoveryCodes = []">{{ $t('s25Guard25.me.savedCodes') }}</mt-button>
        </div>
    </div>
    <template v-else-if="status">
        <div v-if="enrollment" class="s25-twofa__enroll">
            <img v-if="qr" :src="qr" :alt="$t('s25Guard25.me.qr')" width="220" height="220">
            <div style="flex: 1; min-width: 220px;">
                <p>{{ $t('s25Guard25.me.scan') }}</p>
                <p>{{ $t('s25Guard25.me.manualKey') }}</p>
                <code class="s25-code" style="word-break: break-all;">{{ enrollment.secret }}</code>
            </div>
        </div>
        <div class="s25-twofa__actions">
            <div v-if="enrollment || status.enrolled" style="flex: 1 1 220px;">
                <mt-text-field v-model="code" :label="$t('s25Guard25.me.code')" :help-text="$t('s25Guard25.me.codeHelp')" autocomplete="one-time-code" />
            </div>
            <mt-button v-if="!status.enrolled && !enrollment" variant="primary" :disabled="busy" @click="start">{{ $t('s25Guard25.me.enroll') }}</mt-button>
            <mt-button v-if="enrollment" variant="primary" :disabled="busy || !code" @click="confirm">{{ $t('s25Guard25.me.confirm') }}</mt-button>
            <template v-if="status.enrolled">
                <mt-button variant="secondary" :disabled="busy || !code" @click="regenerate">{{ $t('s25Guard25.me.regenerate') }}</mt-button>
                <mt-button v-if="!status.required" variant="critical" :disabled="busy || !code" @click="disable">{{ $t('s25Guard25.me.disable') }}</mt-button>
            </template>
        </div>
    </template>
</section>`,
});

Shopware.Component.register('s25-guard25-profile-two-factor', {
    template: '<div class="s25-guard25-profile-two-factor"><s25-guard25-my-two-factor /><s25-guard25-sessions style="margin-top: 24px;" /></div>',
});
