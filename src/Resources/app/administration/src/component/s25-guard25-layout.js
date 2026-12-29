const ROUTE_FEATURES = {
    's25.guard25.scan': ['malware_scan'],
    's25.guard25.events': ['activity_log'],
    's25.guard25.notifications': ['email_alerts'],
    's25.guard25.scripts': ['script_monitoring'],
    's25.guard25.authentication': ['two_factor', 'ip_blocking', 'leaked_passwords'],
    's25.guard25.storefront': ['ip_blocking', 'firewall'],
    's25.guard25.configuration': [],
};

const licenseCache = { value: null };

Shopware.Component.register('s25-guard25-layout', {
    inject: ['acl', 's25Guard25ApiService'],
    data() {
        return { lockState: null, lockEnforced: true, license: licenseCache.value, ready: licenseCache.value !== null, loadedAt: Date.now(), now: Date.now(), timer: null };
    },
    computed: {
        groups() {
            return [
                ['monitor', [['scan', 's25.guard25.scan'], ['events', 's25.guard25.events'], ['notifications', 's25.guard25.notifications'], ['scripts', 's25.guard25.scripts']]],
                ['protect', [['authentication', 's25.guard25.authentication'], ['storefront', 's25.guard25.storefront'], ['configuration', 's25.guard25.configuration']]],
                ['account', [['license', 's25.guard25.license']]],
            ];
        },
        licenseActive() { return !!this.license?.active; },
        isLicensePage() { return this.$route.name === 's25.guard25.license'; },
        gate() {
            if (this.isLicensePage) return null;
            if (!this.license) return 'inactive';
            if (!this.licenseActive) return 'inactive';
            return this.routeAllowed(this.$route.name) ? null : 'feature';
        },
        gateFeature() {
            const first = (ROUTE_FEATURES[this.$route.name] || [])[0];
            return first ? this.$t(`s25Guard25.ui.features.${first}`) : '';
        },
        mode() {
            if (!this.lockState || !this.lockEnforced || !this.licenseActive) return null;
            return ['invalid', 'unavailable'].includes(this.lockState.source) ? 'invalid' : this.lockState.mode;
        },
        remaining() {
            const seconds = this.lockState?.remainingSeconds;
            if (seconds === null || seconds === undefined) return null;
            return Math.max(0, seconds - Math.floor((this.now - this.loadedAt) / 1000));
        },
        chip() {
            const tone = { locked: 'pass', temporary: 'warning', unlocked: 'critical', invalid: 'critical' }[this.mode];
            const icon = this.mode === 'locked' ? 'regular-lock' : (this.mode === 'invalid' ? 'regular-exclamation-circle' : 'regular-lock-open');
            const text = this.mode === 'temporary'
                ? this.$t('s25Guard25.ui.chip.temporary', { time: this.remaining === null ? '—' : this.s25Duration(this.remaining) })
                : this.$t(`s25Guard25.ui.chip.${this.mode}`);
            return { tone, icon, text };
        },
        showBanner() {
            return this.ready && !this.gate && ['unlocked', 'temporary'].includes(this.mode) && !['s25.guard25.configuration'].includes(this.$route.name);
        },
        expiresText() {
            return this.lockState?.expiresAt ? new Date(`${String(this.lockState.expiresAt).replace(' ', 'T')}Z`).toLocaleString() : '—';
        },
    },
    watch: {
        remaining(value) { if (value === 0) this.loadLock(); },
    },
    created() {
        this.loadLicense();
        this.timer = window.setInterval(() => { this.now = Date.now(); }, 1000);
    },
    beforeUnmount() { window.clearInterval(this.timer); },
    methods: {
        loadLock() {
            this.s25Guard25ApiService.get('config-lock')
                .then((data) => { this.lockState = data.lock; this.lockEnforced = data.enforced !== false; this.loadedAt = Date.now(); this.now = Date.now(); })
                .catch(() => { this.lockState = null; });
        },
        loadLicense() {
            return this.s25Guard25ApiService.get('license')
                .then((data) => { this.license = data; licenseCache.value = data; })
                .catch(() => { this.license = null; licenseCache.value = null; })
                .finally(() => { this.ready = true; this.loadLock(); });
        },
        routeAllowed(route) {
            const needed = ROUTE_FEATURES[route];
            if (!needed || needed.length === 0) return true;
            const features = this.license?.features || [];
            return needed.some(feature => features.includes(feature));
        },
        locked(route) {
            return this.ready && route !== 's25.guard25.license' && (!this.licenseActive || !this.routeAllowed(route));
        },
        s25Duration(seconds) {
            const h = Math.floor(seconds / 3600);
            const m = Math.floor((seconds % 3600) / 60);
            const s = seconds % 60;
            return `${h ? `${h}h ` : ''}${m}m ${String(s).padStart(2, '0')}s`;
        },
    },
    template: `
<sw-page class="s25-guard25">
    <template #smart-bar-header>
        <div class="s25-smart-title">
            <h2>{{ $t('s25Guard25.title') }}</h2>
            <span v-if="mode" :class="'s25-chip s25-chip--' + chip.tone" role="status">
                <mt-icon :name="chip.icon" size="14px" aria-hidden="true" />{{ chip.text }}
            </span>
        </div>
    </template>
    <template #smart-bar-actions>
        <slot v-if="ready && !gate" name="actions" />
    </template>
    <template #content>
        <sw-card-view>
            <div class="s25-shell">
                <nav class="s25-shell__nav" :aria-label="$t('s25Guard25.ui.navLabel')">
                    <div v-for="[group, items] in groups" :key="group" class="s25-nav__group">
                        <span class="s25-nav__label">{{ $t('s25Guard25.ui.groups.' + group) }}</span>
                        <router-link v-for="[key, route] in items" :key="key" :to="{ name: route }" class="s25-nav__item"
                            :aria-current="$route.name === route ? 'page' : null">
                            {{ $t('s25Guard25.tabs.' + key) }}
                            <mt-icon v-if="locked(route)" name="regular-lock" size="12px" :aria-label="$t('s25Guard25.ui.gate.notInPlan')" />
                        </router-link>
                    </div>
                </nav>
                <div class="s25-shell__main">
                    <div v-if="showBanner" :class="'s25-lock-banner' + (mode === 'temporary' ? ' s25-lock-banner--temporary' : '')" role="status">
                        <mt-icon name="regular-lock-open" size="18px" aria-hidden="true" />
                        <span class="s25-lock-banner__text">
                            <strong>{{ mode === 'temporary' ? $t('s25Guard25.ui.banner.temporary', { expires: expiresText }) : $t('s25Guard25.ui.banner.off') }}</strong>
                            {{ mode === 'temporary' ? $t('s25Guard25.ui.banner.lockOnServer') : $t('s25Guard25.ui.banner.recommend') }} <code class="s25-mono">bin/console solution25:guard25:config:lock</code>
                        </span>
                        <router-link :to="{ name: 's25.guard25.configuration' }">{{ $t('s25Guard25.ui.banner.viewStatus') }}</router-link>
                    </div>
                    <div v-if="!ready && !isLicensePage" class="s25-loader" role="status" :aria-label="$t('s25Guard25.ui.loading')">
                        <mt-loader size="40px" />
                    </div>
                    <section v-else-if="gate" class="s25-hero" role="status" aria-labelledby="s25-gate-title">
                        <div class="s25-page-head__text">
                            <s25-guard25-brand />
                            <h2 id="s25-gate-title">{{ gate === 'inactive' ? $t('s25Guard25.ui.gate.inactiveTitle') : $t('s25Guard25.ui.gate.featureTitle', { feature: gateFeature }) }}</h2>
                            <p>{{ gate === 'inactive' ? $t('s25Guard25.ui.gate.inactiveText') : $t('s25Guard25.ui.gate.featureText') }}</p>
                        </div>
                        <router-link :to="{ name: 's25.guard25.license' }" class="s25-btn s25-btn--white">{{ gate === 'inactive' ? $t('s25Guard25.ui.gate.openLicense') : $t('s25Guard25.ui.gate.viewLicense') }}</router-link>
                    </section>
                    <slot v-else />
                </div>
            </div>
        </sw-card-view>
    </template>
</sw-page>`,
});
