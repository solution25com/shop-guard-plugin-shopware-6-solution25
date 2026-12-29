const PORTAL_URL = 'https://my.solution25.com/';
const LEGAL_URL = 'https://my.solution25.com/legal/';
const PROTECTIONS = [
    'ip_blocking', 'leaked_passwords', 'activity_log', 'malware_scan', 'two_factor', 'security_scan', 'firewall', 'email_alerts',
    'vulnerability_alerts', 'security_reports', 'config_lock', 'cloud_check', 'offsite_log', 'offsite_alerts', 'ip_reputation', 'uptime_monitoring',
    'domain_monitoring', 'blocklist_monitoring', 'script_monitoring', 'alert_channels', 'virtual_patching',
];
const SERVICE_SECTIONS = {
    domain_monitoring: 'domain', blocklist_monitoring: 'blocklists', script_monitoring: 'scripts', alert_channels: 'alertChannels', virtual_patching: 'virtualPatches',
};
const AVAILABLE = PROTECTIONS;
const ALWAYS_INCLUDED = ['config_lock'];
const KEY_PATTERN = /^S25(-[A-Z0-9]+){3,}$/i;
const STATE_TONES = { active: 'ok', grace: 'warning', unreachable: 'warning' };
const RECONNECTABLE = ['disconnected', 'shop_limit_reached', 'inactive', 'unreachable', 'moved'];

Shopware.Component.register('s25-guard25-license', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    data() {
        return {
            license: null, key: '', consenting: false, newKey: '', busy: false, installed: false,
            confirm: null, password: '', code: '', portalUrl: PORTAL_URL, catalog: null, now: Date.now(), timer: null, cloud: null,
        };
    },
    computed: {
        canManage() { return this.acl.can('s25_guard25:update'); },
        state() { return this.license?.state || 'not_activated'; },
        active() { return !!this.license?.active; },
        stateTone() { return STATE_TONES[this.state] || 'critical'; },
        protections() {
            const features = this.license?.features || [];
            return PROTECTIONS.filter(id => features.includes(id)).map(id => ({ id, available: AVAILABLE.includes(id), ...this.serviceLine(id) }));
        },
        features() {
            const catalog = this.catalog?.available ? this.catalog.features : null;
            const included = catalog ? [...catalog.map(item => item.id), ...ALWAYS_INCLUDED] : PROTECTIONS;
            return PROTECTIONS.filter(id => included.includes(id)).map((id) => {
                const name = this.localized(catalog?.find(item => item.id === id)?.name);
                return { id, name: name || this.featureName(id), text: this.$t(`s25Guard25.ui.license.featureText.${id}`) };
            });
        },
        keyEntered() { return KEY_PATTERN.test(this.key.trim()); },
        portalHost() {
            try {
                return new URL(this.portalUrl).host;
            } catch (e) {
                return this.portalUrl;
            }
        },
        canInstall() { return this.canManage && !this.busy && this.key.trim().length >= 10; },
        legalLang() { return String(this.$i18n?.locale || '').toLowerCase() === 'de-de' ? 'de' : 'en'; },
        termsUrl() { return `${LEGAL_URL}terms-of-use?lang=${this.legalLang}`; },
        privacyUrl() { return `${LEGAL_URL}privacy?lang=${this.legalLang}`; },
        notice() {
            if (this.state === 'not_activated' || this.state === 'active' || !this.$te(`s25Guard25.ui.license.stateHelp.${this.state}`)) return null;
            const date = this.state === 'grace' ? this.license.graceUntil : this.license.tokenExpiresAt;
            return {
                tone: this.active ? 'warning' : 'error',
                text: this.$t(`s25Guard25.ui.license.stateHelp.${this.state}`, { date: this.s25Date(date) }),
                reconnect: this.canManage && RECONNECTABLE.includes(this.state),
                remove: this.canManage && !this.active && !!this.license?.keyHint,
            };
        },
        lastCheck() {
            const value = this.license?.lastCheckedAt;
            if (!value) return '—';
            const seconds = Math.max(1, Math.round((this.now - new Date(`${String(value).replace(' ', 'T')}Z`).getTime()) / 1000));
            const format = new Intl.RelativeTimeFormat(this.$i18n?.locale || undefined, { numeric: 'always' });
            if (seconds < 60) return format.format(-seconds, 'second');
            if (seconds < 3600) return format.format(-Math.round(seconds / 60), 'minute');
            if (seconds < 86400) return format.format(-Math.round(seconds / 3600), 'hour');
            return format.format(-Math.round(seconds / 86400), 'day');
        },
    },
    created() {
        this.load();
        this.timer = window.setInterval(() => { this.now = Date.now(); }, 15000);
    },
    beforeUnmount() { window.clearInterval(this.timer); },
    methods: {
        async load() {
            try {
                this.license = await this.s25Api('license');
                if (typeof this.license?.portalUrl === 'string' && /^https?:\/\//.test(this.license.portalUrl)) this.portalUrl = this.license.portalUrl;
            } catch (e) {
                this.s25Fail(e);
            }
            this.$refs.layout?.loadLicense();
            this.loadServices();
            this.loadFeatures();
        },
        async loadFeatures() {
            if (this.license?.active || this.catalog) return;
            try {
                this.catalog = await this.s25Api('license/plans');
            } catch (e) {
                this.catalog = { available: false, features: [] };
            }
        },
        localized(text) {
            if (!text) return '';
            const german = String(this.$i18n?.locale || '').toLowerCase().startsWith('de');
            return (german ? text.de : text.en) || text.en || '';
        },
        async loadServices() {
            if (!this.license?.active) {
                this.cloud = null;
                return;
            }
            try {
                this.cloud = await this.s25Api('license/services');
            } catch {
                this.cloud = null;
            }
        },
        serviceDate(value) {
            const date = value ? new Date(value) : null;
            return date && !Number.isNaN(date.getTime()) ? date.toLocaleString(this.$i18n?.locale || undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—';
        },
        serviceLine(id) {
            const services = this.cloud?.services;
            const local = this.cloud?.local || {};
            if (!this.cloud) return {};
            if (id === 'offsite_log' && local.offsiteLogEnabled === false) return { status: this.$t('s25Guard25.ui.license.service.offsiteLogOff'), alert: true };
            if (!this.cloud.reachable && ['offsite_log', 'offsite_alerts', 'uptime_monitoring', 'security_reports', 'vulnerability_alerts', ...Object.keys(SERVICE_SECTIONS)].includes(id)) {
                return { status: this.$t('s25Guard25.ui.license.service.unreachable') };
            }
            const t = (key, values = {}) => ({ status: this.$t(`s25Guard25.ui.license.service.${key}`, values) });
            if (id === 'offsite_log' && services?.offsiteLog) {
                const line = services.offsiteLog.events
                    ? t('offsiteLog', { count: services.offsiteLog.events, date: this.serviceDate(local.offsiteLastSyncAt || services.offsiteLog.lastEventAt) })
                    : t('offsiteLogPending');
                return local.offsiteFailed > 0
                    ? { status: `${line.status} · ${this.$t('s25Guard25.ui.license.service.offsiteLogFailed', { count: local.offsiteFailed })}`, alert: true }
                    : line;
            }
            if (id === 'offsite_alerts' && services?.alerts) {
                return services.alerts.fallback || !services.alerts.recipients?.length
                    ? t('alertsOwner')
                    : t('alerts', { recipients: services.alerts.recipients.join(', ') });
            }
            if (id === 'uptime_monitoring' && services?.uptime) {
                const uptime = services.uptime;
                if (uptime.state === 'up') return t(uptime.uptime7d === null ? 'uptimeUp' : 'uptimeUpPercent', { percent: uptime.uptime7d });
                if (uptime.state === 'down') return { ...t('uptimeDown', { date: this.serviceDate(uptime.since) }), alert: true };
                if (uptime.state === 'unmonitorable') return { ...t('uptimeUnmonitorable'), alert: true };
                return t('uptimePending');
            }
            if (id === 'security_reports' && services?.reports) {
                return services.reports.lastSentAt
                    ? t('reportLast', { date: this.serviceDate(services.reports.lastSentAt) })
                    : t('reportFirst', { date: this.serviceDate(services.reports.nextAt) });
            }
            if (id === 'vulnerability_alerts' && services?.vulnerabilities) {
                if (!services.vulnerabilities.checkedAt) return t('vulnerabilitiesPending');
                return services.vulnerabilities.affected
                    ? { ...t('vulnerabilities', { count: services.vulnerabilities.affected, date: this.serviceDate(services.vulnerabilities.checkedAt) }), alert: true }
                    : t('vulnerabilitiesNone', { date: this.serviceDate(services.vulnerabilities.checkedAt) });
            }
            if (id === 'ip_reputation' && local.reputationEntries !== null && local.reputationEntries !== undefined) {
                return local.reputationEntries ? t('reputation', { count: local.reputationEntries }) : t('reputationPending');
            }
            if (id === 'firewall' && local.rulesVersion === null) return { ...t('rulesPending'), alert: true };
            if (SERVICE_SECTIONS[id]) {
                const section = services?.[SERVICE_SECTIONS[id]];
                if (!section && id === 'virtual_patching' && Number.isInteger(local.virtualPatches)) return this.cloudFeatureLine(id, {}, local);
                return section ? this.cloudFeatureLine(id, section, local) : t('statusUnknown');
            }
            return {};
        },
        cloudFeatureLine(id, section, local) {
            const text = (key, values = {}) => this.$t(`s25Guard25.ui.license.service.${key}`, values);
            const date = value => this.serviceDate(value);
            if (id === 'domain_monitoring') {
                const parts = [];
                let alert = false;
                const certificate = section.certificate || {};
                if (['ok', 'expiring'].includes(certificate.state) && certificate.validTo) {
                    parts.push(text(certificate.state === 'ok' ? 'certificateOk' : 'certificateExpiring', { date: date(certificate.validTo), days: certificate.daysLeft ?? '?' }));
                    alert = certificate.state === 'expiring';
                } else if (['expired', 'invalid'].includes(certificate.state)) {
                    parts.push(text(`certificate_${certificate.state}`));
                    alert = true;
                } else {
                    parts.push(text('certificatePending'));
                }
                if (section.dns?.state === 'changed') {
                    parts.push(text('dnsChanged', { date: date(section.dns.changedAt) }));
                    alert = true;
                } else if (section.dns?.state === 'ok') {
                    parts.push(text('dnsOk'));
                }
                const registration = section.registration || {};
                if (['ok', 'expiring'].includes(registration.state) && registration.expiresAt) {
                    parts.push(text(registration.state === 'ok' ? 'registrationOk' : 'registrationExpiring', { date: date(registration.expiresAt), days: registration.daysLeft ?? '?' }));
                    alert = alert || registration.state === 'expiring';
                }
                return { status: parts.join(' · '), alert };
            }
            if (id === 'blocklist_monitoring') {
                if (section.state === 'listed') {
                    const lists = (section.lists || []).filter(list => list.state === 'listed').map(list => text(`list_${list.id}`)).join(', ');
                    return { status: text('blocklistListed', { lists }), alert: true };
                }
                return { status: section.state === 'clean' ? text('blocklistClean', { date: date(section.checkedAt) }) : text('blocklistPending') };
            }
            if (id === 'script_monitoring') {
                if (section.state === 'learning') return { status: text('scriptsLearning', { date: date(section.learningUntil) }) };
                if (section.state === 'alert') return { status: text('scriptsAlert', { count: section.newItems ?? '?' }), alert: true };
                if (section.state === 'ok') return { status: text('scriptsOk', { date: date(section.lastReportAt) }) };
                return { status: text('scriptsPending') };
            }
            if (id === 'alert_channels') {
                const channels = section.channels || [];
                if (!channels.length) return { status: text('channelsNone') };
                const lines = channels.map((channel) => {
                    const name = `${text(`channel_${channel.type}`)} (${channel.host || '—'})`;
                    if (channel.state === 'failing') return text('channelFailing', { name, error: channel.lastError || '—' });
                    if (channel.state === 'ok') return text('channelOk', { name, date: date(channel.lastDeliveredAt) });
                    return text('channelPending', { name });
                });
                return { status: lines.join(' · '), alert: channels.some(channel => channel.state === 'failing') };
            }
            if (id === 'virtual_patching') {
                const available = Number.isInteger(section.available) ? section.available : (Number.isInteger(section.active) ? section.active : null);
                const applied = Number.isInteger(local.virtualPatches) ? local.virtualPatches : null;
                if (available === null && applied === null) return { status: text('statusUnknown') };
                const parts = [];
                if (available !== null) parts.push(available ? text('patchesAvailable', { count: available }) : text('patchesNone'));
                if (applied !== null && (applied > 0 || available !== 0)) parts.push(text('patchesApplied', { count: applied, version: local.rulesVersion || '—' }));
                if (applied === null && available) parts.push(text('patchesNotApplied'));
                return { status: parts.join(' · '), alert: available > 0 && (applied === null || applied < available) };
            }
            return {};
        },
        async install() {
            if (!this.canInstall) return;
            if (this.license?.reauthRequired) {
                this.newKey = this.key;
                this.openConfirm('replace');
                this.consenting = true;
                return;
            }
            await this.activate(this.key, { shareUsageData: true }, true);
        },
        replace() {
            if (!this.canManage || this.busy || !this.newKey.trim()) return;
            if (this.license?.reauthRequired) {
                this.openConfirm('replace');
                return;
            }
            this.activate(this.newKey, {}, false);
        },
        openConfirm(kind) {
            this.password = '';
            this.code = '';
            this.confirm = kind;
        },
        closeConfirm() {
            this.confirm = null;
            this.consenting = false;
            this.password = '';
            this.code = '';
        },
        async submitConfirm() {
            const credentials = { password: this.password, code: this.code };
            if (this.confirm === 'disconnect') {
                await this.disconnect(credentials);
                return;
            }
            await this.activate(this.newKey, this.consenting ? { ...credentials, shareUsageData: true } : credentials, false);
        },
        async activate(key, extra, first) {
            this.busy = true;
            try {
                await this.s25Api('license/activate', { licenseKey: key, ...extra });
                this.key = '';
                this.newKey = '';
                this.closeConfirm();
                this.installed = first;
                if (!first) this.createNotificationSuccess({ message: this.$t('s25Guard25.ui.license.replaced') });
                await this.load();
            } catch (e) {
                this.licenseError(e);
            } finally {
                this.busy = false;
            }
        },
        async disconnect(credentials) {
            this.busy = true;
            try {
                await this.s25Api('license/deactivate', credentials);
                this.closeConfirm();
                this.installed = false;
                this.createNotificationSuccess({ message: this.$t('s25Guard25.ui.license.disconnected') });
                await this.load();
            } catch (e) {
                this.licenseError(e);
            } finally {
                this.busy = false;
            }
        },
        async check(reconnect = false) {
            this.busy = true;
            try {
                await this.s25Api('license/refresh', { reconnect });
                await this.load();
                this.createNotificationInfo({ message: this.$t('s25Guard25.ui.license.checked') });
            } catch (e) {
                this.s25Fail(e);
            } finally {
                this.busy = false;
            }
        },
        licenseError(e) {
            const code = e?.response?.data?.error;
            const key = `s25Guard25.ui.license.error.${code}`;
            if (code && this.$te(key)) {
                this.createNotificationError({ message: this.$t(key) });
                return;
            }
            this.s25Fail(e);
        },
        featureName(id) {
            return this.$t(`s25Guard25.ui.license.feature.${id}`);
        },
    },
    template: `
<s25-guard25-layout ref="layout">
    <div v-if="!license" class="s25-loader" role="status" :aria-label="$t('s25Guard25.ui.loading')"><mt-loader size="40px" /></div>

    <div v-else class="s25-lic">
        <div v-if="installed && active" class="s25-notice s25-notice--ok" role="status">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3.5 19 6v5.5c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V6z" /></svg>
            <span class="s25-notice__text">{{ $t('s25Guard25.ui.license.activated') }}</span>
        </div>
        <div v-if="notice" :class="'s25-notice s25-notice--' + notice.tone" role="status">
            <span class="s25-notice__text">{{ notice.text }}</span>
            <button v-if="notice.reconnect" type="button" class="s25-btn s25-btn--sm" :disabled="busy" @click="check(true)">{{ $t('s25Guard25.ui.license.reconnect') }}</button>
            <button v-if="notice.remove" type="button" class="s25-btn s25-btn--sm s25-btn--danger" :disabled="busy" @click="openConfirm('disconnect')">{{ $t('s25Guard25.ui.license.remove') }}</button>
        </div>

        <template v-if="!active">
            <section class="s25-hero" aria-labelledby="s25-lic-hero">
                <div class="s25-page-head__text">
                    <s25-guard25-brand />
                    <h1 id="s25-lic-hero">{{ $t('s25Guard25.ui.license.activateTitle') }}</h1>
                    <p>{{ $t('s25Guard25.ui.license.activateText') }}</p>
                </div>
            </section>

            <form v-if="canManage" class="s25-card" aria-labelledby="s25-lic-install" @submit.prevent="install">
                <h2 id="s25-lic-install">{{ $t('s25Guard25.ui.license.installTitle') }}</h2>
                <p>{{ $t('s25Guard25.ui.license.installText') }}</p>
                <label class="s25-lic__label" for="s25-lic-key">{{ $t('s25Guard25.ui.license.key') }}</label>
                <input id="s25-lic-key" v-model="key" class="s25-lic__input" type="text" autocomplete="off" spellcheck="false" :placeholder="$t('s25Guard25.ui.license.placeholder')">
                <div v-if="!keyEntered" class="s25-lic__nokey">
                    <div>
                        <b>{{ $t('s25Guard25.ui.license.noKeyTitle') }}</b>
                        <span>{{ $t('s25Guard25.ui.license.noKeyText', { host: portalHost }) }}</span>
                    </div>
                    <a class="s25-btn s25-btn--primary" :href="portalUrl" target="_blank" rel="noopener">
                        {{ $t('s25Guard25.ui.license.getKey') }}
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 5h5v5" /><path d="M19 5l-8 8" /><path d="M18 14v4a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h4" /></svg>
                    </a>
                </div>
                <div class="s25-lic__data">
                    <b>{{ $t('s25Guard25.ui.license.consentIntro') }}</b>
                    <ul>
                        <li v-for="item in ['consentShop', 'consentVersions', 'consentCounts']" :key="item">
                            <svg class="s25-check" width="18" height="18" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" /><path d="M7.5 12.3l3 3 6-6.3" /></svg>
                            <span>{{ $t('s25Guard25.ui.license.' + item) }}</span>
                        </li>
                    </ul>
                    <p>{{ $t('s25Guard25.ui.license.consentNever') }}</p>
                </div>
                <p class="s25-lic__legal">
                    {{ $t('s25Guard25.ui.license.legalBefore') }} <a :href="termsUrl" target="_blank" rel="noopener">{{ $t('s25Guard25.ui.license.legalTerms') }}</a> {{ $t('s25Guard25.ui.license.legalAnd') }} <a :href="privacyUrl" target="_blank" rel="noopener">{{ $t('s25Guard25.ui.license.legalPrivacy') }}</a>{{ $t('s25Guard25.ui.license.legalAfter') }}
                </p>
                <button type="submit" class="s25-btn s25-btn--primary s25-lic__install" :aria-disabled="canInstall ? 'false' : 'true'">{{ $t('s25Guard25.ui.license.install') }}</button>
            </form>

            <section class="s25-card" aria-labelledby="s25-lic-features">
                <h2 id="s25-lic-features">{{ $t('s25Guard25.ui.license.featuresTitle') }}</h2>
                <div v-if="!catalog" class="s25-loader" role="status" :aria-label="$t('s25Guard25.ui.loading')"><mt-loader size="32px" /></div>
                <ul v-else class="s25-lic__features">
                    <li v-for="item in features" :key="item.id">
                        <svg class="s25-check" width="18" height="18" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" /><path d="M7.5 12.3l3 3 6-6.3" /></svg>
                        <div><b>{{ item.name }}</b><span>{{ item.text }}</span></div>
                    </li>
                </ul>
            </section>
        </template>

        <template v-else>
            <section class="s25-hero" aria-labelledby="s25-lic-hero">
                <div class="s25-page-head__text">
                    <s25-guard25-brand />
                    <h1 id="s25-lic-hero">{{ $t('s25Guard25.ui.license.activeTitle') }}</h1>
                    <p>{{ $t('s25Guard25.ui.license.activeText') }}</p>
                </div>
            </section>

            <div class="s25-lic__grid">
                <div>
                    <section class="s25-card" aria-labelledby="s25-lic-details">
                        <h2 id="s25-lic-details">{{ $t('s25Guard25.ui.license.details') }}</h2>
                        <dl class="s25-lic__dl">
                            <dt>{{ $t('s25Guard25.ui.license.status') }}</dt>
                            <dd><span :class="'s25-lic__state s25-lic__state--' + stateTone"><i></i>{{ $t('s25Guard25.ui.license.state.' + state) }}</span></dd>
                            <template v-if="license.licensedTo"><dt>{{ $t('s25Guard25.ui.license.licensedTo') }}</dt><dd>{{ license.licensedTo }}</dd></template>
                            <dt>{{ $t('s25Guard25.ui.license.keyHint') }}</dt><dd><code>{{ license.keyHint }}</code></dd>
                            <dt>{{ $t('s25Guard25.ui.license.lastCheck') }}</dt><dd>{{ lastCheck }}</dd>
                            <template v-if="license.instanceId"><dt>{{ $t('s25Guard25.ui.license.instanceId') }}</dt><dd><code>{{ license.instanceId }}</code></dd></template>
                        </dl>
                        <div v-if="canManage" class="s25-lic__buttons">
                            <button type="button" class="s25-btn s25-btn--primary" :disabled="busy" @click="check(false)">{{ $t('s25Guard25.ui.license.checkNow') }}</button>
                            <button type="button" class="s25-btn s25-btn--danger" :disabled="busy" @click="openConfirm('disconnect')">{{ $t('s25Guard25.ui.license.disconnect') }}</button>
                            <a class="s25-btn" :href="portalUrl" target="_blank" rel="noopener">
                                {{ $t('s25Guard25.ui.license.manage') }}
                                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 5h5v5" /><path d="M19 5l-8 8" /><path d="M18 14v4a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h4" /></svg>
                            </a>
                        </div>
                    </section>

                    <form v-if="canManage" class="s25-card" aria-labelledby="s25-lic-change" @submit.prevent="replace">
                        <h2 id="s25-lic-change">{{ $t('s25Guard25.ui.license.replaceTitle') }}</h2>
                        <p>{{ $t('s25Guard25.ui.license.replaceText') }}</p>
                        <div class="s25-lic__row">
                            <input v-model="newKey" class="s25-lic__input" type="text" autocomplete="off" spellcheck="false" :aria-label="$t('s25Guard25.ui.license.key')" :placeholder="$t('s25Guard25.ui.license.placeholder')">
                            <button type="submit" class="s25-btn" :disabled="busy || !newKey.trim()">{{ $t('s25Guard25.ui.license.replace') }}</button>
                        </div>
                    </form>
                </div>

                <section class="s25-card" aria-labelledby="s25-lic-protection">
                    <h2 id="s25-lic-protection">{{ $t('s25Guard25.ui.license.protectionTitle') }}</h2>
                    <p>{{ $t('s25Guard25.ui.license.protectionText') }}</p>
                    <ul class="s25-lic__protection">
                        <li v-for="item in protections" :key="item.id">
                            <svg :class="'s25-check s25-check--solid' + (item.available ? '' : ' is-soon')" width="20" height="20" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" /><path d="M7.5 12.3l3 3 6-6.3" /></svg>
                            <div class="s25-lic__feature">
                                {{ featureName(item.id) }}
                                <small v-if="item.status" :class="{ 'is-alert': item.alert }">{{ item.status }}</small>
                            </div>
                            <span :class="item.available ? '' : 'is-soon'">{{ item.available ? $t('s25Guard25.ui.license.on') : $t('s25Guard25.ui.license.soon') }}</span>
                        </li>
                    </ul>
                </section>
            </div>
        </template>
    </div>

    <sw-modal v-if="confirm" class="s25-modal" :title="$t('s25Guard25.ui.license.confirmTitle')" variant="small" @modal-close="closeConfirm">
        <form class="s25-modal__body" @submit.prevent="submitConfirm">
            <p>{{ confirm === 'disconnect' ? $t('s25Guard25.ui.license.confirmDisconnect') : $t('s25Guard25.ui.license.confirmReplace') }}</p>
            <mt-password-field v-model="password" :label="$t('s25Guard25.ui.license.password')" autocomplete="current-password" />
            <mt-text-field v-if="license && license.codeRequired" v-model="code" :label="$t('s25Guard25.ui.license.otp')" autocomplete="one-time-code" />
        </form>
        <template #modal-footer>
            <mt-button size="small" variant="secondary" @click="closeConfirm">{{ $t('global.default.cancel') }}</mt-button>
            <mt-button size="small" :variant="confirm === 'disconnect' ? 'critical' : 'primary'" :disabled="busy || !password" :is-loading="busy" @click="submitConfirm">
                {{ confirm === 'disconnect' ? $t('s25Guard25.ui.license.disconnect') : $t('s25Guard25.ui.license.replace') }}
            </mt-button>
        </template>
    </sw-modal>
</s25-guard25-layout>`,
});
