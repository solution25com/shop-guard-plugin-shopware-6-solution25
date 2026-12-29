const TONE = { protected: 'pass', warning: 'warning', critical: 'critical', disabled: 'neutral', inactive: 'neutral', info: 'info' };

Shopware.Component.register('s25-guard25-configuration', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    data() {
        return { data: null, loading: true, saving: false, draft: {}, open: {}, category: null, term: '', filter: 'all' };
    },
    computed: {
        categories() { return this.data?.categories || []; },
        current() { return this.categories.find(c => c.id === this.category) || this.categories[0] || null; },
        allFields() { return this.categories.flatMap(c => c.fields.map(f => ({ ...f, category: c.id }))); },
        filtering() { return this.term.trim() !== '' || this.filter !== 'all'; },
        visibleFields() {
            if (!this.filtering) return this.current ? this.current.fields.map(f => ({ ...f, category: this.current.id })) : [];
            const term = this.term.trim().toLowerCase();
            return this.allFields.filter(f => this.matchesFilter(f, this.filter) && (!term
                || [this.label(f), f.key, f.name, f.description].some(text => String(text || '').toLowerCase().includes(term))));
        },
        filterCounts() {
            return Object.fromEntries(['all', 'attention', 'off', 'changed'].map(key => [key, this.allFields.filter(f => this.matchesFilter(f, key)).length]));
        },
        changed() {
            const out = {};
            this.allFields.forEach((f) => {
                if (Object.prototype.hasOwnProperty.call(this.draft, f.name) && JSON.stringify(this.draft[f.name]) !== JSON.stringify(f.value)) {
                    out[f.name] = this.draft[f.name];
                }
            });
            return out;
        },
        changedCount() { return Object.keys(this.changed).length; },
        countByStatus() {
            return (category) => {
                const counts = {};
                category.fields.forEach((f) => { counts[f.status] = (counts[f.status] || 0) + 1; });
                return counts;
            };
        },
    },
    created() { this.load(); },
    methods: {
        async load() {
            this.loading = true;
            try {
                this.data = await this.s25Api('configuration');
                this.draft = {};
                this.data.categories.forEach(c => c.fields.forEach((f) => { this.draft[f.name] = f.value; }));
                const requested = this.$route?.query?.category;
                if (!this.category && requested && this.data.categories.some(c => c.id === requested)) this.category = requested;
                if (!this.category && this.data.categories.length) this.category = this.data.categories[0].id;
            } catch (e) { this.s25Fail(e); } finally { this.loading = false; }
        },
        async save() {
            if (!this.changedCount) {
                this.createNotificationInfo({ message: this.$t('s25Guard25.config.noChanges') });
                return;
            }
            this.saving = true;
            try {
                this.data = await this.s25Api('configuration', { values: this.changed });
                this.createNotificationSuccess({ message: this.$t('s25Guard25.config.saved') });
                await this.load();
            } catch (e) {
                const code = this.s25LockErrorCode(e);
                if (code === 'SOLUTION25_GUARD25_CONFIGURATION_LOCKED') {
                    this.createNotificationError({ message: this.$t('s25Guard25.lock.expiredWhileEditing') });
                    await this.load();
                } else {
                    const detail = e?.response?.data?.errors?.[0]?.detail;
                    detail ? this.createNotificationError({ message: detail }) : this.s25Fail(e);
                }
            } finally { this.saving = false; }
        },
        discard() { this.load(); },
        matchesFilter(field, filter) {
            if (field.available === false && ['attention', 'off'].includes(filter)) return false;
            if (filter === 'attention') return ['warning', 'critical'].includes(field.status);
            if (filter === 'off') return ['disabled', 'inactive'].includes(field.status);
            if (filter === 'changed') return JSON.stringify(field.value) !== JSON.stringify(field.default);
            return true;
        },
        clearFilters() { this.term = ''; this.filter = 'all'; },
        isEdited(field) { return Object.prototype.hasOwnProperty.call(this.changed, field.name); },
        tone(field) { return TONE[field.status] || 'neutral'; },
        readOnlyReason(field) {
            if (field.source === 'static') return this.$t('s25Guard25.config.readOnlyStatic');
            if (!this.data.lock.writable) return this.$t('s25Guard25.config.readOnlyLocked');
            return this.$t('s25Guard25.config.readOnlyRole');
        },
        display(value) {
            if (value === true) return this.$t('s25Guard25.config.yes');
            if (value === false) return this.$t('s25Guard25.config.no');
            if (value === null || value === '') return this.$t('s25Guard25.config.empty');
            return String(value);
        },
        range(field) {
            if (field.range) return `${field.range[0]} – ${field.range[1]}`;
            if (field.options?.length) return field.options.map(o => o.id).join(', ');
            return field.type === 'bool' ? 'true / false' : '—';
        },
        selectOptions(field) { return field.options.map(o => ({ value: o.id, label: o.name })); },
        label(field) {
            const locale = Shopware.Store.get('session').currentLocale || 'en-GB';
            return locale.startsWith('de') && field.labelDe ? field.labelDe : field.label;
        },
    },
    template: `
<s25-guard25-layout>
    <sw-loader v-if="loading && !data" />
    <template v-if="data">
        <div class="s25-page-head">
            <div class="s25-page-head__text">
                <s25-guard25-brand />
                <h2>{{ $t('s25Guard25.config.title') }}</h2>
                <p>{{ $t('s25Guard25.ui.config.subtitle') }} <span class="s25-muted">{{ $t('s25Guard25.config.protections', data.protections) }}</span></p>
            </div>
        </div>

        <s25-guard25-config-protection :lock="data.lock" :integrity="data.integrity" variant="strip" @expired="load" />
        <mt-banner v-if="data.salesChannelOverrides.length" variant="critical">{{ $t('s25Guard25.config.overrides', { keys: data.salesChannelOverrides.join(', ') }) }}</mt-banner>

        <div class="s25-toolbar">
            <label class="s25-search">
                <mt-icon name="regular-search" size="16px" aria-hidden="true" />
                <span class="s25-sr">{{ $t('s25Guard25.ui.config.search') }}</span>
                <input v-model="term" type="search" :placeholder="$t('s25Guard25.ui.config.searchPlaceholder', { count: allFields.length })">
            </label>
            <div class="s25-segmented" role="group" :aria-label="$t('s25Guard25.ui.config.filterLabel')">
                <button v-for="key in ['all', 'attention', 'off', 'changed']" :key="key" type="button" :aria-pressed="filter === key ? 'true' : 'false'" @click="filter = key">
                    {{ $t('s25Guard25.ui.config.filters.' + key) }} {{ filterCounts[key] }}
                </button>
            </div>
        </div>

        <div class="s25-config">
            <nav class="s25-panel s25-config__nav" :aria-label="$t('s25Guard25.config.categoryNav')">
                <button v-for="c in categories" :key="c.id" type="button" class="s25-config__nav-item"
                    :class="{ 'is-active': !filtering && current && current.id === c.id }"
                    :aria-current="!filtering && current && current.id === c.id ? 'true' : null" @click="category = c.id; clearFilters()">
                    <span>{{ $t('s25Guard25.config.categories.' + c.id) }}</span>
                    <span class="s25-config__nav-meta">
                        <span v-if="countByStatus(c).critical" class="s25-config__marker s25-config__marker--critical" :title="countByStatus(c).critical + ' ' + $t('s25Guard25.status.critical')"></span>
                        <span v-else-if="countByStatus(c).warning" class="s25-config__marker s25-config__marker--warning" :title="countByStatus(c).warning + ' ' + $t('s25Guard25.status.warning')"></span>
                        {{ c.fields.length }}
                    </span>
                </button>
            </nav>

            <section class="s25-panel s25-config__fields s25-config-fields" aria-labelledby="s25-config-cat">
                <div class="s25-panel__head" style="display: block;">
                    <h3 id="s25-config-cat" class="s25-panel__title" style="font-size: 18px;">
                        {{ filtering ? $t('s25Guard25.ui.config.results') + ' · ' + visibleFields.length : $t('s25Guard25.config.categories.' + current.id) }}
                    </h3>
                    <p v-if="!filtering" class="s25-panel__sub">{{ $t('s25Guard25.config.categoryHelp.' + current.id) }}</p>
                    <p v-if="!data.canEdit" class="s25-config__notice">
                        <mt-icon name="regular-lock" size="14px" aria-hidden="true" />
                        {{ data.lock.writable ? $t('s25Guard25.ui.config.readOnlyRole') : $t('s25Guard25.ui.config.readOnlyLocked') }}
                    </p>
                </div>

                <div v-if="filtering && !visibleFields.length" class="s25-empty">
                    {{ $t('s25Guard25.ui.config.noResults') }} <button type="button" class="s25-link" @click="clearFilters">{{ $t('s25Guard25.ui.config.clear') }}</button>
                </div>

                <div v-for="field in visibleFields" :key="field.name" class="s25-setting s25-field" :class="['s25-field--' + field.status, { 'is-open': open[field.name], 'is-edited': isEdited(field) }]">
                    <p v-if="filtering" class="s25-setting__category">{{ $t('s25Guard25.config.categories.' + field.category) }}</p>
                    <div class="s25-setting__row">
                        <div class="s25-setting__text">
                            <div class="s25-setting__title">
                                <span :class="'s25-dot s25-dot--' + tone(field)" aria-hidden="true"></span>
                                <strong>{{ label(field) }}</strong>
                                <span v-if="field.available === false" class="s25-pill s25-pill--neutral" :title="$t('s25Guard25.ui.config.notInPlanHint')">
                                    <mt-icon name="regular-lock-s" size="10px" aria-hidden="true" /> {{ $t('s25Guard25.ui.config.notInPlan') }}
                                </span>
                                <template v-else>
                                    <span :class="'s25-pill s25-pill--' + tone(field)">{{ $t('s25Guard25.status.' + field.status) }}</span>
                                    <span v-if="isEdited(field)" class="s25-pill s25-pill--info">{{ $t('s25Guard25.ui.config.edited') }}</span>
                                    <span v-if="!field.editable" class="s25-pill s25-pill--neutral" :title="readOnlyReason(field)">
                                        <mt-icon name="regular-lock-s" size="10px" aria-hidden="true" /> {{ $t('s25Guard25.status.readOnly') }}
                                    </span>
                                </template>
                            </div>
                            <p class="s25-setting__desc">
                                {{ field.description }}
                                <template v-if="isEdited(field)"> · {{ $t('s25Guard25.ui.config.was', { value: field.sensitive ? '••••' : display(field.value) }) }}</template>
                                <template v-else-if="field.status === 'warning' || field.status === 'critical'"> · {{ $t('s25Guard25.ui.config.recommendedValue', { value: display(field.recommended) }) }}</template>
                            </p>
                        </div>
                        <div v-if="field.available === false" class="s25-setting__control s25-field__control">
                            <strong>{{ field.sensitive ? (field.hasValue ? '••••' : display(null)) : display(field.value) }}</strong>
                            <p class="s25-setting__static">{{ $t('s25Guard25.ui.config.notInPlanHint') }}</p>
                        </div>
                        <div v-else class="s25-setting__control s25-field__control" :title="field.editable ? null : readOnlyReason(field)">
                            <mt-switch v-if="field.type === 'bool'" v-model="draft[field.name]" :label="display(draft[field.name])" :disabled="!field.editable" :name="'s25-' + field.name" />
                            <mt-number-field v-else-if="field.type === 'int'" v-model="draft[field.name]" number-type="int" :min="field.range ? field.range[0] : undefined" :max="field.range ? field.range[1] : undefined" :disabled="!field.editable" :name="'s25-' + field.name" />
                            <mt-select v-else-if="field.type === 'single-select'" v-model="draft[field.name]" :options="selectOptions(field)" :disabled="!field.editable" :name="'s25-' + field.name" />
                            <mt-textarea v-else-if="field.type === 'textarea'" v-model="draft[field.name]" :disabled="!field.editable" :name="'s25-' + field.name" />
                            <mt-password-field v-else-if="field.type === 'password'" v-model="draft[field.name]" :disabled="!field.editable" :name="'s25-' + field.name" autocomplete="off"
                                :placeholder="field.sensitive && field.hasValue ? '••••••••' : ''" />
                            <mt-text-field v-else v-model="draft[field.name]" :disabled="!field.editable" :name="'s25-' + field.name" />
                            <p v-if="!field.editable && field.source === 'static'" class="s25-setting__static">{{ readOnlyReason(field) }}</p>
                        </div>
                        <button type="button" class="s25-icon-button s25-icon-button--ghost" :aria-expanded="open[field.name] ? 'true' : 'false'"
                            :aria-label="(open[field.name] ? $t('s25Guard25.ui.config.hideDetails') : $t('s25Guard25.ui.config.showDetails')) + ': ' + label(field)"
                            @click="open[field.name] = !open[field.name]">
                            <mt-icon :name="open[field.name] ? 'regular-chevron-up-xs' : 'regular-chevron-down-xs'" size="16px" aria-hidden="true" />
                        </button>
                    </div>
                    <div v-if="open[field.name]" class="s25-setting__details s25-field__details">
                        <p v-if="field.impact" class="s25-setting__impact"><strong>{{ $t('s25Guard25.ui.config.ifOff') }}</strong> {{ field.impact }}</p>
                        <dl class="s25-facts">
                            <div><dt>{{ $t('s25Guard25.config.current') }}</dt><dd><strong>{{ field.sensitive ? '••••' : display(field.value) }}</strong></dd></div>
                            <div><dt>{{ $t('s25Guard25.config.default') }}</dt><dd>{{ display(field.default) }}</dd></div>
                            <div><dt>{{ $t('s25Guard25.config.recommended') }}</dt><dd>{{ display(field.recommended) }}</dd></div>
                            <div><dt>{{ $t('s25Guard25.config.type') }}</dt><dd>{{ field.type }}</dd></div>
                            <div><dt>{{ $t('s25Guard25.config.range') }}</dt><dd>{{ range(field) }}</dd></div>
                            <div><dt>{{ $t('s25Guard25.config.scope') }}</dt><dd>{{ $t('s25Guard25.config.global') }}</dd></div>
                            <div><dt>{{ $t('s25Guard25.config.source') }}</dt><dd>{{ $t('s25Guard25.config.sources.' + field.source) }}</dd></div>
                            <div><dt>{{ $t('s25Guard25.config.depends') }}</dt><dd>{{ field.depends.length ? field.depends.join(', ') : '—' }}</dd></div>
                        </dl>
                        <div class="s25-setting__keys">
                            <div class="s25-command">
                                <span class="s25-command__text"><span class="s25-command__label">{{ $t('s25Guard25.ui.config.technicalKey') }}</span><code>{{ field.key }}</code></span>
                                <button type="button" class="s25-icon-button" :aria-label="$t('s25Guard25.copy') + ': ' + $t('s25Guard25.ui.config.technicalKey')" @click="s25Copy(field.key)"><mt-icon name="regular-copy" size="16px" aria-hidden="true" /></button>
                            </div>
                            <div class="s25-command s25-command--dark">
                                <span class="s25-command__text"><span class="s25-command__label">{{ $t('s25Guard25.ui.config.changeOnServer') }}</span><code>{{ field.cli }}</code></span>
                                <button type="button" class="s25-icon-button" :aria-label="$t('s25Guard25.copy') + ': ' + $t('s25Guard25.ui.config.changeOnServer')" @click="s25Copy(field.cli)"><mt-icon name="regular-copy" size="16px" aria-hidden="true" /></button>
                            </div>
                        </div>
                    </div>
                </div>

                <div v-if="data.canEdit && changedCount" class="s25-savebar s25-config__actions" role="region" :aria-label="$tc('s25Guard25.ui.config.unsaved', changedCount, { count: changedCount })">
                    <span class="s25-savebar__text">
                        <strong>{{ $tc('s25Guard25.ui.config.unsaved', changedCount, { count: changedCount }) }}</strong> · {{ $t('s25Guard25.ui.config.saveHint') }}
                    </span>
                    <span class="s25-savebar__buttons">
                        <mt-button variant="secondary" :disabled="saving" @click="discard">{{ $t('s25Guard25.config.discard') }}</mt-button>
                        <mt-button variant="primary" :is-loading="saving" @click="save">{{ $t('s25Guard25.config.save') }} ({{ changedCount }})</mt-button>
                    </span>
                </div>
            </section>
        </div>
    </template>
</s25-guard25-layout>`,
});
