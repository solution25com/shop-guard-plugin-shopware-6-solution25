Shopware.Component.register('s25-guard25-sessions', {
    mixins: [Shopware.Mixin.getByName('s25-guard25')],
    emits: ['ended'],
    props: {
        userId: { type: String, required: false, default: null },
        bare: { type: Boolean, required: false, default: false },
    },
    data() {
        return { sessions: [], loaded: false, busy: false };
    },
    computed: {
        others() { return this.sessions.filter(session => !session.current); },
        canEnd() { return this.userId === null || this.acl.can('user:update'); },
    },
    created() {
        this.load();
    },
    methods: {
        async load() {
            try {
                this.sessions = (await this.s25Api(this.userId ? `sessions/user/${this.userId}` : 'sessions')).data;
            } catch (e) { this.s25Fail(e); } finally { this.loaded = true; }
        },
        async run(action) {
            if (this.busy) return;
            this.busy = true;
            try { await action(); await this.load(); } catch (e) { this.s25Fail(e); } finally { this.busy = false; }
        },
        end(session) {
            return this.run(async () => {
                if (this.userId) await this.s25Api(`sessions/user/${this.userId}/end`, { sessionId: session.id });
                else await this.s25Api(`sessions/${session.id}/end`, {});
                this.createNotificationSuccess({ message: this.$t('s25Guard25.ui.sessions.ended') });
            });
        },
        endOthers() {
            return this.run(async () => {
                const result = await this.s25Api(this.userId ? `sessions/user/${this.userId}/end` : 'sessions/end-others', {});
                this.createNotificationSuccess({ message: this.$tc('s25Guard25.ui.sessions.endedCount', result.ended, { count: result.ended }) });
                this.$emit('ended', result.ended);
            });
        },
    },
    template: `
<section :class="bare ? 's25-guard25-sessions' : 's25-panel s25-guard25-sessions'" aria-labelledby="s25-sessions-title">
    <div v-if="!bare" class="s25-panel__head">
        <div style="flex: 1 1 260px;">
            <h3 id="s25-sessions-title" class="s25-panel__title">{{ $t('s25Guard25.ui.sessions.title') }} <small>· {{ sessions.length }}</small></h3>
            <p class="s25-panel__sub">{{ $t('s25Guard25.ui.sessions.subtitle') }}</p>
        </div>
        <mt-button v-if="canEnd && !userId && others.length" size="small" variant="secondary" :disabled="busy" @click="endOthers">{{ $t('s25Guard25.ui.sessions.endOthers') }}</mt-button>
    </div>
    <p v-if="loaded && !others.length && !userId" class="s25-empty">{{ $t('s25Guard25.ui.sessions.empty') }}</p>
    <p v-if="loaded && !sessions.length && userId" class="s25-empty">{{ $t('s25Guard25.ui.sessions.empty') }}</p>
    <ul v-if="sessions.length" class="s25-feed s25-feed--lined">
        <li v-for="session in sessions" :key="session.id" style="align-items: center;">
            <span class="s25-feed__main">
                <strong>{{ session.device || $t('s25Guard25.ui.sessions.unknownDevice') }}</strong>
                <span v-if="session.current" class="s25-pill s25-pill--pass" style="margin-left: 6px;">{{ $t('s25Guard25.ui.sessions.current') }}</span>
                <span class="s25-sub">
                    {{ $t('s25Guard25.ui.sessions.lastUsed', { date: s25Date(session.lastUsedAt) }) }}<template v-if="session.ip"> · {{ $t('s25Guard25.ui.sessions.from', { ip: session.ip }) }}</template>
                    · {{ $t('s25Guard25.ui.sessions.started', { date: s25Date(session.createdAt) }) }}
                </span>
            </span>
            <mt-button v-if="canEnd && !session.current" size="small" variant="critical" :disabled="busy" @click="end(session)">{{ $t('s25Guard25.ui.sessions.end') }}</mt-button>
        </li>
    </ul>
</section>`,
});
