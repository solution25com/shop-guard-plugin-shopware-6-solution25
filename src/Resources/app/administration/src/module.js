import base from './snippets';
import phase2 from './snippets-phase2';
import phase3 from './snippets-phase3';
import design from './snippets-design';
import merged from './snippets-merged';
import license from './snippets-license';

const merge = (target, source) => {
    Object.entries(source).forEach(([key, value]) => {
        target[key] = value && typeof value === 'object' && !Array.isArray(value) ? merge(target[key] || {}, value) : value;
    });
    return target;
};
const snippets = merge(merge(merge(merge(merge(JSON.parse(JSON.stringify(base)), phase2), phase3), design), merged), license);

const read = { privilege: 's25_guard25:read', parentPath: 'sw.settings.index.system' };
const route = (name, component, meta = read) => ({ component, path: name, meta });

Shopware.Module.register('s25-guard25', {
    type: 'plugin',
    name: 's25-guard25',
    title: 's25Guard25.title',
    description: 's25Guard25.description',
    color: '#52667a',
    icon: 'regular-lock',
    routes: {
        scan: route('scan', 's25-guard25-scan'),
        storefront: route('storefront', 's25-guard25-storefront'),
        configuration: route('configuration', 's25-guard25-configuration'),
        authentication: route('authentication', 's25-guard25-authentication', { parentPath: 'sw.settings.index.system' }),
        events: route('events', 's25-guard25-events'),
        notifications: route('notifications', 's25-guard25-notifications'),
        scripts: route('scripts', 's25-guard25-scripts'),
        license: route('license', 's25-guard25-license'),
        index: { path: 'index', redirect: { name: 's25.guard25.scan' } },
    },
    settingsItem: { group: 'system', to: 's25.guard25.scan', icon: 'regular-lock', name: 's25-guard25', label: 's25Guard25.title', privilege: 's25_guard25:read' },
    // Profile > Two-factor authentication (own 2FA for every Administration user).
    routeMiddleware(next, currentRoute) {
        if (currentRoute.name === 'sw.profile.index' && !currentRoute.children.some(child => child.name === 'sw.profile.index.s25TwoFactor')) {
            currentRoute.children.push({
                name: 'sw.profile.index.s25TwoFactor',
                path: '/sw/profile/index/two-factor',
                component: 's25-guard25-profile-two-factor',
                meta: { parentPath: 'sw.profile.index', privilege: 'user.update_profile' },
            });
        }
        next(currentRoute);
    },
    snippets,
});

// Appends the tab inside an existing core block, so core and other plugins' tabs stay intact.
Shopware.Component.override('sw-profile-index', {
    template: `{% block sw_profile_index_tabs_item_search_preferences %}
{% parent %}
<sw-tabs-item :route="{ name: 'sw.profile.index.s25TwoFactor' }" :title="$t('s25Guard25.me.title')">{{ $t('s25Guard25.me.title') }}</sw-tabs-item>
{% endblock %}`,
});

// The standard plugin configuration page would offer a second form for the same settings: send administrators to the
// Security Center instead. Backend enforcement applies either way (this is navigation, not security).
Shopware.Component.override('sw-extension-config', {
    created() {
        if (this.namespace === 'Solu1Guard25') {
            this.$router.replace({ name: 's25.guard25.configuration' });
        }
    },
});
