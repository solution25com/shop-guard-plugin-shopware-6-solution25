const ApiService = Shopware.Classes.ApiService;

/**
 * Client for the plugin's Admin API routes. Uses Shopware's ApiService so that
 * auth headers, language header and the shared HTTP client (token refresh,
 * re-authentication interceptor) behave like core services.
 */
class S25Guard25ApiService extends ApiService {
    constructor(httpClient, loginService) {
        super(httpClient, loginService, '_action/s25-guard25');
        this.name = 's25Guard25ApiService';
    }

    get(path, params = {}) {
        return this.httpClient
            .get(`${this.getApiBasePath()}/${path}`, { params, headers: this.getBasicHeaders() })
            .then(ApiService.handleResponse);
    }

    post(path, data = {}) {
        return this.httpClient
            .post(`${this.getApiBasePath()}/${path}`, data, { headers: this.getBasicHeaders() })
            .then(ApiService.handleResponse);
    }
}

Shopware.Service().register('s25Guard25ApiService', () => new S25Guard25ApiService(
    Shopware.Application.getContainer('init').httpClient,
    Shopware.Service('loginService'),
));
