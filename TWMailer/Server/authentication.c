#include "authentication.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <termios.h>
#include <unistd.h>
#include <ldap.h>

static int build_dn(const char *user, char *dn, const size_t size) {
    if (!user || !dn || !size) return LDAP_PARAM_ERROR;

    dn[0] = '\0';

    // Anonymous bind
    if (!*user) return LDAP_SUCCESS;

    // Validate username
    if (user[strspn(user, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")] != '\0') return LDAP_PARAM_ERROR;

    // Construct the user's distinguished name from the LDAP directory structure.
    const int n = snprintf(dn, size, "uid=%s,ou=people," BASE, user);

    if (n < 0 || (size_t) n >= size) {
        dn[0] = '\0';
        return LDAP_PARAM_ERROR;
    }

    return LDAP_SUCCESS;
}

static void disconnect(LDAP *handle) {
    if (handle) ldap_unbind_ext_s(handle, NULL, NULL);
}

static int connect(LDAP **handle, const char *uri) {
    if (!handle) return LDAP_PARAM_ERROR;

    *handle = NULL;

    if (!uri) return LDAP_PARAM_ERROR;

    LDAP *ld = NULL;

    const int version = LDAP_VERSION3;
    const int require_cert = LDAP_OPT_X_TLS_DEMAND;

    const struct timeval timeout = {10, 0};
    int rc = ldap_initialize(&ld, uri);

    if (rc != LDAP_SUCCESS) return rc;

    // Configure LDAPv3, network timeout and mandatory TLS certificate verification.
    if (ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &version) != LDAP_OPT_SUCCESS
        || ldap_set_option(ld, LDAP_OPT_NETWORK_TIMEOUT, &timeout) != LDAP_OPT_SUCCESS
        || ldap_set_option(ld, LDAP_OPT_X_TLS_REQUIRE_CERT, &require_cert) != LDAP_OPT_SUCCESS) {
        rc = LDAP_LOCAL_ERROR;
    }
    else {
        rc = ldap_start_tls_s(ld, NULL, NULL);
    }

    if (rc != LDAP_SUCCESS) {
        disconnect(ld);
        return rc;
    }

    *handle = ld;

    return LDAP_SUCCESS;
}

static int bind(LDAP *handle, const char *dn, const char *password) {
    if (!handle || !dn || !password) return LDAP_PARAM_ERROR;

    // Both must be empty or both must be non-empty
    if (!*dn != !*password) return LDAP_PARAM_ERROR;

    struct berval credentials;

    credentials.bv_val = (char *) password;
    credentials.bv_len = strlen(password);

    // Authenticate using the user's DN and supplied password.
    return ldap_sasl_bind_s(handle, dn, LDAP_SASL_SIMPLE, &credentials, NULL,NULL, NULL);
}

int authenticate(const char *uri, const char *user, const char *password) {
    char dn[256];

    LDAP *handle = NULL;

    if (!user || !*user || !password || !*password) return LDAP_PARAM_ERROR;

    int rc = build_dn(user, dn, sizeof(dn));

    if (rc == LDAP_SUCCESS) rc = connect(&handle, uri);
    if (rc == LDAP_SUCCESS) rc = bind(handle, dn, password);

    disconnect(handle);

    return rc;
}