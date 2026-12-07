#include "authentication.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <termios.h>
#include <unistd.h>

int read_password(char *buffer, const size_t buffer_size) {
    struct termios old_settings;
    struct termios new_settings;
    int result = -1;

    if (buffer == NULL || buffer_size < 2 || buffer_size > INT_MAX) return -1;

    buffer[0] = '\0';

    // Save current terminal settings
    if (tcgetattr(STDIN_FILENO, &old_settings) == -1) return -1;

    // Copy terminal settings
    new_settings = old_settings;

    // Disable echo
    new_settings.c_lflag &= ~ECHO;

    // Apply modified terminal settings
    if (tcsetattr(STDIN_FILENO, TCSANOW, &new_settings) == -1) return -1;

    // Read password
    if (fgets(buffer, (int) buffer_size, stdin) != NULL) {
        const size_t length = strlen(buffer);

        if (length > 0 && buffer[length - 1] == '\n') {
            buffer[length - 1] = '\0';
            result = 0;
        }
        else {
            int c = getchar();

            if (c == '\n') {
                result = 0;
            }
            else {
                // Discard remaining input
                while (c != '\n' && c != EOF) {
                    c = getchar();
                }
            }
        }
    }

    // Restore original terminal settings
    if (tcsetattr(STDIN_FILENO, TCSANOW, &old_settings) == -1) {
        result = -1;
    }

    printf("\n");

    if (result != 0) {
        buffer[0] = '\0';
    }

    return result;
}

static int build_dn(const char *user, char *dn, size_t size) {
    if (!user || !dn || !size) return LDAP_PARAM_ERROR;

    dn[0] = '\0';

    // Anonymous bind
    if (!*user) return LDAP_SUCCESS;

    // Validate username
    if (user[strspn(user, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")] != '\0') return LDAP_PARAM_ERROR;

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

    return ldap_sasl_bind_s(handle, dn, LDAP_SASL_SIMPLE, &credentials, NULL,NULL, NULL);
}

static void free_results(LDAPMessage *result) {
    if (result) ldap_msgfree(result);
}

static int search(LDAP *handle, const char *base, const char *filter, char **attributes, LDAPMessage **result) {
    if (!result) return LDAP_PARAM_ERROR;

    *result = NULL;

    if (!handle || !base || !filter) return LDAP_PARAM_ERROR;

    const struct timeval timeout = {.tv_sec = 15, .tv_usec = 0};
    const int rc = ldap_search_ext_s(handle, base, LDAP_SCOPE_SUBTREE, filter, attributes, 0, NULL, NULL, &timeout, 500,
                                     result);

    if (rc != LDAP_SUCCESS) {
        free_results(*result);
        *result = NULL;
    }

    return rc;
}

static void print_attribute_values(LDAP *handle, LDAPMessage *entry, const char *attribute) {
    BerValue **values = ldap_get_values_len(handle, entry, attribute);

    if (!values) return;

    for (int i = 0; values[i] != NULL; ++i) {
        printf("\t%s: ", attribute);

        fwrite(values[i]->bv_val, 1, values[i]->bv_len, stdout);

        putchar('\n');
    }

    ldap_value_free_len(values);
}

static void print_attributes(LDAP *handle, LDAPMessage *entry) {
    BerElement *ber = NULL;

    for (char *attr = ldap_first_attribute(handle, entry, &ber);
         attr != NULL;

         attr = ldap_next_attribute(handle, entry, ber)) {
        print_attribute_values(handle, entry, attr);

        ldap_memfree(attr);
    }

    if (ber) ber_free(ber, 0);
}

static void print_entry(LDAP *handle, LDAPMessage *entry) {
    char *dn = ldap_get_dn(handle, entry);

    if (dn) {
        printf("DN: %s\n", dn);

        ldap_memfree(dn);
    }

    print_attributes(handle, entry);

    putchar('\n');
}

static void print_results(LDAP *handle, LDAPMessage *result) {
    if (!handle || !result) return;

    printf("Total results: %d\n", ldap_count_entries(handle, result));

    for (LDAPMessage *entry = ldap_first_entry(handle, result);

         entry != NULL;

         entry = ldap_next_entry(handle, entry)) {
        print_entry(handle, entry);
    }
}

int authenticate(const char *uri, const char *user, const char *password) {
    char dn[256];

    LDAP *handle = NULL;

    if (!user || !*user || !password || !*password) return LDAP_PARAM_ERROR;

    int rc = build_dn(user, dn, sizeof(dn));

    if (rc == LDAP_SUCCESS) {
        connect(&handle, uri);

        rc = bind(handle, dn, password);
    }

    disconnect(handle);

    return rc;
}