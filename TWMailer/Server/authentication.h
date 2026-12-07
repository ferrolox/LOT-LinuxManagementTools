#ifndef AUTHENTICATION_H
#define AUTHENTICATION_H

#include <stddef.h>
#include <ldap.h>

#define URI "ldap://ldap.technikum-wien.at:389"
#define BASE "dc=technikum-wien,dc=at"
#define FILTER "(uid=if24b00*)"

// Read password
int read_password(char *buffer, size_t size);

// Build Distinguished Name
int build_dn(const char *user, char *dn, size_t size);

// Initialize LDAP connection and TLS
int connect(LDAP **handle, const char *uri);

// Authenticate user
int bind(LDAP *handle, const char *dn, const char *password);

// Search LDAP directory
int search(LDAP *handle, const char *base, const char *filter, char **attributes, LDAPMessage **result);

// Print search results
void print_results(LDAP *handle, LDAPMessage *result);

// Free search results
void free_results(LDAPMessage *result);

// Close connection
void disconnect(LDAP *handle);

// Authenticate user and close connection
int authenticate(const char *uri, const char *user, const char *password);

#endif