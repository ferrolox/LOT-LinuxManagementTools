//
// Created by platschek on 06.12.26.
//

#ifndef TWMAILERBASIC_LDAP_H
#define TWMAILERBASIC_LDAP_H

#include <stddef.h>
#include <ldap.h>

#define MYLDAP_URI "ldap://ldap.technikum-wien.at:389"
#define MYLDAP_BASE "dc=technikum-wien,dc=at"
#define MYLDAP_FILTER "(uid=if24b00*)"

// Read password
int read_password(char *buffer, size_t size);

// Build Distinguished Name
int myldap_build_dn(const char *user, char *dn, size_t size);

// Initialize LDAP connection and TLS
int myldap_connect(LDAP **handle, const char *uri);

// Authenticate user
int myldap_bind(LDAP *handle, const char *dn, const char *password);

// Search LDAP directory
int myldap_search(LDAP *handle, const char *base, const char *filter, char **attributes, LDAPMessage **result);

// Print search results
void myldap_print_results(LDAP *handle, LDAPMessage *result);

// Free search results
void myldap_free_results(LDAPMessage *result);

// Close connection
void myldap_disconnect(LDAP *handle);

// Authenticate user and close connection
int myldap_authenticate(const char *uri, const char *user, const char *password);

#endif //TWMAILERBASIC_LDAP_H