#ifndef AUTHENTICATION_H
#define AUTHENTICATION_H

#define URI "ldap://ldap.technikum-wien.at:389"
#define BASE "dc=technikum-wien,dc=at"

// Authenticate user and close connection
int authenticate(const char *uri, const char *user, const char *password);

#endif