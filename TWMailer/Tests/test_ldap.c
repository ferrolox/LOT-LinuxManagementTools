//
// Created by platschek on 07.12.26.
//
#include "../Server/authenticate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
  char username[128];
  char password[256];

  printf("=== LDAP Authentication Test ===\n\n");

  printf("Username: ");

  if (fgets(username, sizeof(username), stdin) == NULL)
  {
    fprintf(stderr, "Could not read username\n");

    return EXIT_FAILURE;
  }

  // Remove newline
  username[strcspn(username, "\n")] = '\0';

  if (read_password(password, sizeof(password)) != 0)
  {
    fprintf(stderr, "Could not read password\n");

    return EXIT_FAILURE;
  }

  printf("\nConnecting to LDAP server...\n");

  int rc = myldap_authenticate(MYLDAP_URI,username, password);

  printf("LDAP return code: %d\n", rc);
  printf("LDAP message: %s\n", ldap_err2string(rc));

  if (rc == LDAP_SUCCESS)
  {
    printf("Authentication successful!\n");

    return EXIT_SUCCESS;
  }

  printf("Authentication failed!\n");

  return EXIT_FAILURE;
}