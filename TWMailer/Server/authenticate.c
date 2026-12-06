//
// Created by platschek on 05.12.26.
//

#include "authenticate.h"

#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <limits.h>
#include <sys/time.h>

int read_password(char *buffer, size_t buffer_size)
{
   struct termios old_settings;
   struct termios new_settings;
   int result = -1;

   if (buffer == NULL || buffer_size < 2 ||
       buffer_size > INT_MAX)
   {
      return -1;
   }

   buffer[0] = '\0';

   // Save current terminal settings
   if (tcgetattr(STDIN_FILENO, &old_settings) == -1)
   {
      return -1;
   }

   // Copy terminal settings
   new_settings = old_settings;

   // Disable echo
   new_settings.c_lflag &= ~ECHO;

   // Apply modified terminal settings
   if (tcsetattr(STDIN_FILENO, TCSANOW, &new_settings) == -1)
   {
      return -1;
   }

   printf("Password: ");
   fflush(stdout);

   // Read password
   if (fgets(buffer, (int)buffer_size, stdin) != NULL)
   {
      size_t length = strlen(buffer);

      if (length > 0 && buffer[length - 1] == '\n')
      {
         buffer[length - 1] = '\0';
         result = 0;
      }
      else
      {
         int c = getchar();

         if (c == '\n')
         {
            result = 0;
         }
         else
         {
            // Discard remaining input
            while (c != '\n' && c != EOF)
            {
               c = getchar();
            }
         }
      }
   }

   // Restore original terminal settings
   if (tcsetattr(STDIN_FILENO, TCSANOW, &old_settings) == -1)
   {
      result = -1;
   }

   printf("\n");

   if (result != 0)
   {
      buffer[0] = '\0';
   }

   return result;
}

int myldap_build_dn(const char *user, char *dn,size_t size)
{
   if (!user || !dn || !size)
      return LDAP_PARAM_ERROR;

   dn[0] = '\0';

   // Anonymous bind
   if (!*user)
      return LDAP_SUCCESS;

   // Validate username
   if (user[strspn(
       user,
       "abcdefghijklmnopqrstuvwxyz"
       "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
       "0123456789-_.")] != '\0')
   {
      return LDAP_PARAM_ERROR;
   }

   int n = snprintf(
       dn,
       size,
       "uid=%s,ou=people," MYLDAP_BASE,
       user
   );

   if (n < 0 || (size_t)n >= size)
   {
      dn[0] = '\0';
      return LDAP_PARAM_ERROR;
   }

   return LDAP_SUCCESS;
}

int myldap_connect(LDAP **handle, const char *uri)
{
   if (!handle)
      return LDAP_PARAM_ERROR;

   *handle = NULL;

   if (!uri)
      return LDAP_PARAM_ERROR;

   LDAP *ld = NULL;

   int version = LDAP_VERSION3;
   int require_cert = LDAP_OPT_X_TLS_DEMAND;

   struct timeval timeout = {10, 0};

   int rc = ldap_initialize(&ld, uri);

   if (rc != LDAP_SUCCESS)
      return rc;

   if (
       ldap_set_option(
           ld,
           LDAP_OPT_PROTOCOL_VERSION,
           &version
       ) != LDAP_OPT_SUCCESS ||

       ldap_set_option(
           ld,
           LDAP_OPT_NETWORK_TIMEOUT,
           &timeout
       ) != LDAP_OPT_SUCCESS ||

       ldap_set_option(
           ld,
           LDAP_OPT_X_TLS_REQUIRE_CERT,
           &require_cert
       ) != LDAP_OPT_SUCCESS
   )
   {
      rc = LDAP_LOCAL_ERROR;
   }
   else
   {
      rc = ldap_start_tls_s(ld, NULL, NULL);
   }

   if (rc != LDAP_SUCCESS)
   {
      myldap_disconnect(ld);
      return rc;
   }

   *handle = ld;

   return LDAP_SUCCESS;
}

int myldap_bind(LDAP *handle, const char *dn, const char *password)
{
   if (!handle || !dn || !password)
      return LDAP_PARAM_ERROR;

   // Both must be empty or both must be non-empty
   if ((!*dn) != (!*password))
      return LDAP_PARAM_ERROR;

   struct berval credentials;

   credentials.bv_val = (char *)password;
   credentials.bv_len = strlen(password);

   return ldap_sasl_bind_s(
       handle,
       dn,
       LDAP_SASL_SIMPLE,
       &credentials,
       NULL,
       NULL,
       NULL
   );
}

int myldap_search(LDAP *handle, const char *base, const char *filter, char **attributes, LDAPMessage **result)
{
   if (!result)
      return LDAP_PARAM_ERROR;

   *result = NULL;

   if (!handle || !base || !filter)
      return LDAP_PARAM_ERROR;

   struct timeval timeout = {15, 0};

   int rc = ldap_search_ext_s(
       handle,
       base,
       LDAP_SCOPE_SUBTREE,
       filter,
       attributes,
       0,
       NULL,
       NULL,
       &timeout,
       500,
       result
   );

   if (rc != LDAP_SUCCESS)
   {
      myldap_free_results(*result);
      *result = NULL;
   }

   return rc;
}

static void print_attribute_values(
    LDAP *handle,
    LDAPMessage *entry,
    const char *attribute)
{
   BerValue **values = ldap_get_values_len(
       handle,
       entry,
       attribute
   );

   if (!values)
      return;

   for (int i = 0; values[i] != NULL; ++i)
   {
      printf("\t%s: ", attribute);

      fwrite(
          values[i]->bv_val,
          1,
          values[i]->bv_len,
          stdout
      );

      putchar('\n');
   }

   ldap_value_free_len(values);
}

static void print_attributes(
    LDAP *handle,
    LDAPMessage *entry)
{
   BerElement *ber = NULL;

   for (
       char *attr = ldap_first_attribute(
           handle, entry, &ber
       );

       attr != NULL;

       attr = ldap_next_attribute(
           handle, entry, ber
       )
   )
   {
      print_attribute_values(
          handle,
          entry,
          attr
      );

      ldap_memfree(attr);
   }

   if (ber)
      ber_free(ber, 0);
}

static void print_entry(
    LDAP *handle,
    LDAPMessage *entry)
{
   char *dn = ldap_get_dn(handle, entry);

   if (dn)
   {
      printf("DN: %s\n", dn);

      ldap_memfree(dn);
   }

   print_attributes(handle, entry);

   putchar('\n');
}

void myldap_print_results(
    LDAP *handle,
    LDAPMessage *result)
{
   if (!handle || !result)
      return;

   printf(
       "Total results: %d\n",
       ldap_count_entries(handle, result)
   );

   for (
       LDAPMessage *entry =
           ldap_first_entry(handle, result);

       entry != NULL;

       entry = ldap_next_entry(handle, entry)
   )
   {
      print_entry(handle, entry);
   }
}

void myldap_free_results(LDAPMessage *result)
{
   if (result)
      ldap_msgfree(result);
}

void myldap_disconnect(LDAP *handle)
{
   if (handle)
      ldap_unbind_ext_s(handle, NULL, NULL);
}

int myldap_authenticate(
    const char *uri,
    const char *user,
    const char *password)
{
   char dn[256];

   LDAP *handle = NULL;

   if (!user || !*user ||
       !password || !*password)
   {
      return LDAP_PARAM_ERROR;
   }

   int rc = myldap_build_dn(
       user,
       dn,
       sizeof(dn)
   );

   if (rc == LDAP_SUCCESS)
      rc = myldap_connect(&handle, uri);

   if (rc == LDAP_SUCCESS)
      rc = myldap_bind(handle, dn, password);

   myldap_disconnect(handle);

   return rc;
}

int main(int argc, char *argv[])
{
   ////////////////////////////////////////////////////////////////////////////
   // LDAP config
   // anonymous bind with user and pw empty
   const char *ldapUri = "ldap://ldap.technikum-wien.at:389";
   const int ldapVersion = LDAP_VERSION3;

   // read username (bash: export ldapuser=<yourUsername>)
   char ldapBindUser[256];
   char rawLdapUser[128];
   if (argc >= 3 && strcmp(argv[1], "--user") == 0)
   {
      strcpy(rawLdapUser, argv[2]);
      sprintf(ldapBindUser, "uid=%s,ou=people,dc=technikum-wien,dc=at", rawLdapUser);
      printf("user set to: %s\n", ldapBindUser);
   }
   else
   {
      const char *rawLdapUserEnv = getenv("ldapuser");
      if (rawLdapUserEnv == NULL)
      {
         printf("(user not found... set to empty string)\n");
         strcpy(ldapBindUser, "");
      }
      else
      {
         sprintf(ldapBindUser, "uid=%s,ou=people,dc=technikum-wien,dc=at", rawLdapUserEnv);
         printf("user based on environment variable ldapuser set to: %s\n", ldapBindUser);
      }
   }

   // read password (bash: export ldappw=<yourPW>)
   char ldapBindPassword[256];

   if (argc == 4 && strcmp(argv[3], "--pw") == 0)
   {
      if (read_password(ldapBindPassword,sizeof(ldapBindPassword)) != 0)
      {
         fprintf(stderr, "Password input failed\n");
         return EXIT_FAILURE;
      }

      printf("pw taken over from commandline\n");
   }
   else
   {
      const char *ldapBindPasswordEnv = getenv("ldappw");
      if (ldapBindPasswordEnv == NULL)
      {
         strcpy(ldapBindPassword, "");
         printf("(pw not found... set to empty string)\n");
      }
      else
      {
         strcpy(ldapBindPassword, ldapBindPasswordEnv);
         printf("pw taken over from environment variable ldappw\n");
      }
   }

   // search settings
   const char *ldapSearchBaseDomainComponent = "dc=technikum-wien,dc=at";
   const char *ldapSearchFilter = "(uid=if24b00*)";
   ber_int_t ldapSearchScope = LDAP_SCOPE_SUBTREE;

   char uidAttribute[] = "uid";
   char cnAttribute[] = "cn";

   char *ldapSearchResultAttributes[] = {
      uidAttribute,
      cnAttribute,
      NULL
  };

   // general
   int rc = 0; // return code

   ////////////////////////////////////////////////////////////////////////////
   // setup LDAP connection
   // https://linux.die.net/man/3/ldap_initialize
   LDAP *ldapHandle;
   rc = ldap_initialize(&ldapHandle, ldapUri);
   if (rc != LDAP_SUCCESS)
   {
      fprintf(stderr, "ldap_init failed\n");
      return EXIT_FAILURE;
   }
   printf("LDAP handle initialized for %s\n", ldapUri);

   ////////////////////////////////////////////////////////////////////////////
   // set verison options
   // https://linux.die.net/man/3/ldap_set_option
   rc = ldap_set_option(
       ldapHandle,
       LDAP_OPT_PROTOCOL_VERSION, // OPTION
       &ldapVersion);             // IN-Value
   if (rc != LDAP_OPT_SUCCESS)
   {
      // https://www.openldap.org/software/man.cgi?query=ldap_err2string&sektion=3&apropos=0&manpath=OpenLDAP+2.4-Release
      fprintf(stderr, "ldap_set_option(PROTOCOL_VERSION): %s\n", ldap_err2string(rc));
      ldap_unbind_ext_s(ldapHandle, NULL, NULL);
      return EXIT_FAILURE;
   }

   ////////////////////////////////////////////////////////////////////////////
   // start connection secure (initialize TLS)
   // https://linux.die.net/man/3/ldap_start_tls_s
   // int ldap_start_tls_s(LDAP *ld,
   //                      LDAPControl **serverctrls,
   //                      LDAPControl **clientctrls);
   // https://linux.die.net/man/3/ldap
   // https://docs.oracle.com/cd/E19957-01/817-6707/controls.html
   //    The LDAPv3, as documented in RFC 2251 - Lightweight Directory Access
   //    Protocol (v3) (http://www.faqs.org/rfcs/rfc2251.html), allows clients
   //    and servers to use controls as a mechanism for extending an LDAP
   //    operation. A control is a way to specify additional information as
   //    part of a request and a response. For example, a client can send a
   //    control to a server as part of a search request to indicate that the
   //    server should sort the search results before sending the results back
   //    to the client.
   rc = ldap_start_tls_s(
       ldapHandle,
       NULL,
       NULL);
   if (rc != LDAP_SUCCESS)
   {
      fprintf(stderr, "ldap_start_tls_s(): %s\n", ldap_err2string(rc));
      ldap_unbind_ext_s(ldapHandle, NULL, NULL);
      return EXIT_FAILURE;
   }

   ////////////////////////////////////////////////////////////////////////////
   // bind credentials
   // https://linux.die.net/man/3/lber-types
   // SASL (Simple Authentication and Security Layer)
   // https://linux.die.net/man/3/ldap_sasl_bind_s
   // int ldap_sasl_bind_s(
   //       LDAP *ld,
   //       const char *dn,
   //       const char *mechanism,
   //       struct berval *cred,
   //       LDAPControl *sctrls[],
   //       LDAPControl *cctrls[],
   //       struct berval **servercredp);

   BerValue bindCredentials;
   bindCredentials.bv_val = ldapBindPassword;
   bindCredentials.bv_len = strlen(ldapBindPassword);
   //BerValue *servercredp; //server's credentials, falls doch benötigt, freigeben nicht vergessen!
   rc = ldap_sasl_bind_s(
       ldapHandle,
       ldapBindUser,
       LDAP_SASL_SIMPLE,
       &bindCredentials,
       NULL,
       NULL,
       NULL/*¬servercredP*/);
   if (rc != LDAP_SUCCESS)
   {
      fprintf(stderr, "LDAP bind error: %s\n", ldap_err2string(rc));
      ldap_unbind_ext_s(ldapHandle, NULL, NULL);
      return EXIT_FAILURE;
   }

   ////////////////////////////////////////////////////////////////////////////
   // perform ldap search
   // https://linux.die.net/man/3/ldap_search_ext_s
   // _s : synchronous
   // int ldap_search_ext_s(
   //     LDAP *ld,
   //     char *base,
   //     int scope,
   //     char *filter,
   //     char *attrs[],
   //     int attrsonly,
   //     LDAPControl **serverctrls,
   //     LDAPControl **clientctrls,
   //     struct timeval *timeout,
   //     int sizelimit,
   //     LDAPMessage **res );
   LDAPMessage *searchResult;
   rc = ldap_search_ext_s(
       ldapHandle,
       ldapSearchBaseDomainComponent,
       ldapSearchScope,
       ldapSearchFilter,
       ldapSearchResultAttributes,
       0,
       NULL,
       NULL,
       NULL,
       500,
       &searchResult);
   if (rc != LDAP_SUCCESS)
   {
      fprintf(stderr, "LDAP search error: %s\n", ldap_err2string(rc));
      ldap_unbind_ext_s(ldapHandle, NULL, NULL);
      return EXIT_FAILURE;
   }
   // https://linux.die.net/man/3/ldap_count_entries
   printf("Total results: %d\n", ldap_count_entries(ldapHandle, searchResult));

   ////////////////////////////////////////////////////////////////////////////
   // get result of search
   // https://linux.die.net/man/3/ldap_first_entry
   // https://linux.die.net/man/3/ldap_next_entry
   LDAPMessage *searchResultEntry;
   for (searchResultEntry = ldap_first_entry(ldapHandle, searchResult);
        searchResultEntry != NULL;
        searchResultEntry = ldap_next_entry(ldapHandle, searchResultEntry))
   {
      /////////////////////////////////////////////////////////////////////////
      // Base Information of the search result entry
      // https://linux.die.net/man/3/ldap_get_dn
      char *dn = ldap_get_dn(
          ldapHandle,
          searchResultEntry
      );

      if (dn != NULL)
      {
         printf("DN: %s\n", dn);
         ldap_memfree(dn);
      }
      /////////////////////////////////////////////////////////////////////////
      // Attributes
      // https://linux.die.net/man/3/ldap_first_attribute
      // https://linux.die.net/man/3/ldap_next_attribute
      //
      // berptr: berptr, a pointer to a BerElement it has allocated to keep
      //         track of its current position. This pointer should be passed
      //         to subsequent calls to ldap_next_attribute() and is used to
      //         effectively step through the entry's attributes.
      BerElement *ber;
      char *searchResultEntryAttribute;
      for (searchResultEntryAttribute = ldap_first_attribute(ldapHandle, searchResultEntry, &ber);
           searchResultEntryAttribute != NULL;
           searchResultEntryAttribute = ldap_next_attribute(ldapHandle, searchResultEntry, ber))
      {
         BerValue **vals;
         if ((vals = ldap_get_values_len(ldapHandle, searchResultEntry, searchResultEntryAttribute)) != NULL)
         {
            int count = ldap_count_values_len(vals);
            for (int i = 0; i < count; i++)
            {
               printf("\t%s: ", searchResultEntryAttribute);

               fwrite(
                   vals[i]->bv_val,
                   1,
                   vals[i]->bv_len,
                   stdout
               );

               printf("\n");
            }
            ldap_value_free_len(vals);
         }

         // free memory
         ldap_memfree(searchResultEntryAttribute);
      }
      // free memory
      if (ber != NULL)
      {
         ber_free(ber, 0);
      }

      printf("\n");
   }

   // free memory
   ldap_msgfree(searchResult);

   ////////////////////////////////////////////////////////////////////////////
   // https://linux.die.net/man/3/ldap_unbind_ext_s
   // int ldap_unbind_ext_s(
   //       LDAP *ld,
   //       LDAPControl *sctrls[],
   //       LDAPControl *cctrls[]);
   ldap_unbind_ext_s(ldapHandle, NULL, NULL);

   return EXIT_SUCCESS;
}