#ifndef SYNCHRONIZATION_H
#define SYNCHRONIZATION_H

#include <pthread.h>

int lock_authorization_registry(void);
int unlock_authorization_registry(void);

int lock_user_inbox(const char *username);
int unlock_user_inbox(const char *username);

#endif