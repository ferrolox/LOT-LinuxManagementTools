#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include "synchronization.h"

typedef struct {
    char username[9];
    pthread_mutex_t mutex;
} UserMutex;

static UserMutex **user_mutexes = NULL;
static size_t user_mutex_count = 0;

static pthread_mutex_t registry_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t authorization_mutex = PTHREAD_MUTEX_INITIALIZER;

int lock_authorization_registry(void) {
    return pthread_mutex_lock(&authorization_mutex);
}

int unlock_authorization_registry(void) {
    return pthread_mutex_unlock(&authorization_mutex);
}

int lock_user_inbox(const char *username) {
    if (username == NULL || username[0] == '\0' || strlen(username) > 8) return -1;
    if (pthread_mutex_lock(&registry_mutex) != 0) return -1;

    UserMutex *entry = NULL;

    for (size_t i = 0; i < user_mutex_count; i++) {
        if (strcmp(user_mutexes[i]->username, username) == 0) {
            entry = user_mutexes[i];
            break;
        }
    }

    if (entry == NULL) {
        entry = malloc(sizeof(UserMutex));

        if (entry == NULL) {
            pthread_mutex_unlock(&registry_mutex);
            return -1;
        }

        strcpy(entry->username, username);

        if (pthread_mutex_init(&entry->mutex, NULL) != 0) {
            free(entry);
            pthread_mutex_unlock(&registry_mutex);
            return -1;
        }

        UserMutex **new_mutexes = realloc(
            user_mutexes,
            (user_mutex_count + 1) * sizeof(UserMutex *)
        );

        if (new_mutexes == NULL) {
            pthread_mutex_destroy(&entry->mutex);
            free(entry);
            pthread_mutex_unlock(&registry_mutex);
            return -1;
        }

        user_mutexes = new_mutexes;
        user_mutexes[user_mutex_count] = entry;
        user_mutex_count++;
    }

    if (pthread_mutex_unlock(&registry_mutex) != 0) return -1;
    return pthread_mutex_lock(&entry->mutex);
}

int unlock_user_inbox(const char *username) {
    if (username == NULL) return -1;
    if (pthread_mutex_lock(&registry_mutex) != 0) return -1;

    UserMutex *entry = NULL;

    for (size_t i = 0; i < user_mutex_count; i++) {
        if (strcmp(user_mutexes[i]->username, username) == 0) {
            entry = user_mutexes[i];
            break;
        }
    }

    if (pthread_mutex_unlock(&registry_mutex) != 0) return -1;
    if (entry == NULL) return -1;

    return pthread_mutex_unlock(&entry->mutex);
}