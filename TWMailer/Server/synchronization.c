#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include "synchronization.h"

typedef struct {
    char username[9];
    pthread_mutex_t mutex;
} UserMutex;

static UserMutex *user_mutexes = NULL;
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
    if (!username || strlen(username) > 8) return -1;
    if (pthread_mutex_lock(&registry_mutex) != 0) return -1;

    size_t i = 0;

    while (i < user_mutex_count && strcmp(user_mutexes[i].username, username) != 0) {
        i++;
    }

    if (i == user_mutex_count) {
        UserMutex *tmp = realloc(
            user_mutexes,
            (user_mutex_count + 1) * sizeof(UserMutex)
        );

        if (!tmp) {
            pthread_mutex_unlock(&registry_mutex);
            return -1;
        }

        user_mutexes = tmp;

        strcpy(user_mutexes[i].username, username);

        if (pthread_mutex_init(&user_mutexes[i].mutex, NULL) != 0) {
            pthread_mutex_unlock(&registry_mutex);
            return -1;
        }

        user_mutex_count++;
    }

    const int result = pthread_mutex_lock(&user_mutexes[i].mutex);

    pthread_mutex_unlock(&registry_mutex);

    return result;
}

int unlock_user_inbox(const char *username) {
    if (!username) return -1;
    if (pthread_mutex_lock(&registry_mutex) != 0) return -1;

    size_t i = 0;

    while (i < user_mutex_count && strcmp(user_mutexes[i].username, username) != 0) {
        i++;
    }

    if (i == user_mutex_count) {
        pthread_mutex_unlock(&registry_mutex);
        return -1;
    }

    const int result = pthread_mutex_unlock(&user_mutexes[i].mutex);

    pthread_mutex_unlock(&registry_mutex);

    return result;
}