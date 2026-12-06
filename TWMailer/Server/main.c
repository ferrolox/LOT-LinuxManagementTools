
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <dirent.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>

#ifdef __APPLE__
#define SEND_FLAGS 0
#elif defined(__linux__)
#define SEND_FLAGS MSG_NOSIGNAL
#else
#error "Unsupported operating system"
#endif

#include "synchronization.h"

#define FIELD_MAX 4096
#define USER_MAX 8
#define SUBJECT_MAX 80

typedef struct {
    char *data;
    size_t length, capacity;
} Buffer;

typedef struct {
    unsigned long long id;
    char *name;
} MailFile;

typedef struct {
    int socket;
    const char *root;
} Connection;

static void print_error_and_exit(const bool use_errno, const char *message, ...) {
    if (use_errno) perror(message);
    else {
        va_list arguments;
        va_start(arguments, message);
        vfprintf(stderr, message, arguments);
        va_end(arguments);
    }

    exit(EXIT_FAILURE);
}

static void clear_buffer(Buffer *buffer) {
    free(buffer->data);
    *buffer = (Buffer){0};
}

// A dynamic buffer allows messages to grow without requiring a fixed maximum size.
static int append(Buffer *buffer, const char *data, size_t data_length) {
    if (data_length > SIZE_MAX - buffer->length - 1) return -1;

    const size_t required_capacity = buffer->length + data_length + 1;

    if (required_capacity > buffer->capacity) {
        size_t new_capacity = buffer->capacity ? buffer->capacity : 256;

        while (new_capacity < required_capacity) {
            if (new_capacity > SIZE_MAX / 2) {
                new_capacity = required_capacity;
                break;
            }

            new_capacity *= 2;
        }

        char *new_data = realloc(buffer->data, new_capacity);

        if (!new_data) return -1;

        buffer->data = new_data;
        buffer->capacity = new_capacity;
    }

    memcpy(buffer->data + buffer->length, data, data_length);

    buffer->length += data_length;
    buffer->data[buffer->length] = '\0';

    return 0;
}

// Read one protocol line at a time to avoid consuming data belonging to the next field. 0=success, 1=EOF, -1=error/oversize.
static int read_line(const int fd, Buffer *output, const size_t maximum_length) {
    output->length = 0;

    if (output->data) output->data[0] = '\0';

    for (;;) {
        char character;
        const ssize_t bytes_received = recv(fd, &character, 1, 0);

        if (bytes_received < 0 && errno == EINTR) continue;
        if (bytes_received == 0) return 1;
        if (bytes_received < 0) return -1;

        if (character == '\n') {
            if (output->length && output->data[output->length - 1] == '\r') {
                output->data[--output->length] = '\0';
            }

            return 0;
        }

        if (maximum_length && output->length >= maximum_length) return -1;
        if (append(output, &character, 1)) return -1;
    }
}

// TCP may send only part of a buffer, so keep sending until all bytes are transmitted.
static int send_all(const int fd, const char *data, size_t remaining_length) {
    while (remaining_length) {
        const ssize_t bytes_sent = send(fd, data, remaining_length, SEND_FLAGS);

        if (bytes_sent < 0 && errno == EINTR) continue;
        if (bytes_sent <= 0) return -1;

        data += bytes_sent;
        remaining_length -= (size_t) bytes_sent;
    }
    return 0;
}

static int reply(const int fd, const char *message) {
    return send_all(fd, message, strlen(message));
}

// Validate usernames before using them to construct filesystem paths.
static int valid_user(const char *username) {
    const size_t username_length = strlen(username);

    if (!username_length || username_length > USER_MAX) return 0;

    for (; *username; ++username) {
        if (!(*username >= 'a' && *username <= 'z') && !(*username >= '0' && *username <= '9')) {
            return 0;
        }
    }
    return 1;
}

static int construct_directory_path(char *destination, const size_t destination_size, const char *root, const char *username) {
    const int written_length = snprintf(destination, destination_size, "%s/%s", root, username);

    return written_length >= 0 && (size_t) written_length < destination_size ? 0 : -1;
}

// An existing path is accepted only if it is actually a directory.
static int mkdir_if_missing(const char *directory_path) {
    if (mkdir(directory_path, 0700) == 0) return 0;
    if (errno != EEXIST) return -1;

    struct stat directory_status;

    return stat(directory_path, &directory_status) == 0 && S_ISDIR(directory_status.st_mode) ? 0 : -1;
}

static int file_cmp(const void *left_entry, const void *right_entry) {
    const MailFile *left_file = left_entry, *right_file = right_entry;

    return (left_file->id > right_file->id) - (left_file->id < right_file->id);
}

static void free_files(MailFile *files, const size_t file_count) {
    for (size_t file_index = 0; file_index < file_count; file_index++) free(files[file_index].name);

    free(files);
}

static int parse_filename(const char *filename, unsigned long long *message_id) {
    if (*filename < '0' || *filename > '9') return 0;

    errno = 0;
    char *filename_end;
    unsigned long long parsed_id = strtoull(filename, &filename_end, 10);

    if (errno || !parsed_id || strcmp(filename_end, ".msg") != 0) return 0;

    *message_id = parsed_id;
    return 1;
}

// Collect valid message files and sort them by ID to provide consistent message numbering. Increasing ID order
static int list_files(const char *directory, MailFile **result_files, size_t *result_count) {
    *result_files = NULL;
    *result_count = 0;
    DIR *directory_stream = opendir(directory);

    if (!directory_stream) return errno == ENOENT ? 0 : -1;

    MailFile *files = NULL;
    size_t file_count = 0, allocated_capacity = 0;
    struct dirent *directory_entry;
    int status = 0;

    while ((directory_entry = readdir(directory_stream))) {
        unsigned long long message_id;

        if (!parse_filename(directory_entry->d_name, &message_id)) continue;

        if (file_count == allocated_capacity) {
            const size_t new_capacity = allocated_capacity ? allocated_capacity * 2 : 8;

            if (new_capacity < allocated_capacity || new_capacity > SIZE_MAX / sizeof(*files)) {
                status = -1;
                break;
            }

            MailFile *new_files = realloc(files, new_capacity * sizeof(*files));

            if (!new_files) {
                status = -1;
                break;
            }

            files = new_files;
            allocated_capacity = new_capacity;
        }

        files[file_count].name = strdup(directory_entry->d_name);

        if (!files[file_count].name) {
            status = -1;
            break;
        }

        files[file_count].id = message_id;
        file_count++;
    }

    if (closedir(directory_stream)) status = -1;
    if (status) {
        free_files(files, file_count);
        return -1;
    }

    qsort(files, file_count, sizeof(*files), file_cmp);
    *result_files = files;
    *result_count = file_count;
    return 0;
}

static int path_for(char *destination, const size_t destination_size, const char *directory, const char *filename) {
    const int written_length = snprintf(destination, destination_size, "%s/%s", directory, filename);
    return written_length >= 0 && (size_t) written_length < destination_size ? 0 : -1;
}

static int write_all_file(const int fd, const char *data, size_t remaining_length) {
    while (remaining_length) {
        const ssize_t bytes_written = write(fd, data, remaining_length);

        if (bytes_written < 0 && errno == EINTR) continue;
        if (bytes_written <= 0) return -1;

        data += bytes_written;
        remaining_length -= (size_t) bytes_written;
    }
    return 0;
}

// Write to a temporary file first so incomplete messages are not exposed as valid mail files.
static int save_mail(const char *root, const char *receiver, const Buffer *mail) {
    if (lock_user_inbox(receiver) != 0) return -1;

    char directory[PATH_MAX], temporary_file[PATH_MAX] = {0}, final_file[PATH_MAX];
    int result = -1;
    int fd = -1;

    if (construct_directory_path(directory, sizeof(directory), root, receiver)
        || mkdir_if_missing(directory))
        goto cleanup;

    MailFile *files = NULL;
    size_t file_count = 0;

    if (list_files(directory, &files, &file_count)) goto cleanup;

    unsigned long long message_id = file_count ? files[file_count - 1].id : 0;
    free_files(files, file_count);

    if (message_id == ULLONG_MAX) goto cleanup;

    int written_length = snprintf(temporary_file, sizeof(temporary_file), "%s/.temporary_fileXXXXXX", directory);
    if (written_length < 0 || (size_t) written_length >= sizeof(temporary_file)) goto cleanup;

    fd = mkstemp(temporary_file);
    if (fd < 0) goto cleanup;

    int write_status = write_all_file(fd, mail->data, mail->length);

    if (write_status == 0 && fsync(fd)) write_status = -1;
    if (close(fd)) write_status = -1;
    fd = -1;

    if (!write_status) {
        do {
            ++message_id;
            written_length = snprintf(final_file, sizeof(final_file), "%s/%llu.msg", directory, message_id);

            if (written_length < 0 || (size_t)written_length >= sizeof(final_file)) {
                write_status = -1;
                break;
            }
        } while (access(final_file, F_OK) == 0 && message_id != ULLONG_MAX);

        if (message_id == ULLONG_MAX && access(final_file, F_OK) == 0) write_status = -1;
        if (!write_status && rename(temporary_file, final_file)) write_status = -1;
    }

    if (write_status) unlink(temporary_file);
    else result = 0;

cleanup:
    if (fd >= 0) close(fd);
    if (result != 0 && temporary_file[0]) unlink(temporary_file);

    unlock_user_inbox(receiver);
    return result;
}

// The subject is the third line of each stored message, after sender and receiver.
static int send_subject(const int client, const char *path) {
    FILE *file = fopen(path, "rb");

    if (!file) return -1;

    char *line = NULL;
    size_t line_capacity = 0;
    ssize_t line_length = 0;

    for (int line_number = 0; line_number < 3; line_number++) {
        line_length = getline(&line, &line_capacity, file);

        if (line_length < 0) {
            free(line);
            fclose(file);
            return -1;
        }
    }

    int status = send_all(client, line, (size_t) line_length);

    if (line_length == 0 || line[line_length - 1] != '\n') status = status ? status : reply(client, "\n");

    free(line);
    fclose(file);
    return status;
}

static int handle_send(const int client, const char *root) {
    Buffer line = {0}, mail = {0};
    char receiver[USER_MAX + 1] = {0};
    int valid = 1, status = -1;

    for (int line_number = 0; line_number < 3; line_number++) {
        const int read_status = read_line(client, &line,FIELD_MAX);

        if (read_status) goto cleanup;
        if (line_number == 0 || line_number == 1) {
            if (!valid_user(line.data ? line.data : "")) valid = 0;
            if (line_number == 1 && valid) strcpy(receiver, line.data);
        }
        else if (line.length > SUBJECT_MAX) valid = 0;

        if (append(&mail, line.data ? line.data : "", line.length) || append(&mail, "\n", 1)) goto cleanup;
    }

    // Continue consuming the body even when metadata is invalid to keep the protocol synchronized.
    for (;;) {
        if (read_line(client, &line, 0)) goto cleanup;
        if (line.length == 1 && line.data[0] == '.') break;
        if (valid && (append(&mail, line.data ? line.data : "", line.length) || append(&mail, "\n", 1))) goto cleanup;
    }

    if (valid && append(&mail, ".\n", 2)) goto cleanup;

    status = reply(client, valid && save_mail(root, receiver, &mail) == 0 ? "OK\n" : "ERR\n");

cleanup:
    clear_buffer(&line);
    clear_buffer(&mail);
    return status;
}


static int handle_list(const int client, const char *root) {
    char directory[PATH_MAX];

    Buffer user = {0};
    MailFile *files = NULL;
    const char *username = NULL;

    size_t file_count = 0;
    int status = -1;
    bool locked = false;

    if (read_line(client, &user, FIELD_MAX)) goto cleanup;

    username = user.data ? user.data : "";

    if (!valid_user(username) || lock_user_inbox(username) != 0) goto cleanup;

    locked = true;

    if (construct_directory_path(directory, sizeof(directory), root, username) || list_files(directory, &files, &file_count))
        goto cleanup;

    char message_count[64];
    const int written_length = snprintf(message_count, sizeof(message_count), "%zu\n", file_count);

    if (written_length < 0 || (size_t) written_length >= sizeof(message_count) || send_all(client, message_count, (size_t) written_length)) goto cleanup;

    for (size_t file_index = 0; file_index < file_count; file_index++) {
        char message_path[PATH_MAX];

        if (path_for(message_path, sizeof(message_path), directory, files[file_index].name) || send_subject(client, message_path)) goto cleanup;
    }

    status = 0;

cleanup:
    free_files(files, file_count);

    if (locked) unlock_user_inbox(username);

    clear_buffer(&user);
    return status;
}

static int parse_index(const char *number_string, size_t *message_index) {
    if (!number_string || !*number_string) return -1;

    for (const char *character = number_string; *character; character++) {
        if (*character < '0' || *character > '9') return -1;
    }

    errno = 0;
    char *number_end;
    const unsigned long long parsed_number = strtoull(number_string, &number_end, 10);

    if (errno || *number_end || parsed_number == 0 || parsed_number > SIZE_MAX) return -1;

    *message_index = (size_t) parsed_number;
    return 0;
}

// LIST, READ and DEL use the same sorted file list so their message numbers stay consistent.

static int handle_read_delete(const int client, const char *root, const int del) {
    char directory[PATH_MAX], path[PATH_MAX];

    Buffer user = {0}, number = {0};
    MailFile *files = NULL;
    const char *username = NULL;

    size_t file_count = 0, message_index = 0;
    int status = -1;
    bool locked = false;

    if (read_line(client, &user, FIELD_MAX) || read_line(client, &number, FIELD_MAX)) goto cleanup;

    username = user.data ? user.data : "";

    if (!valid_user(username) || parse_index(number.data, &message_index) || lock_user_inbox(username) != 0) goto cleanup;

    locked = true;

    if (construct_directory_path(directory, sizeof(directory), root, username)
        || list_files(directory, &files, &file_count)
        || message_index > file_count
        || path_for(path, sizeof(path), directory, files[message_index - 1].name)) {
        status = reply(client, "ERR\n");
        goto cleanup;
    }

    if (del) {
        status = reply(client, unlink(path) == 0 ? "OK\n" : "ERR\n");
    }
    else {
        const int fd = open(path, O_RDONLY);

        if (fd < 0) {
            status = reply(client, "ERR\n");
            goto cleanup;
        }

        if (reply(client, "OK\n")) {
            close(fd);
            goto cleanup;
        }

        char buffer[8192];
        ssize_t bytes_read;
        status = 0;

        while ((bytes_read = read(fd, buffer, sizeof(buffer))) != 0) {
            if (bytes_read < 0 && errno == EINTR) continue;

            if (bytes_read < 0 || send_all(client, buffer, (size_t) bytes_read)) {
                status = -1;
                break;
            }
        }

        close(fd);
    }

cleanup:
    free_files(files, file_count);

    if (locked) unlock_user_inbox(username);

    clear_buffer(&user);
    clear_buffer(&number);

    return status;
}


// Each client can issue multiple commands over one connection until QUIT or a communication error.
static void *handle_connection(void *argument) {
    Connection *connection = argument;
    Buffer command = {0};

    while (read_line(connection->socket, &command,FIELD_MAX) == 0) {
        const char *command_string = command.data ? command.data : "";
        int command_status;

        // TODO: Implement Login Handling.

        if (!strcmp(command_string, "SEND")) command_status = handle_send(connection->socket, connection->root);
        else if (!strcmp(command_string, "LIST")) command_status = handle_list(connection->socket, connection->root);
        else if (!strcmp(command_string, "READ")) command_status = handle_read_delete(connection->socket, connection->root, 0);
        else if (!strcmp(command_string, "DEL")) command_status = handle_read_delete(connection->socket, connection->root, 1);
        else if (!strcmp(command_string, "QUIT")) break;
        else command_status = reply(connection->socket, "ERR\n");
        if (command_status) break;
    }

    close(connection->socket);

    free(connection);
    clear_buffer(&command);

    return NULL;
}

int main(const int argc, char **argv) {
    if (argc != 3) print_error_and_exit(false, "Usage: %s <port> <mail-spool-directory>\n", argv[0]);

    signal(SIGPIPE,SIG_IGN);

    errno = 0;
    char *port_end;
    const long port = strtol(argv[1], &port_end, 10);

    if (errno || !*argv[1] || *port_end || port < 1 || port > 65535) print_error_and_exit(false, "Invalid port (1-65535)\n");
    if (mkdir_if_missing(argv[2])) print_error_and_exit(true, "mail spool directory");

    const int server = socket(AF_INET,SOCK_STREAM, 0);

    if (server < 0) print_error_and_exit(true, "socket");

    setsockopt(server,SOL_SOCKET,SO_REUSEADDR, &(int){1}, sizeof(int));

    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons((uint16_t)port);

    // Bind to all IPv4 interfaces and listen for incoming connections.
    if (bind(server, (struct sockaddr *) &address, sizeof(address)) < 0 || listen(server, 5) < 0) {
        close(server);

        print_error_and_exit(true, "bind/listen");
    }

    printf("TW-Mailer C server listening on port %ld\n", port);
    fflush(stdout);

    for (;;) {
        const int client = accept(server, NULL, NULL);

        if (client < 0) {
            if (errno == EINTR) continue;

            perror("accept");
            continue;
        }

        Connection *connection = malloc(sizeof(Connection));

        if (!connection) {
            close(client);
            continue;
        }

        connection->socket = client;
        connection->root = argv[2];

        pthread_t client_thread;
        const int thread_status = pthread_create(&client_thread, NULL, handle_connection, connection);

        if (thread_status != 0) {
            fprintf(stderr, "pthread_create: %s\n", strerror(thread_status));

            free(connection);
            close(client);

            continue;
        }

        pthread_detach(client_thread);
    }
}

/* LDAP-Code für main
    const char *user = getenv("ldapuser");
    const char *password = getenv("ldappw");

    char input[256] = {0};
    char dn[256];

    LDAP *handle = NULL;
    LDAPMessage *result = NULL;

    char uid[] = "uid";
    char cn[] = "cn";

    char *attributes[] = {
        uid,
        cn,
        NULL
    };

    int rc;

    // Read username from command line
    if (argc >= 3 && strcmp(argv[1], "--user") == 0)
    {
        user = argv[2];
    }

    // Read password interactively
    if (argc == 4 && strcmp(argv[3], "--pw") == 0)
    {
        if (read_password(input, sizeof(input)) != 0)
        {
            fprintf(stderr, "Password input failed\n");

            return EXIT_FAILURE;
        }

        password = input;
    }

    // Build Distinguished Name
    rc = myldap_build_dn(
        user ? user : "",
        dn,
        sizeof(dn)
    );

    // Establish connection
    if (rc == LDAP_SUCCESS)
    {
        rc = myldap_connect(
            &handle,
            MYLDAP_URI
        );
    }

    // Authenticate
    if (rc == LDAP_SUCCESS)
    {
        rc = myldap_bind(
            handle,
            dn,
            password ? password : ""
        );
    }

    // Perform search
    if (rc == LDAP_SUCCESS)
    {
        rc = myldap_search(
            handle,
            MYLDAP_BASE,
            MYLDAP_FILTER,
            attributes,
            &result
        );
    }

    // Print results or error
    if (rc == LDAP_SUCCESS)
    {
        myldap_print_results(handle, result);
    }
    else
    {
        fprintf(
            stderr,
            "LDAP error: %s\n",
            ldap_err2string(rc)
        );
    }

    // Cleanup
    myldap_free_results(result);
    myldap_disconnect(handle);

    return rc == LDAP_SUCCESS
        ? EXIT_SUCCESS
        : EXIT_FAILURE;
 */
