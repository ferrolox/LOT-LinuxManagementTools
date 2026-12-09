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
#include <ldap.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <time.h>

#ifdef __APPLE__
#define SEND_FLAGS 0
#elif defined(__linux__)
#define SEND_FLAGS MSG_NOSIGNAL
#else
#error "Unsupported operating system"
#endif

#include "authentication.h"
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

// Each connection keeps its own authentication state and client information, allowing multiple clients to be handled independently.
typedef struct {
    int socket;
    const char *search_root;
    char username[9];
    char address[INET_ADDRSTRLEN];
    bool authenticated;
} Connection;

// Failed attempts are tracked per username and IP address rather than globally.
typedef struct {
    char username[9];
    char address[INET_ADDRSTRLEN];
    int attempts;
} LoginHistory;

static LoginHistory *login_history = NULL;
static size_t login_history_count = 0;

// Centralize fatal startup errors so every failure terminates with a consistent message.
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

// Resetting the entire structure prevents stale lengths and capacities after freeing its allocation.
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

        // Doubling capacity reduces the number of reallocations when receiving larger messages.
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
        // Reading one byte at a time prevents data from the next protocol field or command from being consumed.
        const ssize_t bytes_received = recv(fd, &character, 1, 0);

        // Interrupted system calls are retried because no protocol data was necessarily received.
        if (bytes_received < 0 && errno == EINTR) continue;
        if (bytes_received < 0) return -1;
        if (bytes_received == 0) return 1;

        if (character == '\n') {
            // Accept CRLF input as well as LF without retaining the carriage return in the field.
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

// Keep protocol responses consistent by routing them through the same complete-send implementation.
static int reply(const int fd, const char *message) {
    return send_all(fd, message, strlen(message));
}

// Validate usernames before using them to construct filesystem paths.
static int validate_user(const char *username) {
    const size_t username_length = strlen(username);

    if (!username_length || username_length > USER_MAX) return 0;

    // Restricting the character set prevents usernames from introducing path separators or traversal components.
    for (; *username; ++username) {
        if (!(*username >= 'a' && *username <= 'z') && !(*username >= '0' && *username <= '9')) {
            return 0;
        }
    }
    return 1;
}

// snprintf allows path construction to be checked for truncation before the resulting path is used.
static int construct_directory_path(char *destination, const size_t destination_size, const char *search_root, const char *username) {
    const int written_length = snprintf(destination, destination_size, "%s/%s", search_root, username);

    return written_length >= 0 && (size_t) written_length < destination_size ? 0 : -1;
}

// An existing path is accepted only if it is actually a directory.
static int mkdir_if_missing(const char *directory_path) {
    if (mkdir(directory_path, 0700) == 0) return 0;
    if (errno != EEXIST) return -1;

    struct stat directory_status;

    return stat(directory_path, &directory_status) == 0 && S_ISDIR(directory_status.st_mode) ? 0 : -1;
}

// Compare numeric IDs rather than filenames so that message 10 follows message 9 instead of message 1.
static int file_cmp(const void *left_entry, const void *right_entry) {
    const MailFile *left_file = left_entry, *right_file = right_entry;

    return (left_file->id > right_file->id) - (left_file->id < right_file->id);
}

// Each filename is allocated separately, so both the names and the containing array must be freed.
static void free_files(MailFile *files, const size_t file_count) {
    for (size_t file_index = 0; file_index < file_count; file_index++) free(files[file_index].name);

    free(files);
}

// Ignore unrelated directory entries so only files following the server's message naming convention are considered.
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

        // Grow the array only when necessary instead of allocating space for every possible directory entry.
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

        // Copy directory entry names because their storage is managed by readdir and reused on subsequent calls.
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

    // Sorting by numeric ID makes message numbering independent of filesystem directory order.
    qsort(files, file_count, sizeof(*files), file_cmp);
    *result_files = files;
    *result_count = file_count;
    return 0;
}

// Keep path construction in one helper so all message-file paths receive the same truncation check.
static int path_for(char *destination, const size_t destination_size, const char *directory, const char *filename) {
    const int written_length = snprintf(destination, destination_size, "%s/%s", directory, filename);
    return written_length >= 0 && (size_t) written_length < destination_size ? 0 : -1;
}

// write() can also complete only part of a request, so file contents require the same treatment as socket data.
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
static int save_mail(const char *search_root, const char *receiver, const Buffer *mail) {
    // Serialize writes to the same inbox so message IDs cannot be assigned concurrently.
    if (lock_user_inbox(receiver) != 0) return -1;

    char directory[PATH_MAX], temporary_file[PATH_MAX] = {0}, final_file[PATH_MAX];
    int result = -1;
    int fd = -1;

    if (construct_directory_path(directory, sizeof(directory), search_root, receiver) || mkdir_if_missing(directory)) goto cleanup;

    MailFile *files = NULL;
    size_t file_count = 0;

    if (list_files(directory, &files, &file_count)) goto cleanup;

    // Since the list is sorted, the last entry contains the highest existing message ID.
    unsigned long long message_id = file_count ? files[file_count - 1].id : 0;
    free_files(files, file_count);

    if (message_id == ULLONG_MAX) goto cleanup;

    int written_length = snprintf(temporary_file, sizeof(temporary_file), "%s/.temporary_fileXXXXXX", directory);
    if (written_length < 0 || (size_t) written_length >= sizeof(temporary_file)) goto cleanup;

    // mkstemp creates a unique temporary file, preventing concurrent writes from using the same filename.
    fd = mkstemp(temporary_file);
    if (fd < 0) goto cleanup;

    int write_status = write_all_file(fd, mail->data, mail->length);

    // Flush file contents before publishing the message so a successful rename does not expose unwritten data.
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
        // The rename exposes the completed message under its final name only after writing has finished.
        if (!write_status && rename(temporary_file, final_file)) write_status = -1;
    }

    if (write_status) unlink(temporary_file);
    else result = 0;

cleanup:
    // Remove unfinished temporary files on every failure path so they cannot accumulate in the mailbox.
    if (fd >= 0) close(fd);
    if (result != 0 && temporary_file[0]) unlink(temporary_file);

    unlock_user_inbox(receiver);
    return result;
}

// The subject is the third line of each stored message, after sender and receiver.
static int send_subject(const int socket, const char *path) {
    FILE *file = fopen(path, "rb");

    if (!file) return -1;

    char *line = NULL;
    size_t line_capacity = 0;
    ssize_t line_length = 0;

    // Read exactly the first three fields because only the subject is needed for LIST.
    for (int line_number = 0; line_number < 3; line_number++) {
        line_length = getline(&line, &line_capacity, file);

        if (line_length < 0) {
            free(line);
            fclose(file);
            return -1;
        }
    }

    int status = send_all(socket, line, (size_t) line_length);

    if (line_length == 0 || line[line_length - 1] != '\n') status = status ? status : reply(socket, "\n");

    free(line);
    fclose(file);
    return status;
}

static int handle_send(const int socket, const char *search_root, const char *sender) {
    Buffer line = {0}, mail = {0};
    char receiver[USER_MAX + 1] = {0};
    int valid = 1, status = -1;

    // Add sender from session information.
    if (!sender || !validate_user(sender)) goto cleanup;
    if (append(&mail, sender, strlen(sender)) || append(&mail, "\n", 1)) goto cleanup;

    // Read receiver and subject.
    for (int line_number = 0; line_number < 2; line_number++) {
        const int read_status = read_line(socket, &line,FIELD_MAX);

        if (read_status) goto cleanup;
        if (line_number == 0) {
            if (!validate_user(line.data ? line.data : ""))
                valid = 0;
            else
                strcpy(receiver, line.data);
            }
            else if (line.length > SUBJECT_MAX) {
                valid = 0;
            }

            if (append(&mail, line.data ? line.data : "", line.length) || append(&mail, "\n", 1))
                goto cleanup;
    }

    // Continue consuming the body even when metadata is invalid to keep the protocol synchronized.
    for (;;) {
        if (read_line(socket, &line, 0)) goto cleanup;
        if (line.length == 1 && line.data[0] == '.') break;
        // The dot terminator marks the end of the body while allowing the message itself to span multiple lines.
        if (valid && (append(&mail, line.data ? line.data : "", line.length) || append(&mail, "\n", 1))) goto cleanup;
    }

    // Store the terminator with the message so the original body boundary is preserved in the mailbox.
    if (valid && append(&mail, ".\n", 2)) goto cleanup;

    status = reply(socket, valid && save_mail(search_root, receiver, &mail) == 0 ? "OK\n" : "ERR\n");

cleanup:
    clear_buffer(&line);
    clear_buffer(&mail);
    return status;
}

static int handle_list(const int socket, const char *search_root, const char *username) {
    char directory[PATH_MAX];

    MailFile *files = NULL;

    size_t file_count = 0;
    int status = -1;
    bool locked = false;

    // Lock the inbox while collecting and sending its contents to prevent concurrent modifications.
    if (!validate_user(username) || lock_user_inbox(username) != 0) goto cleanup;

    locked = true;

    if (construct_directory_path(directory, sizeof(directory), search_root, username) || list_files(directory, &files, &file_count)) goto cleanup;

    char message_count[64];
    const int written_length = snprintf(message_count, sizeof(message_count), "%zu\n", file_count);

    // Send the count first so the client knows exactly how many subject lines to read.
    if (written_length < 0 || (size_t) written_length >= sizeof(message_count) || send_all(socket, message_count, (size_t) written_length)) goto cleanup;

    // LIST transmits only subjects; clients request full message contents separately through READ.
    for (size_t file_index = 0; file_index < file_count; file_index++) {
        char message_path[PATH_MAX];

        if (path_for(message_path, sizeof(message_path), directory, files[file_index].name) || send_subject(socket, message_path)) goto cleanup;
    }

    status = 0;

cleanup:
    free_files(files, file_count);

    if (locked) unlock_user_inbox(username);

    return status;
}

static int parse_index(const char *number_string, size_t *message_index) {
    if (!number_string || !*number_string) return -1;

    // Reject signs and other characters instead of relying on strtoull's more permissive parsing.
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
static int skip_first_line(const int fd) {
    char character;
    ssize_t bytes_read;

    // Read until the sender field ends so READ returns the same remaining format stored by SEND.
    for (;;){
        bytes_read = read(fd, &character, 1);

        if (bytes_read < 0 && errno == EINTR) continue;

        if (bytes_read <= 0) return -1;

        if (character == '\n') return 0;
    }
}


static int handle_read_delete(const int socket, const char *search_root, const char *username, const int del) {
    char directory[PATH_MAX], path[PATH_MAX];

    Buffer number = {0};
    MailFile *files = NULL;

    size_t file_count = 0, message_index = 0;
    int status = -1;
    bool locked = false;

    if (read_line(socket, &number, FIELD_MAX)) goto cleanup;

    // Use the same inbox lock for READ and DEL to prevent concurrent deletion or replacement of the selected message.
    if (!validate_user(username) || parse_index(number.data, &message_index) || lock_user_inbox(username) != 0) {
        status = reply(socket, "ERR\n");
        goto cleanup;
    }

    locked = true;

    if (construct_directory_path(directory, sizeof(directory), search_root, username)
        || list_files(directory, &files, &file_count)
        || message_index > file_count
        || path_for(path, sizeof(path), directory, files[message_index - 1].name)) {
        status = reply(socket, "ERR\n");
        goto cleanup;
    }

    if (del) status = reply(socket, unlink(path) == 0 ? "OK\n" : "ERR\n");
    else {
        const int fd = open(path, O_RDONLY);

        if (fd < 0) {
            status = reply(socket, "ERR\n");
            goto cleanup;
        }

        // Skip the sender line to match the SEND protocol.
        if (skip_first_line(fd) != 0) {
            close(fd);
            status = reply(socket, "ERR\n");
            goto cleanup;
        }

        if (reply(socket, "OK\n")) {
            close(fd);
            goto cleanup;
        }

        char buffer[8192];
        ssize_t bytes_read;
        status = 0;

        // Stream the file instead of loading the entire message into memory.
        while ((bytes_read = read(fd, buffer, sizeof(buffer))) != 0) {
            if (bytes_read < 0 && errno == EINTR) continue;

            if (bytes_read < 0 || send_all(socket, buffer, (size_t) bytes_read)) {
                status = -1;
                break;
            }
        }

        close(fd);
    }

cleanup:
    free_files(files, file_count);

    if (locked) unlock_user_inbox(username);

    clear_buffer(&number);

    return status;
}

// The authorization mutex protects shared blacklist and login history data, but is released during LDAP communication.
static int handle_authentication(Connection *connection) {
    int status = -1;
    bool locked = false;
    bool communication_error = false;
    FILE *blacklist = NULL;

    Buffer username = {0};
    Buffer password = {0};

    // Credentials are read as separate protocol fields before any authentication checks are performed.
    if (read_line(connection->socket, &username, FIELD_MAX) || read_line(connection->socket, &password, FIELD_MAX)) {
        communication_error = true;
        goto cleanup;
    }

    if (connection->authenticated) {
        status = 0;
        goto cleanup;
    }

    if (!connection->address[0]) goto cleanup;

    if (username.data == NULL || !validate_user(username.data)) goto cleanup;
    if (lock_authorization_registry() != 0) goto cleanup;
    locked = true;

    blacklist = fopen("blacklist.txt", "r");

    if (blacklist == NULL && errno != ENOENT) {
        perror("fopen");
        goto cleanup;
    }

    const time_t current_time = time(NULL);

    if (current_time == (time_t)-1) goto cleanup;
    if (blacklist != NULL) {
        char entry[256];

        // Check every stored entry because multiple IP addresses may be blacklisted independently.
        while (fgets(entry, sizeof(entry), blacklist)) {
            char *separator = strchr(entry, '@');

            if (separator == NULL) continue;

            *separator = '\0';

            char *end;
            const long long expiration = strtoll(separator + 1, &end, 10);

            if (end == separator + 1 || (*end != '\n' && *end != '\0')) continue;
            if (strcmp(entry, connection->address) == 0 && expiration > (long long)current_time) goto cleanup;
        }

        if (ferror(blacklist)) {
            perror("fgets-blacklist");
            goto cleanup;
        }

        if (fclose(blacklist) != 0) {
            blacklist = NULL;
            perror("fclose-blacklist");
            goto cleanup;
        }

        blacklist = NULL;
    }

    // LDAP can block on network communication, so it must not hold the authorization mutex.
    if (unlock_authorization_registry() != 0) {
        locked = false;
        fprintf(stderr, "Failed to unlock authorization registry\n");
        goto cleanup;
    }

    locked = false;

    if (password.data == NULL || password.length == 0 || authenticate(URI, username.data, password.data) != LDAP_SUCCESS) {
        fprintf(stderr, "Authentication failed for user '%s'.\n", username.data);

        if (lock_authorization_registry() != 0) goto cleanup;
        locked = true;

        size_t i;

        // Find the existing counter for this exact username/IP pair before creating a new entry.
        for (i = 0; i < login_history_count; i++) {
            if (strcmp(login_history[i].username, username.data) == 0 && strcmp(login_history[i].address, connection->address) == 0) break;
        }

        if (i == login_history_count) {
            // realloc preserves the existing counters while extending the shared history array.
            LoginHistory *new_history = realloc(login_history, (login_history_count + 1) * sizeof(LoginHistory));

            if (new_history == NULL) {
                perror("realloc");
                goto cleanup;
            }

            login_history = new_history;

            strcpy(login_history[i].username, username.data);
            strcpy(login_history[i].address, connection->address);

            login_history[i].attempts = 0;

            login_history_count++;
        }

        login_history[i].attempts++;

        if (login_history[i].attempts >= 3) {
            // Append rather than overwrite so other active blacklist entries remain in effect.
            blacklist = fopen("blacklist.txt", "a");

            if (blacklist == NULL) {
                perror("fopen-blacklist");
                goto cleanup;
            }

            const time_t ban_time = time(NULL);
            if (ban_time == (time_t)-1) goto cleanup;

            if (fprintf(blacklist, "%s@%lld\n", connection->address, (long long)ban_time + 60) < 0) {
                perror("fprintf-blacklist");
                goto cleanup;
            }

            if (fflush(blacklist) != 0) {
                perror("fflush-blacklist");
                goto cleanup;
            }

            // Reset the counter after recording the temporary blacklist entry.
            login_history[i].attempts = 0;
        }

        goto cleanup;
    }

    if (lock_authorization_registry() != 0) goto cleanup;
    locked = true;

    // Reset the failed-attempt counter after a successful login.
    for (size_t i = 0; i < login_history_count; i++) {
        if (strcmp(login_history[i].username, username.data) == 0 && strcmp(login_history[i].address, connection->address) == 0) {

            login_history[i].attempts = 0;
            break;
        }
    }

    // Authentication state belongs to this connection, so other clients remain unaffected.
    status = 0;
    connection->authenticated = true;
    strcpy(connection->username, username.data);

cleanup:
    if (blacklist != NULL) {
        if (fclose(blacklist) != 0) {
            perror("fclose-blacklist");
            status = -1;
        }
    }

    // All paths converge here so resources and the authorization lock are released consistently.
    if (locked) unlock_authorization_registry();

    clear_buffer(&username);
    clear_buffer(&password);

    if (communication_error) return -1;
    return reply(connection->socket, status == 0 ? "OK\n" : "ERR\n");
}

// Each client can issue multiple commands over one connection until QUIT or a communication error.
static void *handle_connection(void *argument) {
    Connection *connection = argument;
    Buffer command = {0};

    while (read_line(connection->socket, &command,FIELD_MAX) == 0) {
        const char *command_string = command.data ? command.data : "";
        int command_status;

        if (!strcmp(command_string, "QUIT")) break;
        // Commands other than LOGIN and QUIT require an authenticated session.
        if (!strcmp(command_string, "LOGIN")) command_status = handle_authentication(connection);
        else if (!connection->authenticated) command_status = reply(connection->socket, "ERR\n");
        else if (!strcmp(command_string, "SEND")) command_status = handle_send(connection->socket, connection->search_root, connection->username);
        else if (!strcmp(command_string, "LIST")) command_status = handle_list(connection->socket, connection->search_root, connection->username);
        else if (!strcmp(command_string, "READ")) command_status = handle_read_delete(connection->socket, connection->search_root, connection->username, 0);
        else if (!strcmp(command_string, "DEL")) command_status = handle_read_delete(connection->socket, connection->search_root, connection->username,1);
        else command_status = reply(connection->socket, "ERR\n");
        if (command_status) break;
    }

    // The worker owns the accepted socket and releases it when the client disconnects or QUIT is received.
    close(connection->socket);

    free(connection);
    clear_buffer(&command);

    return NULL;
}

int main(const int argc, char **argv) {
    if (argc != 3) print_error_and_exit(false, "Usage: %s <port> <mail-spool-directory>\n", argv[0]);

    // Prevent disconnected clients from terminating the entire server through a failed socket write.
    signal(SIGPIPE,SIG_IGN);

    errno = 0;
    char *port_end;
    const long port = strtol(argv[1], &port_end, 10);

    if (errno || !*argv[1] || *port_end || port < 1 || port > 65535) print_error_and_exit(false, "Invalid port (1-65535)\n");
    if (mkdir_if_missing(argv[2])) print_error_and_exit(true, "mail spool directory");

    const int listening_socket = socket(AF_INET, SOCK_STREAM, 0);

    if (listening_socket < 0) print_error_and_exit(true, "socket");
    // Allow the server to reuse its listening port after a restart when the previous socket is still in TIME_WAIT.
    if (setsockopt(listening_socket, SOL_SOCKET, SO_REUSEADDR, &(int){1}, sizeof(int)) < 0) {
        close(listening_socket);

        print_error_and_exit(true, "setsockopt");
    }

    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons((uint16_t)port);

    // Bind to all IPv4 interfaces and listen for incoming connections.
    if (bind(listening_socket, (struct sockaddr *) &address, sizeof(address)) < 0 || listen(listening_socket, 5) < 0) {
        close(listening_socket);

        print_error_and_exit(true, "bind/listen");
    }

    printf("TW-Mailer C server listening on port %ld\n", port);
    fflush(stdout);

    for (;;) {
        struct sockaddr_in client_information;
        socklen_t length = sizeof(client_information);

        const int socket = accept(listening_socket, (struct sockaddr *) &client_information, &length);

        if (socket < 0) {
            if (errno == EINTR) continue;

            perror("accept");
            continue;
        }

        // Allocate connection state separately so each worker has data that remains valid for its lifetime.
        Connection *connection = malloc(sizeof(Connection));

        if (!connection) {
            close(socket);
            continue;
        }

        // Convert the client's IP address to a string for logging and blacklist checks.
        if (inet_ntop(AF_INET, &client_information.sin_addr, connection->address, sizeof(connection->address)) == NULL) {
            perror("inet_ntop");

            free(connection);
            close(socket);

            continue;
        }

        connection->socket = socket;
        connection->search_root = argv[2];
        connection->username[0] = '\0';
        connection->authenticated = false;

        pthread_t thread;
        const int thread_status = pthread_create(&thread, NULL, handle_connection, connection);

        if (thread_status != 0) {
            fprintf(stderr, "pthread_create: %s\n", strerror(thread_status));

            free(connection);
            close(socket);

            continue;
        }

        // Detaching allows completed client threads to release their resources without being joined.
        pthread_detach(thread);
    }
}