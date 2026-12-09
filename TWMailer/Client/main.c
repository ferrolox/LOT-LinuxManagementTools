#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <stdbool.h>
#include <termios.h>

#define USER_MAX 8
#define SUBJECT_MAX 80

static int read_input(const char *prompt, char **buffer, size_t *capacity) {
    printf("%s", prompt);
    fflush(stdout);

    // getline() avoids fixed input limits for user-provided fields and messages.
    ssize_t length = getline(buffer, capacity, stdin);

    if (length < 0) return feof(stdin) ? 1 : -1;
    if (length > 0 && (*buffer)[length - 1] == '\n') (*buffer)[--length] = '\0';
    if (length > 0 && (*buffer)[length - 1] == '\r') (*buffer)[--length] = '\0';

    return 0;
}

static int read_username(const char *prompt, char **username, size_t *capacity) {
    const int result = read_input(prompt, username, capacity);

    if (result != 0) return -1;

    const size_t length = strlen(*username);

    // Validate usernames locally to avoid sending requests the server would reject.
    if (length == 0 || length > USER_MAX ||
        strspn(*username, "abcdefghijklmnopqrstuvwxyz0123456789") != length) {
        fprintf(stderr, "Invalid username. Use 1-8 lowercase letters or digits.\n");
        return 1;
    }

    return 0;
}

static int read_password(const char *prompt, char **password, size_t *capacity) {
    struct termios default_configuration, modified_configuration;

    // Save the terminal configuration so password input can be hidden and the original settings restored afterwards.
    if (tcgetattr(STDIN_FILENO, &default_configuration) == -1) {
        perror("tcgetattr");
        return -1;
    }

    modified_configuration = default_configuration;
    modified_configuration.c_lflag &= (tcflag_t) ~ECHO;

    // Disable terminal echo so the password is not displayed while being entered.
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &modified_configuration) == -1) {
        perror("tcsetattr");
        return -1;
    }

    const int result = read_input(prompt, password, capacity);

    // Restore the original terminal settings even when reading the password fails.
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &default_configuration) == -1) {
        perror("tcsetattr");
        printf("\n");
        return -1;
    }

    printf("\n");
    return result;
}

static int read_message_number(int *number) {
    char *input = NULL;
    size_t capacity = 0;

    int result = read_input("Message number: ", &input, &capacity);
    if (result != 0) {
        if (result == 1) result = -1;
        goto cleanup;
    }

    // Parse the input numerically so invalid characters and values outside the supported range can be rejected.
    errno = 0;
    char *end;
    const long value = strtol(input, &end, 10);

    if (errno != 0 || end == input || *end != '\0' || value <= 0 || value > INT_MAX) {
        fprintf(stderr, "Invalid message number.\n");
        result = 1;
        goto cleanup;
    }

    *number = (int) value;
    result = 0;

cleanup:
    free(input);
    return result;
}

// TCP may transmit only part of a buffer, so the remaining bytes must be sent separately.
static int send_all(const int client_socket, const char *buffer, const size_t length) {
    size_t total_sent = 0;

    while (total_sent < length) {
        const ssize_t sent = send(client_socket, buffer + total_sent, length - total_sent, MSG_NOSIGNAL);

        if (sent < 0 && errno == EINTR) continue;
        if (sent < 0) {
            perror("send");
            return -1;
        }

        if (sent == 0) {
            fprintf(stderr, "Connection closed while sending.\n");
            return -1;
        }

        total_sent += (size_t) sent;
    }

    return 0;
}

static int send_line(const int client_socket, const char *line) {
    // The protocol uses newline-delimited fields, so each transmitted field gets its own terminator.
    if (send_all(client_socket, line, strlen(line)) != 0) return -1;

    return send_all(client_socket, "\n", 1);
}

// Reading one byte at a time prevents consuming data from subsequent protocol fields.
static int read_line(const int client_socket, char **buffer, size_t *capacity) {
    size_t length = 0;

    if (*buffer == NULL || *capacity == 0) {
        *capacity = 128;
        *buffer = malloc(*capacity);

        if (*buffer == NULL) {
            perror("malloc");
            return -1;
        }
    }

    while (1) {
        char character;
        const ssize_t received = recv(client_socket, &character, 1, 0);

        if (received < 0 && errno == EINTR) continue;
        if (received < 0) {
            perror("recv");
            return -1;
        }

        if (received == 0) {
            if (length == 0) fprintf(stderr, "Server disconnected.\n");
            else fprintf(stderr, "Incomplete response from server.\n");

            return -1;
        }

        if (character == '\n') {
            (*buffer)[length] = '\0';

            if (length > 0 && (*buffer)[length - 1] == '\r') (*buffer)[--length] = '\0';
            return 0;
        }

        // Resize dynamically to support longer lines without overflowing the buffer.
        if (length + 1 >= *capacity) {
            if (*capacity > SIZE_MAX / 2) {
                fprintf(stderr, "Response line is too large.\n");
                return -1;
            }

            const size_t new_capacity = *capacity * 2;
            char *new_buffer = realloc(*buffer, new_capacity);

            if (new_buffer == NULL) {
                perror("realloc");
                return -1;
            }

            *buffer = new_buffer;
            *capacity = new_capacity;
        }

        (*buffer)[length++] = character;
    }
}

static int receive_status(const int client_socket) {
    char *response = NULL;
    size_t capacity = 0;

    int result = read_line(client_socket, &response, &capacity);

    // Interpret protocol status responses centrally so commands handle success and rejection consistently.
    if (result == 0) {
        if (strcmp(response, "OK") == 0) printf("Operation successful.\n");
        else if (strcmp(response, "ERR") == 0) {
            printf("Operation failed.\n");
            result = 1;
        }
        else {
            fprintf(stderr, "Unexpected server response: %s\n", response);
            result = -1;
        }
    }

    free(response);
    return result;
}

static int handle_login(const int client_socket) {
    char *username = NULL;
    char *password = NULL;
    char *response = NULL;

    size_t username_capacity = 0;
    size_t password_capacity = 0;
    size_t response_capacity = 0;

    int result = read_username("Username: ", &username, &username_capacity);
    if (result != 0) goto cleanup;

    result = read_password("Password: ", &password, &password_capacity);

    if (result != 0) {
        result = -1;
        goto cleanup;
    }

    // Reject empty passwords before sending LOGIN.
    if (password == NULL || password[0] == '\0') {
        fprintf(stderr, "Password must not be empty.\n");

        result = 1;
        goto cleanup;
    }

    // Send the command and its fields separately because the server reads each protocol field as a line.
    if (send_line(client_socket, "LOGIN") != 0 || send_line(client_socket, username) != 0 || send_line(client_socket, password) != 0) {
        result = -1;
        goto cleanup;
    }

    result = read_line(client_socket, &response, &response_capacity);

    if (result != 0) goto cleanup;

    if (strcmp(response, "OK") == 0) {
        printf("Login successful.\n");
        result = 0;
    }
    else if (strcmp(response, "ERR") == 0) {
        printf("Login failed. Check your credentials or try again later.\n");
        result = 1;
    }
    else {
        fprintf(stderr, "Unexpected server response: %s\n", response);
        result = -1;
    }

cleanup:
    free(username);
    free(password);
    free(response);

    return result;
}

// The message body is transmitted line by line because its length is unrestricted.
static int handle_send(const int client_socket) {
    char *receiver = NULL;
    char *subject = NULL;
    char *line = NULL;

    size_t receiver_capacity = 0;
    size_t subject_capacity = 0;
    size_t line_capacity = 0;

    int result = read_username("Receiver: ", &receiver, &receiver_capacity);
    if (result != 0) goto cleanup;

    result = read_input("Subject: ", &subject, &subject_capacity);
    if (result != 0) {
        result = -1;
        goto cleanup;
    }

    if (strlen(subject) > SUBJECT_MAX) {
        fprintf(stderr, "Subject must not exceed 80 characters.\n");
        result = 1;
        goto cleanup;
    }

    if (send_line(client_socket, "SEND") != 0 ||
        send_line(client_socket, receiver) != 0 ||
        send_line(client_socket, subject) != 0) {
        result = -1;
        goto cleanup;
    }

    printf("Enter your message. Enter a single '.' to finish:\n");

    // Send each line separately to preserve line breaks without imposing a fixed message size.
    while (1) {
        result = read_input("", &line, &line_capacity);

        if (result != 0) {
            result = -1;
            goto cleanup;
        }

        if (strcmp(line, ".") == 0) break;
        if (send_line(client_socket, line) != 0) {
            result = -1;
            goto cleanup;
        }
    }

    // The dot line marks the end of the message body in the application protocol.
    if (send_line(client_socket, ".") != 0) {
        result = -1;
        goto cleanup;
    }

    result = receive_status(client_socket);

cleanup:
    free(receiver);
    free(subject);
    free(line);

    return result;
}

// The server sends the message count first, determining how many subject lines to receive.
static int handle_list(const int client_socket) {
    int status = -1;

    if (send_line(client_socket, "LIST") != 0) return -1;

    char *response = NULL;
    size_t response_capacity = 0;

    int result = read_line(client_socket, &response, &response_capacity);
    if (result != 0) goto cleanup;

    // Validate the server-provided count before using it to determine how many responses must be read.
    errno = 0;
    char *end;
    const long count = strtol(response, &end, 10);

    if (errno != 0 || end == response || *end != '\0' || count < 0 || count > INT_MAX) {
        fprintf(stderr, "Invalid LIST response from server.\n");
        goto cleanup;
    }

    if (count == 0) {
        printf("Inbox is empty.\n");
        status = 0;
        goto cleanup;
    }

    printf("\nInbox (%ld messages):\n\n", count);

    for (long i = 1; i <= count; i++) {
        result = read_line(client_socket, &response, &response_capacity);

        if (result != 0) goto cleanup;
        printf("%ld. %s\n", i, response);
    }

    printf("\n");
    status = 0;

cleanup:
    free(response);
    return status;
}

// The stored message ends with a dot line, which marks the end of the server response.
static int handle_read(const int client_socket) {
    int status = -1;
    int message_number;
    int result = read_message_number(&message_number);

    if (result != 0) return result;

    char number_buffer[32];
    snprintf(number_buffer, sizeof(number_buffer), "%d", message_number);

    if (send_line(client_socket, "READ") != 0 || send_line(client_socket, number_buffer) != 0) return -1;

    char *response = NULL;
    size_t response_capacity = 0;

    result = read_line(client_socket, &response, &response_capacity);

    if (result != 0) goto cleanup;
    if (strcmp(response, "ERR") == 0) {
        printf("Message could not be found.\n");
        status = 1;

        goto cleanup;
    }

    if (strcmp(response, "OK") != 0) {
        fprintf(stderr, "Unexpected server response: %s\n", response);
        goto cleanup;
    }

    printf("\n---------- MESSAGE ----------\n");

    /* The stored message ends with the dot line written by the server. */
    // Read until the protocol terminator rather than relying on a predetermined message length.
    while (1) {
        result = read_line(client_socket, &response, &response_capacity);

        if (result != 0) goto cleanup;
        if (strcmp(response, ".") == 0) break;

        printf("%s\n", response);
    }

    printf("-----------------------------\n");
    status = 0;

cleanup:
    free(response);
    return status;
}

static int handle_delete(const int client_socket) {
    int message_number;
    const int result = read_message_number(&message_number);

    if (result != 0) return result;

    char number_buffer[32];
    snprintf(number_buffer, sizeof(number_buffer), "%d", message_number);

    if (send_line(client_socket, "DEL") != 0 || send_line(client_socket, number_buffer) != 0) return -1;

    return receive_status(client_socket);
}

// Try each resolved address because an address may be unavailable even if resolution succeeds.
static int connect_to_server(const char *ip, const char *port) {
    struct addrinfo hints;
    struct addrinfo *server_addresses;

    memset(&hints, 0, sizeof(hints));

    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    const int result = getaddrinfo(ip, port, &hints, &server_addresses);

    if (result != 0) {
        fprintf(stderr, "Invalid server address: %s\n", gai_strerror(result));
        return -1;
    }

    int client_socket = -1;

    // DNS resolution can return multiple addresses, so each candidate is tried until a connection succeeds.
    for (const struct addrinfo *address = server_addresses; address != NULL; address = address->ai_next) {
        client_socket = socket(address->ai_family, address->ai_socktype, address->ai_protocol);

        if (client_socket == -1) continue;
        if (connect(client_socket, address->ai_addr, address->ai_addrlen) == 0) break;

        close(client_socket);
        client_socket = -1;
    }

    freeaddrinfo(server_addresses);

    if (client_socket == -1) {
        fprintf(stderr, "Could not connect to server.\n");
        return -1;
    }

    return client_socket;
}

// Keep one TCP connection open and dispatch commands until the user disconnects.
static void command_loop(const int client_socket) {
    bool authenticated = false;
    char *command = NULL;
    size_t capacity = 0;

    printf("\nTW-Mailer Client\n");
    printf("----------------\n");
    printf("Available commands:\n");
    printf("  LOGIN\n");
    printf("  SEND\n");
    printf("  LIST\n");
    printf("  READ\n");
    printf("  DEL\n");
    printf("  QUIT\n\n");

    while (1) {
        int result = read_input("Command: ", &command, &capacity);

        if (result == 1) {
            printf("\nInput closed. Disconnecting.\n");
            break;
        }

        if (result == -1) {
            perror("getline");
            break;
        }

        // Normalize commands so comparisons are case-insensitive without changing the protocol command names.
        for (size_t i = 0; command[i] != '\0'; i++) command[i] = (char) toupper((unsigned char) command[i]);

        printf("\n");

        if (strcmp(command, "QUIT") == 0) {
            if (send_line(client_socket, "QUIT") != 0) fprintf(stderr, "Could not send QUIT command.\n");

            printf("Disconnected.\n");
            break;
        }

        if (strcmp(command, "LOGIN") == 0) {
            if (authenticated) {
                printf("Already logged in.\n");
                continue;
            }

            result = handle_login(client_socket);

            if (result == 0) authenticated = true;
        }
        else if (!authenticated) printf("Please login first.\n");
        else {
            if (strcmp(command, "SEND") == 0) result = handle_send(client_socket);
            else if (strcmp(command, "LIST") == 0) result = handle_list(client_socket);
            else if (strcmp(command, "READ") == 0) result = handle_read(client_socket);
            else if (strcmp(command, "DEL") == 0) result = handle_delete(client_socket);
            else {
                printf("Unknown command. Please enter LOGIN, SEND, LIST, READ, DEL or QUIT.\n");
                continue;
            }
        }

        // Rejected operations can be retried, but a communication error makes the connection unusable.
        if (result == -1) {
            fprintf(stderr, "Communication error. Disconnecting.\n");
            break;
        }

        printf("\n");
    }

    free(command);
}

int main(const int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <ip> <port>\n", argv[0]);
        return EXIT_FAILURE;
    }

    // Validate the port before attempting name resolution or opening a socket.
    errno = 0;
    char *end;
    const long port = strtol(argv[2], &end, 10);

    if (errno != 0 || end == argv[2] || *end != '\0' || port < 1 || port > 65535) {
        fprintf(stderr, "Invalid port number.\n");
        return EXIT_FAILURE;
    }

    const int client_socket = connect_to_server(argv[1], argv[2]);
    if (client_socket == -1) return EXIT_FAILURE;

    printf("Connected to %s:%ld\n", argv[1], port);

    command_loop(client_socket);
    close(client_socket);

    return EXIT_SUCCESS;
}