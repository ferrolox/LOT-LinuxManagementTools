CC = gcc
CFLAGS = -Wall -Wextra -Wpedantic -std=c11 -O2 -pthread
LDLIBS = -lldap -llber

CLIENT_TARGET = TWMailerClient
SERVER_TARGET = TWMailerServer

CLIENT_SOURCE = client/main.c
SERVER_SOURCE = server/main.c server/synchronization.c server/authentication.c

.PHONY: all client server clean

all: client server

client: $(CLIENT_TARGET)

server: $(SERVER_TARGET)

$(CLIENT_TARGET): $(CLIENT_SOURCE)
	$(CC) $(CFLAGS) $(CLIENT_SOURCE) -o $(CLIENT_TARGET)

$(SERVER_TARGET): $(SERVER_SOURCE) server/synchronization.h server/authentication.h
	$(CC) $(CFLAGS) $(SERVER_SOURCE) -o $(SERVER_TARGET) $(LDLIBS)

clean:
	rm -f $(CLIENT_TARGET) $(SERVER_TARGET)