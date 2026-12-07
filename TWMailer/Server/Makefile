CC = gcc
CFLAGS = -Wall -Wextra -Wpedantic -std=c11 -O2 -pthread
LDLIBS = -lldap -llber

TARGET = TWMailerServer
SOURCE = main.c synchronization.c authentication.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SOURCE) synchronization.h authentication.h
	$(CC) $(CFLAGS) $(SOURCE) -o $(TARGET) $(LDLIBS)

clean:
	rm -f $(TARGET)