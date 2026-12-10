CC     = gcc
CFLAGS = -std=c99 -Wall -Wextra -Werror -O2
SRC    = src/project17_auth.c

ifeq ($(OS),Windows_NT)
	BIN = auth_system.exe
	RM  = del /Q
else
	BIN = auth_system
	RM  = rm -f
endif

.PHONY: all run clean

all: $(BIN)

$(BIN): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(BIN)

run: $(BIN)
	./$(BIN)

clean:
	$(RM) $(BIN)
