CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11 -O2
TARGET  = cipher
SRCS    = main.c rc2.c rc6.c
HDRS    = rc2.h rc6.h

$(TARGET): $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS)

test: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: test clean
