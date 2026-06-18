CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -Wno-format-truncation -Wno-stringop-truncation
BINDIR  = ../bin

.PHONY: all clean

all: $(BINDIR)/inotify_watcher $(BINDIR)/thread_runner

$(BINDIR)/inotify_watcher: inotify_watcher.c | $(BINDIR)
	$(CC) $(CFLAGS) -o $@ $<

$(BINDIR)/thread_runner: thread_runner.c | $(BINDIR)
	$(CC) $(CFLAGS) -pthread -o $@ $< -lrt

$(BINDIR):
	mkdir -p $(BINDIR)

clean:
	rm -f $(BINDIR)/inotify_watcher $(BINDIR)/thread_runner
