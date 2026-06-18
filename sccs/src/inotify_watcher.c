/*
 * inotify_watcher.c — SCCS real-time file integrity event source
 * Usage: inotify_watcher <watched_files.conf> <sccs_root>
 *
 * Reads the list of files to monitor from watched_files.conf, registers
 * inotify watches, then prints a structured event line to stdout for every
 * IN_CLOSE_WRITE, IN_ATTRIB, IN_DELETE_SELF, or IN_MOVE_SELF event.
 *
 * Output format (one line per event, flushed immediately):
 *   MODIFIED /etc/passwd
 *   ATTRIB   /etc/shadow
 *   DELETED  /etc/sudoers
 *   MOVED    /etc/hosts
 *
 * Pipe this output into lib/integrity.sh for hash-based verification.
 * Exits cleanly on SIGINT or SIGTERM.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <limits.h>
#include <sys/inotify.h>
#include <sys/stat.h>

#define MAX_WATCHES  128
#define EVENT_SIZE   (sizeof(struct inotify_event))
#define BUF_LEN      (64 * (EVENT_SIZE + NAME_MAX + 1))

typedef struct {
    int  wd;
    char path[PATH_MAX];
} watch_entry_t;

static volatile sig_atomic_t g_running = 1;
static int                   g_ifd     = -1;
static watch_entry_t         g_watches[MAX_WATCHES];
static int                   g_nwatches = 0;

static void sighandler(int sig)
{
    (void)sig;
    g_running = 0;
    /* Wake the blocking read() by closing the fd from signal context.
     * Not strictly async-signal-safe but works in practice on Linux. */
}

static const char *event_name(uint32_t mask)
{
    if (mask & IN_CLOSE_WRITE)  return "MODIFIED";
    if (mask & IN_ATTRIB)       return "ATTRIB";
    if (mask & IN_DELETE_SELF)  return "DELETED";
    if (mask & IN_MOVE_SELF)    return "MOVED";
    return "UNKNOWN";
}

/* Add an inotify watch for a path; stores entry in g_watches[]. */
static int add_watch(const char *path)
{
    if (g_nwatches >= MAX_WATCHES) {
        fprintf(stderr, "[inotify_watcher] Too many watches (max %d)\n", MAX_WATCHES);
        return -1;
    }

    uint32_t mask = IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF;
    int wd = inotify_add_watch(g_ifd, path, mask);
    if (wd < 0) {
        fprintf(stderr, "[inotify_watcher] Cannot watch '%s': %s\n", path, strerror(errno));
        return -1;
    }

    g_watches[g_nwatches].wd = wd;
    size_t plen = strlen(path);
    if (plen >= PATH_MAX) plen = PATH_MAX - 1;
    memcpy(g_watches[g_nwatches].path, path, plen);
    g_watches[g_nwatches].path[plen] = '\0';
    g_nwatches++;
    return wd;
}

/* Find a watch_entry_t by inotify watch descriptor. */
static watch_entry_t *find_entry_by_wd(int wd)
{
    for (int i = 0; i < g_nwatches; i++) {
        if (g_watches[i].wd == wd)
            return &g_watches[i];
    }
    return NULL;
}

/* Re-watch a path after a DELETE_SELF or MOVE_SELF (atomic editor saves). */
static void rewatch(watch_entry_t *entry)
{
    struct timespec ts = { 0, 150000000L }; /* 150 ms */
    nanosleep(&ts, NULL);

    struct stat st;
    if (stat(entry->path, &st) != 0) {
        /* File truly gone */
        return;
    }

    inotify_rm_watch(g_ifd, entry->wd);

    uint32_t mask = IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF;
    int new_wd = inotify_add_watch(g_ifd, entry->path, mask);
    if (new_wd < 0) {
        fprintf(stderr, "[inotify_watcher] Re-watch failed for '%s': %s\n",
                entry->path, strerror(errno));
        return;
    }
    entry->wd = new_wd;
}

int main(int argc, char *argv[])
{
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <watched_files.conf> <sccs_root>\n", argv[0]);
        return 1;
    }

    const char *conf_path = argv[1];

    /* Install signal handlers */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sighandler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    /* Open inotify instance */
    g_ifd = inotify_init();
    if (g_ifd < 0) {
        perror("[inotify_watcher] inotify_init");
        return 1;
    }

    /* Read conf file and register watches */
    FILE *fp = fopen(conf_path, "r");
    if (!fp) {
        fprintf(stderr, "[inotify_watcher] Cannot open '%s': %s\n", conf_path, strerror(errno));
        close(g_ifd);
        return 1;
    }

    char line[PATH_MAX];
    while (fgets(line, sizeof(line), fp)) {
        /* Strip trailing newline / whitespace */
        size_t len = strlen(line);
        while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r' || line[len-1] == ' '))
            line[--len] = '\0';

        if (len == 0 || line[0] == '#')
            continue;

        add_watch(line);
    }
    fclose(fp);

    if (g_nwatches == 0) {
        fprintf(stderr, "[inotify_watcher] No files to watch — check '%s'\n", conf_path);
        close(g_ifd);
        return 1;
    }

    fprintf(stderr, "[inotify_watcher] Watching %d file(s)\n", g_nwatches);
    fflush(stderr);

    /* Event read loop */
    char buf[BUF_LEN] __attribute__((aligned(8)));

    while (g_running) {
        ssize_t len = read(g_ifd, buf, sizeof(buf));
        if (len < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EBADF)   /* fd closed by signal handler */
                break;
            perror("[inotify_watcher] read");
            break;
        }

        char *ptr = buf;
        while (ptr < buf + len) {
            struct inotify_event *ev = (struct inotify_event *)ptr;
            ptr += EVENT_SIZE + ev->len;

            /* Skip events we don't care about */
            if (!(ev->mask & (IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF)))
                continue;

            watch_entry_t *entry = find_entry_by_wd(ev->wd);
            if (!entry)
                continue;

            const char *evname = event_name(ev->mask);

            /* Print structured event line */
            printf("%s %s\n", evname, entry->path);
            fflush(stdout);

            /* Re-register watch after atomic rename (editors like vim/nano) */
            if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF)) {
                rewatch(entry);
            }
        }
    }

    close(g_ifd);
    fprintf(stderr, "[inotify_watcher] Exiting\n");
    return 0;
}
