/*
 * thread_runner.c — SCCS POSIX-threaded surveillance daemon
 * Usage: thread_runner <autoblock:0|1> <target> <logfile> <interval_secs> <sccs_root>
 *
 * Creates 4 POSIX threads, one per surveillance task, each launching the
 * corresponding Bash script as a child process via fork()+exec().
 * Child PIDs are tracked so SIGINT/SIGTERM can cleanly terminate everything.
 *
 * Thread mapping:
 *   Thread 0  → lib/bruteforce.sh   (blocking: tail -F loop)
 *   Thread 1  → lib/tcp_monitor.sh  (polling: loops internally)
 *   Thread 2  → lib/integrity.sh    (blocking: reads inotify_watcher pipe)
 *   Thread 3  → lib/user_monitor.sh (polling: loops internally)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <time.h>
#include <limits.h>

#define NUM_THREADS 4

typedef struct {
    int   autoblock;
    char  target[256];
    char  logfile[PATH_MAX];
    int   interval;
    char  sccs_root[PATH_MAX];
    int   threshold;
    int   thread_idx;
} task_args_t;

/* Shared state — written by threads, read by signal handler */
static volatile pid_t         g_child_pids[NUM_THREADS] = {0, 0, 0, 0};
static volatile sig_atomic_t  g_shutdown = 0;
static pthread_mutex_t        g_pid_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t        g_log_mutex = PTHREAD_MUTEX_INITIALIZER;

/* ── Logging helper (C-side) ─────────────────────────────────────────────── */

static void c_log(const char *level, const char *msg, const char *logfile)
{
    time_t now = time(NULL);
    struct tm tm_buf;
    localtime_r(&now, &tm_buf);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d-%H-%M-%S", &tm_buf);

    pthread_mutex_lock(&g_log_mutex);

    char line[2048];
    snprintf(line, sizeof(line), "%s : root : %s : %s\n", ts, level, msg);

    if (logfile[0] != '\0') {
        FILE *fp = fopen(logfile, "a");
        if (fp) {
            fputs(line, fp);
            fclose(fp);
        }
    }
    fputs(line, (strcmp(level, "ERROR") == 0) ? stderr : stdout);
    fflush(stdout);

    pthread_mutex_unlock(&g_log_mutex);
}

/* ── Signal handler ──────────────────────────────────────────────────────── */

static void sighandler(int sig)
{
    (void)sig;
    g_shutdown = 1;

    /* Kill all tracked child processes */
    for (int i = 0; i < NUM_THREADS; i++) {
        pid_t p = g_child_pids[i];
        if (p > 0)
            kill(p, SIGTERM);
    }
}

/* ── Child process launcher ──────────────────────────────────────────────── */

/* Launch cmd via bash -c; stores child PID in g_child_pids[idx].
 * Returns the child PID on success, -1 on fork failure. */
static pid_t launch_child(const char *cmd, int idx)
{
    pid_t pid = fork();
    if (pid < 0) {
        perror("[thread_runner] fork");
        return -1;
    }
    if (pid == 0) {
        /* Child: exec bash -c cmd */
        execl("/bin/bash", "bash", "-c", cmd, (char *)NULL);
        _exit(127);
    }

    /* Parent: record PID */
    pthread_mutex_lock(&g_pid_mutex);
    g_child_pids[idx] = pid;
    pthread_mutex_unlock(&g_pid_mutex);

    return pid;
}

/* ── Thread functions ────────────────────────────────────────────────────── */

/* Thread 0: SSH brute-force (blocking — tail -F loops forever) */
static void *thread_bruteforce(void *arg)
{
    task_args_t *a = (task_args_t *)arg;
    char msg[512], cmd[8192];

    snprintf(msg, sizeof(msg), "[THREAD-0-BRUTEFORCE] started real-time watch (tid=%lu)",
             (unsigned long)pthread_self());
    c_log("INFOS", msg, a->logfile);

    snprintf(cmd, sizeof(cmd),
        "bash '%s/lib/bruteforce.sh' '%s' '%s' '%s' '%d' '%d'",
        a->sccs_root, a->autoblock ? "1" : "0", a->target,
        a->logfile, a->interval, a->threshold);

    while (!g_shutdown) {
        pid_t pid = launch_child(cmd, 0);
        if (pid < 0) break;

        int status;
        waitpid(pid, &status, 0);

        pthread_mutex_lock(&g_pid_mutex);
        g_child_pids[0] = 0;
        pthread_mutex_unlock(&g_pid_mutex);

        if (g_shutdown) break;

        /* Restart after unexpected exit */
        snprintf(msg, sizeof(msg),
                 "[THREAD-0-BRUTEFORCE] child exited (status=%d), restarting in 2s...",
                 WEXITSTATUS(status));
        c_log("INFOS", msg, a->logfile);
        sleep(2);
    }

    c_log("INFOS", "[THREAD-0-BRUTEFORCE] stopped", a->logfile);
    free(a);
    return NULL;
}

/* Thread 1: TCP monitor (polling loop — script loops internally) */
static void *thread_tcp_monitor(void *arg)
{
    task_args_t *a = (task_args_t *)arg;
    char msg[512], cmd[8192];

    snprintf(msg, sizeof(msg), "[THREAD-1-TCP] started poll loop (tid=%lu)",
             (unsigned long)pthread_self());
    c_log("INFOS", msg, a->logfile);

    snprintf(cmd, sizeof(cmd),
        "bash '%s/lib/tcp_monitor.sh' '%s' '%s' '%s' '%d'",
        a->sccs_root, a->autoblock ? "1" : "0", a->target,
        a->logfile, a->interval);

    long cycle = 0;
    while (!g_shutdown) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);

        pid_t pid = launch_child(cmd, 1);
        if (pid < 0) break;

        int status;
        waitpid(pid, &status, 0);

        pthread_mutex_lock(&g_pid_mutex);
        g_child_pids[1] = 0;
        pthread_mutex_unlock(&g_pid_mutex);

        if (g_shutdown) break;

        clock_gettime(CLOCK_MONOTONIC, &t1);
        long ms = (t1.tv_sec - t0.tv_sec) * 1000L
                + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
        snprintf(msg, sizeof(msg), "[THREAD-1-TCP] poll cycle #%ld completed in %ldms",
                 ++cycle, ms);
        c_log("INFOS", msg, a->logfile);
    }

    c_log("INFOS", "[THREAD-1-TCP] stopped", a->logfile);
    free(a);
    return NULL;
}

/* Thread 2: File integrity (blocking — inotify_watcher piped to integrity.sh) */
static void *thread_integrity(void *arg)
{
    task_args_t *a = (task_args_t *)arg;
    char msg[512], cmd[8192];

    snprintf(msg, sizeof(msg), "[THREAD-2-INTEGRITY] starting inotify_watcher (tid=%lu)",
             (unsigned long)pthread_self());
    c_log("INFOS", msg, a->logfile);

    /* Count watched files */
    int nfiles = 0;
    {
        char conf[8192];
        snprintf(conf, sizeof(conf), "%s/conf/watched_files.conf", a->sccs_root);
        FILE *fp = fopen(conf, "r");
        if (fp) {
            char line[PATH_MAX];
            while (fgets(line, sizeof(line), fp)) {
                if (line[0] != '#' && line[0] != '\n' && line[0] != '\r')
                    nfiles++;
            }
            fclose(fp);
        }
    }
    snprintf(msg, sizeof(msg), "[THREAD-2-INTEGRITY] inotify_watcher started, watching %d files",
             nfiles);
    c_log("INFOS", msg, a->logfile);

    snprintf(cmd, sizeof(cmd),
        "'%s/bin/inotify_watcher' '%s/conf/watched_files.conf' '%s'"
        " | bash '%s/lib/integrity.sh' '%s' '%s' '%s' '%d'",
        a->sccs_root, a->sccs_root, a->sccs_root,
        a->sccs_root, a->autoblock ? "1" : "0", a->target,
        a->logfile, a->interval);

    while (!g_shutdown) {
        pid_t pid = launch_child(cmd, 2);
        if (pid < 0) break;

        int status;
        waitpid(pid, &status, 0);

        pthread_mutex_lock(&g_pid_mutex);
        g_child_pids[2] = 0;
        pthread_mutex_unlock(&g_pid_mutex);

        if (g_shutdown) break;

        snprintf(msg, sizeof(msg),
                 "[THREAD-2-INTEGRITY] pipeline exited (status=%d), restarting in 2s...",
                 WEXITSTATUS(status));
        c_log("INFOS", msg, a->logfile);
        sleep(2);
    }

    c_log("INFOS", "[THREAD-2-INTEGRITY] stopped", a->logfile);
    free(a);
    return NULL;
}

/* Thread 3: User monitor (polling loop — script loops internally) */
static void *thread_user_monitor(void *arg)
{
    task_args_t *a = (task_args_t *)arg;
    char msg[512], cmd[8192];

    snprintf(msg, sizeof(msg), "[THREAD-3-USERS] started poll loop (tid=%lu)",
             (unsigned long)pthread_self());
    c_log("INFOS", msg, a->logfile);

    snprintf(cmd, sizeof(cmd),
        "bash '%s/lib/user_monitor.sh' '%s' '%s' '%s' '%d'",
        a->sccs_root, a->autoblock ? "1" : "0", a->target,
        a->logfile, a->interval);

    long cycle = 0;
    while (!g_shutdown) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);

        pid_t pid = launch_child(cmd, 3);
        if (pid < 0) break;

        int status;
        waitpid(pid, &status, 0);

        pthread_mutex_lock(&g_pid_mutex);
        g_child_pids[3] = 0;
        pthread_mutex_unlock(&g_pid_mutex);

        if (g_shutdown) break;

        clock_gettime(CLOCK_MONOTONIC, &t1);
        long ms = (t1.tv_sec - t0.tv_sec) * 1000L
                + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
        snprintf(msg, sizeof(msg), "[THREAD-3-USERS] poll cycle #%ld completed in %ldms",
                 ++cycle, ms);
        c_log("INFOS", msg, a->logfile);
    }

    c_log("INFOS", "[THREAD-3-USERS] stopped", a->logfile);
    free(a);
    return NULL;
}

/* ── main ────────────────────────────────────────────────────────────────── */

int main(int argc, char *argv[])
{
    if (argc < 6) {
        fprintf(stderr,
            "Usage: %s <autoblock:0|1> <target> <logfile> <interval_secs> <sccs_root> [threshold]\n",
            argv[0]);
        return 1;
    }

    task_args_t args;
    memset(&args, 0, sizeof(args));
    args.autoblock = atoi(argv[1]) != 0;
    strncpy(args.target,    argv[2], sizeof(args.target)    - 1);
    strncpy(args.logfile,   argv[3], sizeof(args.logfile)   - 1);
    args.interval = atoi(argv[4]);
    if (args.interval <= 0) args.interval = 5;
    strncpy(args.sccs_root, argv[5], sizeof(args.sccs_root) - 1);
    args.threshold = (argc >= 7) ? atoi(argv[6]) : 5;
    if (args.threshold <= 0) args.threshold = 5;

    /* Block SIGINT/SIGTERM in worker threads so only main thread handles them */
    sigset_t block_set;
    sigemptyset(&block_set);
    sigaddset(&block_set, SIGINT);
    sigaddset(&block_set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &block_set, NULL);

    /* Install signal handlers in main thread */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sighandler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    char msg[512];
    snprintf(msg, sizeof(msg),
             "[SCCS] thread_runner started — autoblock=%d interval=%ds target=%s",
             args.autoblock, args.interval, args.target);
    c_log("INFOS", msg, args.logfile);

    /* Launch threads */
    pthread_t threads[NUM_THREADS];
    typedef void *(*thread_fn_t)(void *);
    thread_fn_t fns[NUM_THREADS] = {
        thread_bruteforce,
        thread_tcp_monitor,
        thread_integrity,
        thread_user_monitor
    };

    for (int i = 0; i < NUM_THREADS; i++) {
        task_args_t *a = malloc(sizeof(task_args_t));
        if (!a) {
            perror("[thread_runner] malloc");
            return 1;
        }
        *a = args;
        a->thread_idx = i;

        if (pthread_create(&threads[i], NULL, fns[i], a) != 0) {
            perror("[thread_runner] pthread_create");
            free(a);
            return 1;
        }
    }

    /* Unblock signals in main thread and wait */
    pthread_sigmask(SIG_UNBLOCK, &block_set, NULL);

    while (!g_shutdown)
        pause();

    c_log("INFOS", "[SCCS] Shutdown signal received — stopping all threads", args.logfile);

    /* Join all threads */
    for (int i = 0; i < NUM_THREADS; i++)
        pthread_join(threads[i], NULL);

    c_log("INFOS", "[SCCS] thread_runner exited cleanly", args.logfile);
    return 0;
}
