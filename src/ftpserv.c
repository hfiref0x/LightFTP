/*
 * ftpserv.c
 *
 *  Created on: Aug 20, 2016
 *
 *  Modified on: Nov 13, 2026
 *
 *      Author: lightftp
 */

#include "inc/ftpserv.h"
#include "inc/cfgparse.h"
#include "inc/x_malloc.h"
#include "inc/fspathtools.h"
#include "inc/fcrypt.h"

/* Must remain sorted alphabetically by command name, used by bsearch() in ftpcmd_lookup. */
static const ftproutine_entry ftpprocs[] = {
        {"ABOR", ftpABOR}, {"APPE", ftpAPPE}, {"AUTH", ftpAUTH}, {"CDUP", ftpCDUP},
        {"CWD",  ftpCWD }, {"DELE", ftpDELE}, {"EPSV", ftpEPSV}, {"FEAT", ftpFEAT},
        {"HELP", ftpHELP}, {"LIST", ftpLIST}, {"MKD",  ftpMKD }, {"MLSD", ftpMLSD},
        {"MODE", ftpMODE}, {"NOOP", ftpNOOP}, {"OPTS", ftpOPTS}, {"PASS", ftpPASS},
        {"PASV", ftpPASV}, {"PBSZ", ftpPBSZ}, {"PORT", ftpPORT}, {"PROT", ftpPROT},
        {"PWD",  ftpPWD }, {"QUIT", ftpQUIT}, {"REST", ftpREST}, {"RETR", ftpRETR},
        {"RMD",  ftpRMD }, {"RNFR", ftpRNFR}, {"RNTO", ftpRNTO}, {"SITE", ftpSITE},
        {"SIZE", ftpSIZE}, {"STOR", ftpSTOR}, {"STRU", ftpSTRU}, {"SYST", ftpSYST},
        {"TYPE", ftpTYPE}, {"USER", ftpUSER}
};

void *mlsd_thread(pthcontext tctx);
void *list_thread(pthcontext tctx);
ssize_t list_sub (char *dirname, SOCKET s, gnutls_session_t session, struct dirent *entry);
ssize_t mlsd_sub (char *dirname, SOCKET s, gnutls_session_t session, struct dirent *entry);
void *append_thread(pthcontext tctx);
void *stor_thread(pthcontext tctx);
void *retr_thread(pthcontext tctx);

#define WORKER_CLEANUP_TIMEOUT_NS   500000000
#define WORKER_CANCEL_TIMEOUT_NS    3000000000LL
#define WORKER_POLL_NS              2000000

#define ftp_atomic_load(p)          __atomic_load_n((p), __ATOMIC_SEQ_CST)
#define ftp_atomic_store(p, v)      __atomic_store_n((p), (v), __ATOMIC_SEQ_CST)

#define KEEPALIVE_IDLE_SEC          16
#define KEEPALIVE_INTERVAL_SEC      16
#define KEEPALIVE_PROBE_COUNT       8

uint64_t g_threads = 0;
unsigned int g_newid = 0;
unsigned long long int g_client_sockets_created = 0, g_client_sockets_closed = 0;

/*
 * Data socket and file descriptor ownership:
 * descriptors are closed by the worker thread only (normal exit or cancel
 * handler), the control thread merely calls shutdown() to wake the worker.
*/
static SOCKET data_socket_swap(pftp_context context, SOCKET s)
{
    SOCKET  old;

    pthread_mutex_lock(&context->data_lock);
    old = context->data_socket;
    context->data_socket = s;
    pthread_mutex_unlock(&context->data_lock);
    return old;
}

static void data_socket_close(pftp_context context)
{
    SOCKET  s = data_socket_swap(context, INVALID_SOCKET);

    if (s != INVALID_SOCKET)
        close(s);
}

static void data_socket_abort(pftp_context context)
{
    pthread_mutex_lock(&context->data_lock);
    if (context->data_socket != INVALID_SOCKET)
        shutdown(context->data_socket, SHUT_RDWR);
    pthread_mutex_unlock(&context->data_lock);
}

static void file_fd_close(pftp_context context)
{
    int fd = __atomic_exchange_n(&context->file_fd, -1, __ATOMIC_SEQ_CST);

    if (fd != -1)
        close(fd);
}

static int reserve_client_slot(void)
{
    uint64_t    current;

    do {
        current = __sync_fetch_and_add(&g_threads, 0);

        if (current >= g_cfg.max_users)
            return 0;
    } while (__sync_val_compare_and_swap(&g_threads, current, current + 1) != current);

    return 1;
}

typedef struct ip_entry {
    struct ip_entry *next;
    in_addr_t       ip;
    uint64_t        count;
} ip_entry;

static pthread_mutex_t  g_ip_lock = PTHREAD_MUTEX_INITIALIZER;
static ip_entry         *g_ip_list = NULL;

/* per address connection accounting, active only if maxusersperip is set */
static int ip_acquire(in_addr_t ip)
{
    ip_entry    *e;
    int         result = 0;

    pthread_mutex_lock(&g_ip_lock);
    for (e = g_ip_list; e != NULL; e = e->next)
    {
        if (e->ip == ip)
            break;
    }

    if (e == NULL)
    {
        e = x_malloc(sizeof(ip_entry));
        e->ip = ip;
        e->next = g_ip_list;
        g_ip_list = e;
    }

    if (e->count < g_cfg.max_users_per_ip)
    {
        ++e->count;
        result = 1;
    }
    pthread_mutex_unlock(&g_ip_lock);
    return result;
}

static void ip_release(in_addr_t ip)
{
    ip_entry    *e, **pe;

    pthread_mutex_lock(&g_ip_lock);
    for (pe = &g_ip_list; (e = *pe) != NULL; pe = &e->next)
    {
        if (e->ip != ip)
            continue;

        if ((e->count != 0) && (--e->count == 0))
        {
            *pe = e->next;
            free(e);
        }
        break;
    }
    pthread_mutex_unlock(&g_ip_lock);
}

static int64_t now_ms(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* no control character may reach a listing, it could forge extra lines */
static int entry_name_is_safe(const char *name)
{
    for (; *name != 0; ++name)
    {
        if (((unsigned char)*name < 0x20) || ((unsigned char)*name == 0x7f))
            return 0;
    }
    return 1;
}

static int ftpcmd_compare(const void *key, const void *entry)
{
    const ftproutine_entry *a = (const ftproutine_entry *)key;
    const ftproutine_entry *b = (const ftproutine_entry *)entry;
    return strcasecmp(a->name, b->name);
}

static const ftproutine_entry *ftpcmd_lookup(const char *cmd, size_t cmdlen)
{
    ftproutine_entry key;
    char cmdbuf[8];

    if ((cmdlen == 0) || (cmdlen >= sizeof(cmdbuf)))
        return NULL;

    memcpy(cmdbuf, cmd, cmdlen);
    cmdbuf[cmdlen] = 0;
    key.name = cmdbuf;
    key.proc = NULL;

    return (const ftproutine_entry *)bsearch(&key, ftpprocs, 
        sizeof(ftpprocs) / sizeof(ftpprocs[0]), sizeof(ftpprocs[0]), ftpcmd_compare);
}

/*
 * Worker exit path, shared by normal completion and pthread_cancel.
 * Releasing busy is the very last access to context.
*/
static void cleanup_handler(void *arg)
{
    pthcontext tctx = (pthcontext)arg;
    pftp_context context = tctx->context;
    free(tctx);
    file_fd_close(context);
    data_socket_close(context);
    ftp_atomic_store(&context->worker_thread_valid, -1);
    __sync_sub_and_fetch(&context->busy, 1);
}

ssize_t sendstring_plaintext(SOCKET s, const char *Buffer)
{
    return (send(s, Buffer, strlen(Buffer), MSG_NOSIGNAL) >= 0);
}

void ftp_shutdown_tls_session(gnutls_session_t session)
{
    if (session != NULL) {
        gnutls_bye(session, GNUTLS_SHUT_WR);
        gnutls_deinit(session);
    }
}

static int ftp_data_tls_session_matches_control(gnutls_session_t control_session, gnutls_session_t data_session)
{
    unsigned char   control_id[GNUTLS_MAX_SESSION_ID];
    unsigned char   data_id[GNUTLS_MAX_SESSION_ID];
    size_t          control_id_size;
    size_t          data_id_size;

    if (gnutls_session_is_resumed(data_session) == 0)
        return 0;

    control_id_size = sizeof(control_id);
    data_id_size = sizeof(data_id);

    if ((gnutls_session_get_id(control_session, control_id, &control_id_size) < 0) ||
        (gnutls_session_get_id(data_session, data_id, &data_id_size) < 0) ||
        (control_id_size == 0) ||
        (control_id_size != data_id_size))
    {
        return 0;
    }

    return memcmp(control_id, data_id, control_id_size) == 0;
}

int ftp_init_tls_session(gnutls_session_t *session, SOCKET s, int send_status, gnutls_session_t control_session)
{
    int ret;
    gnutls_session_t nsession = NULL;

    if (session == NULL)
        return 0;

    if (gnutls_init(&nsession, GNUTLS_SERVER | GNUTLS_NO_SIGNAL) < 0)
        return 0;

    if (gnutls_priority_set(nsession, priority_cache) < 0 ||
        gnutls_credentials_set(nsession, GNUTLS_CRD_CERTIFICATE, x509_cred) < 0) {
        gnutls_deinit(nsession);

        if (send_status)
            sendstring_plaintext(s, error500_auth);
        return 0;
    }

    gnutls_certificate_server_set_request(nsession, GNUTLS_CERT_IGNORE);
    gnutls_handshake_set_timeout(nsession, GNUTLS_DEFAULT_HANDSHAKE_TIMEOUT);
    gnutls_transport_set_int2(nsession, s, s);
    gnutls_session_ticket_enable_server(nsession, &session_keys_storage);

    if (send_status)
        sendstring_plaintext(s, success234);

    do {
        ret = gnutls_handshake(nsession);
    } while (ret < 0 && !gnutls_error_is_fatal(ret));

    if (ret < 0) {
        gnutls_deinit(nsession);

        if (send_status)
            sendstring_plaintext(s, error500_auth);
        return 0;
    }

    if ((control_session != NULL) &&
        !ftp_data_tls_session_matches_control(control_session, nsession))
    {
        ftp_shutdown_tls_session(nsession);
        return 0;
    }

    *session = nsession;
    return 1;
}

/*
 * Builds real path and, unless follow_symlinks is enabled, refuses paths
 * that go through a symbolic link: O_NOFOLLOW checks the last component only.
 */
static int ftp_resolve_path(pftp_context context, const char *params, size_t result_size, char *result)
{
    if (!ftp_effective_path(context->root_dir, context->current_dir, 
        params, result_size, result))
    {
        return 0;
    }

    if ((g_cfg.file_open_flags & O_NOFOLLOW) != 0) {
        return ftp_path_has_no_symlinks(context->root_dir, result);
    }
    return 1;
}

static int data_connection_ready(pftp_context context)
{
    if ((context->mode == MODE_NORMAL) && (context->data_port == 0))
        return 0;
    if ((context->mode == MODE_PASSIVE) && (context->data_socket == INVALID_SOCKET))
        return 0;
    return 1;
}

void create_datasocket(pftp_context context)
{
    SOCKET              client_socket = INVALID_SOCKET, listen_socket;
    struct sockaddr_in  laddr;
    socklen_t           asz;
    struct pollfd       pfd;
    int64_t             deadline, left;
    int                 foreign, rv;

    memset(&laddr, 0, sizeof(laddr));

    switch ( context->mode ) {
    case MODE_NORMAL:
        client_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        data_socket_swap(context, client_socket);
        if ( client_socket == INVALID_SOCKET )
            return;

        laddr.sin_family = AF_INET;
        laddr.sin_port = context->data_port;
        laddr.sin_addr.s_addr = context->data_ipv4;
        if (connect(client_socket, (const struct sockaddr *)&laddr, sizeof(laddr)) == -1)
            data_socket_close(context);
        break;

    case MODE_PASSIVE:
        /* connections from other addresses are dropped, the real client keeps its chance */
        deadline = now_ms() + FTP_DATA_CONNECT_TIMEOUT * 1000;
        for (foreign = 0; foreign <= FTP_PASV_FOREIGN_LIMIT; ++foreign)
        {
            pfd.fd = context->data_socket;
            pfd.events = POLLIN;
            pfd.revents = 0;

            left = deadline - now_ms();
            if (left < 0)
                left = 0;
            rv = poll(&pfd, 1, (int)left);
            if ((rv < 0) && (errno == EINTR))
            {
                --foreign;
                continue;
            }
            if (rv <= 0)
            {
                client_socket = INVALID_SOCKET;
                break;
            }

            asz = sizeof(laddr);
            client_socket = accept(context->data_socket, (struct sockaddr *)&laddr, &asz);
            if (client_socket == INVALID_SOCKET)
            {
                if ((errno == EINTR) || (errno == ECONNABORTED))
                {
                    --foreign;
                    continue;
                }
                break;
            }

            if (laddr.sin_addr.s_addr == context->client_ipv4)
                break;

            close(client_socket);
            client_socket = INVALID_SOCKET;
        }

        /* listening socket is not needed anymore */
        listen_socket = data_socket_swap(context, INVALID_SOCKET);
        if (listen_socket != INVALID_SOCKET)
            close(listen_socket);

        if (client_socket == INVALID_SOCKET)
            return;

        data_socket_swap(context, client_socket);
        context->data_ipv4 = 0;
        context->data_port = 0;
        context->mode = MODE_NORMAL;
        break;

    default:
        data_socket_close(context);
        return;
    }
}

ssize_t sendstring(pftp_context context, const char *Buffer)
{
    size_t	l = strlen(Buffer);

    if (context->tls_session == NULL)
        return (send(context->control_socket, Buffer, l, MSG_NOSIGNAL) >= 0);
    else
        return (gnutls_record_send(context->tls_session, Buffer, l) >= 0);
}

ssize_t sendstring_auto(SOCKET s, gnutls_session_t session, const char *Buffer)
{
    size_t	l = strlen(Buffer);

    if (session == NULL)
        return (send(s, Buffer, l, MSG_NOSIGNAL) >= 0);
    else
        return (gnutls_record_send(session, Buffer, l) >= 0);
}

ssize_t send_auto(int __fd, gnutls_session_t session, const void *__buf, size_t __n)
{
    if (session == NULL)
        return (send(__fd, __buf, __n, MSG_NOSIGNAL));
    else
        return (gnutls_record_send(session, __buf, __n));
}

ssize_t recv_auto(int __fd, gnutls_session_t session, void *__buf, size_t __n)
{
    if (session == NULL)
        return (recv(__fd, __buf, __n, 0));
    else
        return (gnutls_record_recv(session, __buf, __n));
}

ssize_t writeconsolestr(const char *Buffer)
{
    __attribute__((__unused__)) ssize_t un;
    size_t  l = strlen(Buffer);

    if ( g_log != -1 )
    	un = write(g_log, Buffer, l);

    return write(STDOUT_FILENO, Buffer, l);
}

ssize_t writelogentry(pftp_context context, const char *logtext1, const char *logtext2)
{
    char		text[2*PATH_MAX];
    time_t		itm = time(NULL);
    struct tm	ltm;

    if (logtext1 == NULL)
        logtext1 = "(empty)";
    if (logtext2 == NULL)
        logtext2 = "(empty)";

    localtime_r(&itm, &ltm);

    if (context == NULL)
    {
        snprintf(text, sizeof(text), "%02u-%02u-%u %02u:%02u:%02u : %s%s\r\n",
                ltm.tm_mday, ltm.tm_mon+1, ltm.tm_year+1900,
                ltm.tm_hour, ltm.tm_min, ltm.tm_sec, logtext1, logtext2);
    }
    else
    {
        snprintf(text, sizeof(text), "%02u-%02u-%u %02u:%02u:%02u S-id=%u : %s%s\r\n",
                ltm.tm_mday, ltm.tm_mon+1, ltm.tm_year+1900,
                ltm.tm_hour, ltm.tm_min, ltm.tm_sec,
                context->session_id, logtext1, logtext2);
    }

    return writeconsolestr(text);
}

static int worker_thread_wait(pftp_context context, long long timeout_ns);

/*
 * Control connection TLS session ownership:
 * a gnutls session must not be used by two threads at the same time, so when
 * the control connection is protected a transfer worker never writes to it.
 * It leaves the final reply in worker_reply and wakes the control thread via
 * wake_pipe; the control thread is the only one that sends it.
 * No locks are involved: the worker never waits for the control thread.
*/
static void ctrl_pipe_close(pftp_context context)
{
    int c;

    for (c = 0; c < 2; ++c)
    {
        if (context->wake_pipe[c] != -1)
        {
            close(context->wake_pipe[c]);
            context->wake_pipe[c] = -1;
        }
    }
}

static int ctrl_pipe_open(pftp_context context)
{
    int c, flags;

    if (pipe(context->wake_pipe) != 0)
    {
        context->wake_pipe[0] = context->wake_pipe[1] = -1;
        return 0;
    }

    for (c = 0; c < 2; ++c)
    {
        flags = fcntl(context->wake_pipe[c], F_GETFL, 0);
        if ((flags == -1) ||
            (fcntl(context->wake_pipe[c], F_SETFL, flags | O_NONBLOCK) == -1) ||
            (fcntl(context->wake_pipe[c], F_SETFD, FD_CLOEXEC) == -1))
        {
            ctrl_pipe_close(context);
            return 0;
        }
    }

    return 1;
}

static void ctrl_pipe_drain(pftp_context context)
{
    char buffer[32];

    while (read(context->wake_pipe[0], buffer, sizeof(buffer)) > 0)
        ;
}

/* control thread only: send the reply left by a finished worker, if any */
static void worker_reply_flush(pftp_context context)
{
    const char *text;

    if (ftp_atomic_load(&context->ctrl_handoff) == 0)
        return;

    ctrl_pipe_drain(context);
    text = __atomic_exchange_n(&context->worker_reply, NULL, __ATOMIC_SEQ_CST);
    if (text != NULL)
    {
        /*
         * The worker is in its last steps. Do not show the reply before it has
         * released its slot, or the next command of the client may find the
         * finished transfer still running. The worker never waits for us.
        */
        worker_thread_wait(context, WORKER_CLEANUP_TIMEOUT_NS);
        sendstring(context, text);
    }
}

/* worker thread: final reply of a transfer */
static void worker_reply(pftp_context context, const char *text)
{
    __attribute__((__unused__)) ssize_t un;

    if (ftp_atomic_load(&context->ctrl_handoff) == 0)
    {
        sendstring(context, text);
        return;
    }

    if (__atomic_exchange_n(&context->worker_reply, text, __ATOMIC_SEQ_CST) != NULL)
        writelogentry(context, " Worker reply was not consumed", "");

    /* non blocking: the byte only wakes poll() in ctrl_tls_recv */
    un = write(context->wake_pipe[1], "x", 1);
}

static int worker_thread_wait(pftp_context context, long long timeout_ns)
{
    struct timespec poll = {0};
    long long       waited;

    poll.tv_nsec = WORKER_POLL_NS;

    for (waited = 0; waited < timeout_ns; waited += WORKER_POLL_NS)
    {
        if (ftp_atomic_load(&context->busy) == 0)
            return 1;

        nanosleep(&poll, NULL);
    }

    return (ftp_atomic_load(&context->busy) == 0);
}

void worker_thread_cleanup(pftp_context context)
{
    pthread_t   tid;

    if (ftp_atomic_load(&context->worker_thread_valid) != 0) {
        /* worker already finished, its reply may be waiting */
        worker_reply_flush(context);
        return;
    }

    tid = context->worker_thread_id;
    ftp_atomic_store(&context->worker_thread_abort, 1);

    /* wake the worker if it is blocked in accept/connect/send/recv */
    data_socket_abort(context);

    if (!worker_thread_wait(context, WORKER_CLEANUP_TIMEOUT_NS))
    {
        /* cancel handler releases the worker resources */
        if (pthread_cancel(tid) != 0)
        {
            writelogentry(context, "Thread cancel failed", "");
        }

        if (!worker_thread_wait(context, WORKER_CANCEL_TIMEOUT_NS))
            writelogentry(context, "Worker thread is still running", "");
    }

    context->data_ipv4 = 0;
    context->data_port = 0;

    /* 426 of the aborted transfer goes out before the reply to ABOR */
    worker_reply_flush(context);
}

void worker_thread_start(pftp_context context, pstartroutine fn)
{
    pthread_t       tid;
    pthcontext      tctx;
    int             rv;

    if (__sync_val_compare_and_swap(&context->busy, 0, 1) != 0)
    {
         sendstring(context, error450);
         return;
    }

    /* previous worker is gone, make sure its reply is not overwritten */
    worker_reply_flush(context);
    ftp_atomic_store(&context->worker_thread_abort, 0);

    tctx = x_malloc(sizeof(thcontext));
    tctx->context = context;
    tctx->fn_type = 0;
    /* REST applies to the next transfer only */
    tctx->rest_point = context->rest_point;
    context->rest_point = 0;
    snprintf(tctx->th_file_name, sizeof(tctx->th_file_name), "%s", context->file_name);

    /* mark worker as valid before it starts, it resets this on exit */
    ftp_atomic_store(&context->worker_thread_valid, 0);
    rv = pthread_create(&tid, NULL, (void * (*)(void *))fn, tctx);
    if ( rv == 0 )
        context->worker_thread_id = tid;
    else
    {
        ftp_atomic_store(&context->worker_thread_valid, -1);
        free(tctx);
        sendstring(context, error451);
        __sync_sub_and_fetch(&context->busy, 1);
    }
}

ssize_t ftpUSER(pftp_context context, const char *params)
{
    char text[PATH_MAX];
    const char *cp;

    if ( params == NULL )
        return sendstring(context, error501);

    /* 
        Defence-in-depth
        Validate that no control character (including DEL) exists in the username
        before echoing it into the response   
    */
    for (cp = params; *cp != 0; ++cp)
    {
        if ( ((unsigned char)*cp < 0x20) || ((unsigned char)*cp == 0x7f) )
            return sendstring(context, error501);
    }

    context->access = FTP_ACCESS_NOT_LOGGED_IN;

    writelogentry(context, " USER: ", (char *)params);
    snprintf(text, sizeof(text), "331 User %s OK. Password required\r\n", params);
    sendstring(context, text);

    /* Save login name to UserName for the next PASS command */
    memset(context->user_name, 0, sizeof(context->user_name));
    snprintf(context->user_name, sizeof(context->user_name), "%s", params);
    return 1;
}

ssize_t ftpQUIT(pftp_context context, const char *params)
{
    __attribute__((__unused__)) const char *un = params;
    char text[PATH_MAX];

    writelogentry(context, " QUIT", "");
    snprintf(text, sizeof(text), "221 %s\r\n", GOODBYE_MSG);
    sendstring(context, text);

    /* return 0 to break command processing loop */
    return 0;
}

ssize_t ftpNOOP(pftp_context context, const char *params)
{
    __attribute__((__unused__)) const char *un = params;
    return sendstring(context, success200);
}

ssize_t ftpPWD(pftp_context context, const char *params)
{
    __attribute__((__unused__)) const char *un = params;
    char text[3*PATH_MAX], quoted[2*PATH_MAX];
    size_t i, j;

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);

    /* RFC 959: a double quote inside the path is sent doubled */
    for (i = 0, j = 0; (context->current_dir[i] != 0) && (j < sizeof(quoted) - 2); ++i)
    {
        quoted[j++] = context->current_dir[i];
        if (context->current_dir[i] == '"')
            quoted[j++] = '"';
    }
    quoted[j] = 0;

    snprintf(text, sizeof(text), "257 \"%s\" is a current directory.\r\n", quoted);
    return sendstring(context, text);
}

ssize_t ftpTYPE(pftp_context context, const char *params)
{
    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);

    if (params == NULL)
        return sendstring(context, error501);

    if (params[1] != 0)
        return sendstring(context, error501);

    switch (*params)
    {
    case 'A':
    case 'a':
        return sendstring(context, success200_1);

    case 'I':
    case 'i':
        return sendstring(context, success200_2);

    case 'L':
    case 'l':
    case 'E':
    case 'e':
        return sendstring(context, error504);

    default:
        return sendstring(context, error501);
    }
}

ssize_t ftpPORT(pftp_context context, const char *params)
{
    int			    c;
    in_addr_t       data_ipv4 = 0;
    uint16_t        data_port = 0;
    uint8_t         b_data_ipv4[4] = {0}, b_data_port[2] = {0};
    char		    *p = (char *)params;
    unsigned long   value;

    /* data connection parameters belong to a running worker, do not touch them */
    if ( ftp_atomic_load(&context->worker_thread_valid) == 0 )
        return sendstring(context, error550_t);

    context->data_ipv4 = 0;
    context->data_port = 0;

    /* drop passive mode listening socket left from PASV/EPSV */
    data_socket_close(context);

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);

    if ( params == NULL )
        return sendstring(context, error501);

    for (c = 0; c < 4; ++c) {
        /* Enforce each field starts with digit */
        if (!(*p >= '0' && *p <= '9'))
            return sendstring(context, error501);

        /* Validate each field */
        value = strtoul(p, NULL, 10);
        if (value > 255)
            return sendstring(context, error501);

        b_data_ipv4[c] = (uint8_t)value;           
        while ( (*p >= '0') && (*p <= '9') )
            ++p;
        if (c < 3) {
            /* Explicitly require comma as the delimiter */
            if ( *p != ',' )
                return sendstring(context, error501);
            ++p;
        }
    }

    if (*p != ',')
        return sendstring(context, error501);
    ++p;

    for (c = 0; c < 2; ++c) {
        /* Enforce each field starts with digit */
        if (!(*p >= '0' && *p <= '9'))
            return sendstring(context, error501);

        /* Validate each field */
        value = strtoul(p, NULL, 10);
        if (value > 255)
            return sendstring(context, error501);

        b_data_port[c] = (uint8_t)value;
        while ( (*p >= '0') && (*p <= '9') )
            ++p;
        if (c == 0) {
            /* Explicitly require comma as the delimiter */
            if ( *p != ',' )
                return sendstring(context, error501);
            ++p;
        }
    }

    if (*p != 0)
        return sendstring(context, error501);

    memcpy(&data_ipv4, b_data_ipv4, sizeof(b_data_ipv4));
    memcpy(&data_port, b_data_port, sizeof(b_data_port));

    if ( data_ipv4 != context->client_ipv4 )
        return sendstring(context, error501);
    if ( data_port == 0 )
        return sendstring(context, error501);

    context->data_ipv4 = data_ipv4;
    context->data_port = data_port;
    context->mode = MODE_NORMAL;

    return sendstring(context, success200);
}

/*
filemode.c -- make a string describing file modes

  Copyright (C) 1985, 1990, 1993, 1998-2000, 2004, 2006, 2009-2018 Free
  Software Foundation, Inc.
 */

/* Return a character indicating the type of file described by
   file mode BITS:
   '-' regular file
   'b' block special file
   'c' character special file
   'C' high performance ("contiguous data") file
   'd' directory
   'D' door
   'l' symbolic link
   'm' multiplexed file (7th edition Unix; obsolete)
   'n' network special file (HP-UX)
   'p' fifo (named pipe)
   'P' port
   's' socket
   'w' whiteout (4.4BSD)
   '?' some other file type  */

static char
ftypelet (mode_t bits)
{
    /* These are the most common, so test for them first.  */
    if (S_ISREG (bits))
        return '-';
    if (S_ISDIR (bits))
        return 'd';

    /* Other letters standardized by POSIX 1003.1-2004.  */
    if (S_ISBLK (bits))
        return 'b';
    if (S_ISCHR (bits))
        return 'c';
    if (S_ISLNK (bits))
        return 'l';
    if (S_ISFIFO (bits))
        return 'p';

    /* Other file types (though not letters) standardized by POSIX.  */
    if (S_ISSOCK (bits))
        return 's';

    return '?';
}

/* Like filemodestring, but rely only on MODE.  */

void
strmode (mode_t mode, char *str)
{
    str[0] = ftypelet (mode);
    str[1] = mode & S_IRUSR ? 'r' : '-';
    str[2] = mode & S_IWUSR ? 'w' : '-';
    str[3] = (mode & S_ISUID
            ? (mode & S_IXUSR ? 's' : 'S')
                    : (mode & S_IXUSR ? 'x' : '-'));
    str[4] = mode & S_IRGRP ? 'r' : '-';
    str[5] = mode & S_IWGRP ? 'w' : '-';
    str[6] = (mode & S_ISGID
            ? (mode & S_IXGRP ? 's' : 'S')
                    : (mode & S_IXGRP ? 'x' : '-'));
    str[7] = mode & S_IROTH ? 'r' : '-';
    str[8] = mode & S_IWOTH ? 'w' : '-';
    str[9] = (mode & S_ISVTX
            ? (mode & S_IXOTH ? 't' : 'T')
                    : (mode & S_IXOTH ? 'x' : '-'));
    str[10] = ' ';
    str[11] = '\0';
}

/*
	END  filemode.c
*/

ssize_t list_sub (char *dirname, SOCKET s, gnutls_session_t session, struct dirent *entry)
{
    char			text[2*PATH_MAX], sacl[12];
    struct stat		filestats;
    struct tm		ftm_fields;
    time_t			deltatime;
    int             result;

    if (strcmp(entry->d_name, ".") == 0)
        return 1;
    if (strcmp(entry->d_name, "..") == 0)
        return 1;
    if (!entry_name_is_safe(entry->d_name))
        return 1;

    snprintf(text, sizeof(text), "%s/%s", dirname, entry->d_name);
    result = lstat(text, &filestats);
    memset(text, 0, sizeof(text));

    if ( result == 0 )
    {
        strmode(filestats.st_mode, sacl);

        localtime_r(&filestats.st_mtime, &ftm_fields);
        deltatime = time(NULL) - filestats.st_mtime;

        if (deltatime <= 180*24*60*60) {
            snprintf(text, sizeof(text), "%s %lu %lu %lu %llu %s %02u %02u:%02u %s\r\n",
                    sacl, filestats.st_nlink,
                    (unsigned long int)filestats.st_uid,
                    (unsigned long int)filestats.st_gid,
                    (unsigned long long int)filestats.st_size,
                    shortmonths[(ftm_fields.tm_mon)], ftm_fields.tm_mday,
                    ftm_fields.tm_hour, ftm_fields.tm_min, entry->d_name);
        }
        else
        {
            snprintf(text, sizeof(text), "%s %lu %lu %lu %llu %s %02u %02u %s\r\n",
                    sacl, filestats.st_nlink,
                    (unsigned long int)filestats.st_uid,
                    (unsigned long int)filestats.st_gid,
                    (unsigned long long int)filestats.st_size,
                    shortmonths[(ftm_fields.tm_mon)], ftm_fields.tm_mday,
                    ftm_fields.tm_year + 1900, entry->d_name);
        }

    }
    else
    {
        /* entry vanished or is unreadable: skip it */
        return 1;
    }

    return sendstring_auto(s, session, text);
}

void *list_thread(pthcontext tctx)
{
    gnutls_session_t    TLS_datasession;
    int                 fd;
    ssize_t             ret;
    DIR                 *pdir;
    struct dirent       *entry;
    pftp_context        context = tctx->context;

    pthread_detach(pthread_self());
    pthread_cleanup_push(cleanup_handler, tctx);
    ret = 0;
    TLS_datasession = NULL;

    create_datasocket(context);
    while (context->data_socket != INVALID_SOCKET)
    {
        if (context->data_protection_level != 0)
            if (!ftp_init_tls_session(&TLS_datasession, context->data_socket, 0, context->tls_session))
                break;
        
        fd = open(tctx->th_file_name, O_DIRECTORY | O_RDONLY | g_cfg.file_open_flags);
        if (fd == -1)
            break;

        pdir = fdopendir(fd);
        if (pdir == NULL) {
            close(fd);
            break;
        }

        while ((entry = readdir(pdir)) != NULL) {
            if (tctx->fn_type == LIST_TYPE_MLSD)
                ret = mlsd_sub(tctx->th_file_name, context->data_socket, TLS_datasession, entry);
            else
                ret = list_sub(tctx->th_file_name, context->data_socket, TLS_datasession, entry);
            if ( (ret == 0) || (ftp_atomic_load(&context->worker_thread_abort) != 0 ))
                break;
        }
        /* fd will be closed automatically */
        closedir(pdir);
        break;
    }

    ftp_shutdown_tls_session(TLS_datasession);

    writelogentry(context, " LIST/MLSD complete", "");

    if (context->data_socket == INVALID_SOCKET) {
        worker_reply(context, error451);
    }
    else {
        if ((ftp_atomic_load(&context->worker_thread_abort) == 0) && (ret != 0))
            worker_reply(context, success226);
        else
            worker_reply(context, error426);
    }

    /* cleanup handler closes descriptors and releases the worker slot */
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
    pthread_cleanup_pop(1);
    return NULL;
}

ssize_t ftpLIST(pftp_context context, const char *params)
{
    struct  stat    filestats;

    if (context->access == FTP_ACCESS_NOT_LOGGED_IN)
        return sendstring(context, error530);
    if ((ftp_atomic_load(&context->worker_thread_valid) == 0) || (ftp_atomic_load(&context->file_fd) != -1))
        return sendstring(context, error550_t);
    if (!data_connection_ready(context))
        return sendstring(context, error425);

    if ( params != NULL )
    {
        if ((strcmp(params, "-a") == 0) || (strcmp(params, "-l") == 0))
            params = NULL;
    }

    if (!ftp_resolve_path(context, params, 
        sizeof(context->file_name), context->file_name))
    {
        return sendstring(context, error550);
    }

    while (stat(context->file_name, &filestats) == 0)
    {
        if ( !S_ISDIR(filestats.st_mode) )
            break;

        sendstring(context, interm150);
        writelogentry(context, " LIST", (char *)params);
        worker_thread_start(context, list_thread);
        return 1;
    }

    return sendstring(context, error550);
}

/*
 * Cuts off filename from string leaving only path.
 * Return value: pointer to a terminating null character at the end of path
 */

ssize_t ftpCDUP(pftp_context context, const char *params)
{
    __attribute__((__unused__)) const char *un = params;

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);

    if ( strcmp(context->current_dir, "/") == 0 )
        return sendstring(context, success250);

    filepath(context->current_dir);

    writelogentry(context, " CDUP", "");
    return sendstring(context, success250);
}

ssize_t ftpCWD(pftp_context context, const char *params)
{
    struct	stat filestats;
    char    new_dir[PATH_MAX];

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);

    if ( params == NULL )
        return sendstring(context, error501);

    if (!ftp_resolve_path(context, params, 
        sizeof(new_dir), new_dir))
    {
        return sendstring(context, error550);
    }

    if ( stat(new_dir, &filestats) == 0 )
        if ( S_ISDIR(filestats.st_mode) )
        {
            if (!ftp_effective_path("/", context->current_dir, params, sizeof(new_dir), new_dir))
                return sendstring(context, error550);
            memset(context->current_dir, 0, sizeof(context->current_dir));
            snprintf(context->current_dir, sizeof(context->current_dir), "%s", new_dir);
            writelogentry(context, " CWD: ", new_dir);
            return sendstring(context, success250);
        }

    return sendstring(context, error550);
}

void *retr_thread(pthcontext tctx)
{
    int	                sent_ok, file_fd;
    off_t               offset;
    struct stat         fst;
    ssize_t	            sz, sz_total;
    size_t              buffer_size;
    char                *buffer;
    struct timespec     t;
    signed long long    lt0, lt1, dtx;
    gnutls_session_t    TLS_datasession;
    pftp_context        context = tctx->context;

    pthread_detach(pthread_self());
    pthread_cleanup_push(cleanup_handler, tctx);

    file_fd = -1;
    sent_ok = 0;
    sz_total = 0;
    buffer = NULL;
    TLS_datasession = NULL;
    clock_gettime(CLOCK_MONOTONIC, &t);
    lt0 = t.tv_sec*1000000000ll + t.tv_nsec;
    dtx = t.tv_sec+30;

    buffer = x_malloc(TRANSMIT_BUFFER_SIZE);
    while (buffer != NULL)
    {
        create_datasocket(context);
        if (context->data_socket == INVALID_SOCKET)
            break;

        if (context->data_protection_level != 0)
        {
            if (!ftp_init_tls_session(&TLS_datasession, context->data_socket, 0, context->tls_session))
                break;

            buffer_size = gnutls_record_get_max_size(TLS_datasession);
            if (buffer_size > TRANSMIT_BUFFER_SIZE)
                buffer_size = TRANSMIT_BUFFER_SIZE;
        }
        else
            buffer_size = TRANSMIT_BUFFER_SIZE;

        /* O_NONBLOCK: a FIFO swapped in after the stat() check must not block the worker */
        file_fd = open(tctx->th_file_name, O_RDONLY | O_NONBLOCK | g_cfg.file_open_flags);
        if ((file_fd != -1) && ((fstat(file_fd, &fst) != 0) || !S_ISREG(fst.st_mode)))
        {
            close(file_fd);
            file_fd = -1;
        }
        if (file_fd != -1)
            fcntl(file_fd, F_SETFL, fcntl(file_fd, F_GETFL) & ~O_NONBLOCK);

        ftp_atomic_store(&context->file_fd, file_fd);
        if (file_fd == -1)
            break;

        offset = lseek(file_fd, tctx->rest_point, SEEK_SET);
        if (offset != tctx->rest_point)
            break;

        sent_ok = 1;
        while ( ftp_atomic_load(&context->worker_thread_abort) == 0 ) {
            sz = read(file_fd, buffer, buffer_size);
            if (sz == 0)
                break;

            if (sz < 0)
            {
                sent_ok = 0;
                break;
            }

            if (send_auto(context->data_socket, TLS_datasession, buffer, sz) == sz)
            {
                sz_total += sz;
            }
            else
            {
                sent_ok = 0;
                break;
            }
        }

        /* calculating performance */

        clock_gettime(CLOCK_MONOTONIC, &t);
        lt1 = t.tv_sec*1000000000ll + t.tv_nsec;
        dtx = lt1 - lt0;

        context->stats.data_tx += (size_t)sz_total;
        ++context->stats.files_tx;

        snprintf(buffer, buffer_size, " RETR complete. %zd bytes (%f MBytes) total sent in %f seconds (%f MBytes/s)",
                sz_total, sz_total/1048576.0f, dtx/1000000000.0f, (1000000000.0f*sz_total)/dtx/1048576.0f);

        writelogentry(context, buffer, "");

        break;
    }

    file_fd_close(context);
    context->rest_point = 0;

    if (buffer != NULL) {
        free(buffer);
    }

    ftp_shutdown_tls_session(TLS_datasession);

    if (context->data_socket == INVALID_SOCKET) {
        worker_reply(context, error451);
    }
    else {
        if ((ftp_atomic_load(&context->worker_thread_abort) == 0) && (sent_ok != 0))
            worker_reply(context, success226);
        else
            worker_reply(context, error426);
    }

    /* cleanup handler closes descriptors and releases the worker slot */
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
    pthread_cleanup_pop(1);
    return NULL;
}

ssize_t ftpRETR(pftp_context context, const char *params)
{
    struct	stat    filestats;

    if (context->access == FTP_ACCESS_NOT_LOGGED_IN)
        return sendstring(context, error530);
    if ((ftp_atomic_load(&context->worker_thread_valid) == 0) || (ftp_atomic_load(&context->file_fd) != -1))
        return sendstring(context, error550_t);
    if (!data_connection_ready(context))
        return sendstring(context, error425);

    if ( params == NULL )
        return sendstring(context, error501);

    if (!ftp_resolve_path(context, params, 
        sizeof(context->file_name), context->file_name))
    {
        return sendstring(context, error550);
    }

    while (stat(context->file_name, &filestats) == 0)
    {
        if ( !S_ISREG(filestats.st_mode) )
            break;

        sendstring(context, interm150);
        writelogentry(context, " RETR: ", (char *)params);
        worker_thread_start(context, retr_thread);
        return 1;
    }

    return sendstring(context, error550);
}

ssize_t ftpABOR(pftp_context context, const char *params)
{
    __attribute__((__unused__)) const char *un = params;

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);

    writelogentry(context, " ABOR command", NULL);
    worker_thread_cleanup(context);
    return sendstring(context, success226);
}

ssize_t ftpDELE(pftp_context context, const char *params)
{
    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( context->access < FTP_ACCESS_FULL )
        return sendstring(context, error550_r);
    if ( params == NULL )
        return sendstring(context, error501);

    if (!ftp_resolve_path(context, params,
        sizeof(context->file_name), context->file_name))
    {
        return sendstring(context, error550);
    }

    if ( unlink(context->file_name) == 0 ) {
        sendstring(context, success250);
        writelogentry(context, " DELE: ", (char *)params);
    }
    else
        sendstring(context, error550_r);

    return 1;
}

int pasv(pftp_context context)
{
    SOCKET              data_socket;
    struct sockaddr_in  laddr;
    int	                socketret = -1, result = 0, reuse = 1;
    unsigned long       c, port_count, start_offset, port_value;
    struct	timespec    rtctime;

    while (1)
    {
        if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        {
            sendstring(context, error530);
            break;
        }

        if ( ftp_atomic_load(&context->worker_thread_valid) == 0 )
        {
            sendstring(context, error550_t);
            break;
        }

        data_socket_close(context);

        /* Validate configured passive port range before creating socket */
        if ((g_cfg.pasv_port_base == 0) ||
            (g_cfg.pasv_port_max == 0) ||
            (g_cfg.pasv_port_max < g_cfg.pasv_port_base))
        {
            sendstring(context, error451);
            break;
        }

        data_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (data_socket == INVALID_SOCKET)
        {
            sendstring(context, error451);
            break;
        }

        /* lets a passive port be reused while old data connections sit in TIME_WAIT */
        setsockopt(data_socket, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

        port_count = (unsigned long)(g_cfg.pasv_port_max - g_cfg.pasv_port_base) + 1;
        clock_gettime(CLOCK_REALTIME, &rtctime);
        start_offset = (unsigned long)(rtctime.tv_nsec % port_count);

        /* Start at a pseudo-random port, then scan the whole range exactly once */
        for (c = 0; c < port_count; c++) {
            memset(&laddr, 0, sizeof(laddr));
            laddr.sin_family = AF_INET;

            port_value = (unsigned long)g_cfg.pasv_port_base + ((start_offset + c) % port_count);
            laddr.sin_port = htons((in_port_t)port_value);
            laddr.sin_addr.s_addr = context->server_ipv4;

            socketret = bind(data_socket, (struct sockaddr *)&laddr, sizeof(laddr));
            if ( socketret == 0 )
                break;
        }

        if ( socketret != 0 ) {
            close(data_socket);
            sendstring(context, error451);
            break;
        }

        socketret = listen(data_socket, SOMAXCONN);
        if (socketret != 0) {
            close(data_socket);
            sendstring(context, error451);
            break;
        }

        if ((context->client_ipv4 & g_cfg.local_ip_mask) == (context->server_ipv4 & g_cfg.local_ip_mask))
        {
            context->data_ipv4 = context->server_ipv4;
            writelogentry(context, " local client.", "");
        } else {
            context->data_ipv4 = g_cfg.external_interface;
            writelogentry(context, " nonlocal client.", "");
        }

        context->data_port = laddr.sin_port;
        data_socket_swap(context, data_socket);
        context->mode = MODE_PASSIVE;

        result = 1;
        break;
    }

    return result;
}

ssize_t ftpEPSV (pftp_context context, const char *params)
{
	__attribute__((unused)) const char *un = params;
    char text[PATH_MAX];

    if (pasv(context) == 0)
        return 1;

    snprintf(text, sizeof(text),
            "229 Entering Extended Passive Mode (|||%u|)\r\n",
            ntohs(context->data_port));

    writelogentry(context, " entering extended passive mode", "");

    return sendstring(context, text);
}

ssize_t ftpPASV(pftp_context context, const char *params)
{
	__attribute__((unused)) const char *un = params;
    char text[PATH_MAX];
    uint8_t b_data_ipv4[4] = {0}, b_data_port[2] = {0};

    if (pasv(context) == 0)
        return 1;

    memcpy(b_data_ipv4, &context->data_ipv4, sizeof(context->data_ipv4));
    memcpy(b_data_port, &context->data_port, sizeof(context->data_port));

    snprintf(text, sizeof(text),
            "227 Entering Passive Mode (%u,%u,%u,%u,%u,%u).\r\n",
			b_data_ipv4[0], b_data_ipv4[1], b_data_ipv4[2], b_data_ipv4[3], b_data_port[0], b_data_port[1]);

    writelogentry(context, " entering passive mode", "");

    return sendstring(context, text);
}

/* slows down password guessing and drops the connection after too many failures */
static ssize_t login_failed(pftp_context context)
{
    usleep(FTP_LOGIN_FAIL_DELAY_US);

    if (++context->login_failures >= FTP_LOGIN_MAX_FAILURES)
    {
        writelogentry(context, " PASS: too many failed logons", "");
        sendstring(context, error421_auth);
        return 0;
    }

    return sendstring(context, error530_r);
}

ssize_t ftpPASS(pftp_context context, const char *userpass)
{
    char        temptext[PATH_MAX], cfgbuf[PATH_MAX], passbuf[PATH_MAX];
    int         pswd_verified = 0;

    if ( userpass == NULL )
        return sendstring(context, error501);

    if ( context->user_name[0] == 0 )
        return sendstring(context, error503_user);

    context->access = FTP_ACCESS_NOT_LOGGED_IN;
    memset(temptext, 0, sizeof(temptext));

    /*
     * we have login name saved in context->user_name from USER command
     */
    if (config_parse(g_cfg.config_file, context->user_name, "hashpswd", temptext, sizeof(temptext)))
    {
        if (password_verify_hash_record(temptext, userpass))
            pswd_verified = 1;
    }
    else
    {
        if (!config_parse(g_cfg.config_file, context->user_name, "pswd", temptext, sizeof(temptext)))
            return login_failed(context);

        /* fixed size zero padded buffers: constant time compare, no length leak */
        memset(cfgbuf, 0, sizeof(cfgbuf));
        memset(passbuf, 0, sizeof(passbuf));
        snprintf(cfgbuf, sizeof(cfgbuf), "%s", temptext);
        snprintf(passbuf, sizeof(passbuf), "%s", userpass);
        if ((strcmp(cfgbuf, "*") == 0) || (gnutls_memcmp(cfgbuf, passbuf, sizeof(cfgbuf)) == 0))
            pswd_verified = 1;

        gnutls_memset(cfgbuf, 0, sizeof(cfgbuf));
        gnutls_memset(passbuf, 0, sizeof(passbuf));
    }

    if ( pswd_verified )
    {
        memset(context->root_dir, 0, sizeof(context->root_dir));
        memset(temptext, 0, sizeof(temptext));

        if (!config_parse(g_cfg.config_file, context->user_name, "root",
            context->root_dir, sizeof(context->root_dir)) ||
            (context->root_dir[0] == 0))
        {
            writelogentry(context, " PASS: account root directory is invalid", "");
            return sendstring(context, error530_b);
        }
        
        config_parse(g_cfg.config_file, context->user_name, "accs", temptext, sizeof(temptext));

        do {

            if ( strcasecmp(temptext, "admin") == 0 ) {
                context->access = FTP_ACCESS_FULL;
                break;
            }

            if ( strcasecmp(temptext, "upload") == 0 ) {
                context->access = FTP_ACCESS_CREATENEW;
                break;
            }

            if ( strcasecmp(temptext, "readonly") == 0 ) {
                context->access = FTP_ACCESS_READONLY;
                break;
            }

            return sendstring(context, error530_b);
        } while (0);

        /* nothing of a previous login may survive */
        memset(context->current_dir, 0, sizeof(context->current_dir));
        context->current_dir[0] = '/';
        memset(context->rn_from, 0, sizeof(context->rn_from));
        context->rest_point = 0;
        context->login_failures = 0;

        writelogentry(context, " PASS: successful logon", "");
    }
    else
        return login_failed(context);

    return sendstring(context, success230);
}

ssize_t ftpREST(pftp_context context, const char *params)
{
    char                text[PATH_MAX];
    const char          *cp;
    unsigned long long  value;

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);

    if ( params == NULL || *params == 0 )
        return sendstring(context, error501);

    for (cp = params; *cp != 0; ++cp)
    {
        if ((*cp < '0') || (*cp > '9'))
            return sendstring(context, error501);
    }

    errno = 0;
    value = strtoull(params, NULL, 10);

    if (errno == ERANGE || value > (unsigned long long)LLONG_MAX)
        return sendstring(context, error501);

    context->rest_point = (off_t)value;

    snprintf(text, sizeof(text),
            "350 REST supported. Ready to resume at byte offset %llu\r\n",
            value);

    return sendstring(context, text);
}

ssize_t ftpSIZE(pftp_context context, const char *params)
{
    struct stat	filestats;
    char   text[2*PATH_MAX];

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( params == NULL )
        return sendstring(context, error501);

    if (!ftp_resolve_path(context, params, 
        sizeof(context->file_name), context->file_name))
    {
        return sendstring(context, error550);
    }

    if ( stat(context->file_name, &filestats) == 0 )
    {
        snprintf(text, sizeof(text), "213 %llu\r\n", (unsigned long long int)filestats.st_size);
        sendstring(context, text);
    }
    else
        sendstring(context, error550);

    return 1;
}

ssize_t ftpMKD(pftp_context context, const char *params)
{
    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( context->access < FTP_ACCESS_CREATENEW )
        return sendstring(context, error550_r);
    if ( params == NULL )
        return sendstring(context, error501);

    if (!ftp_resolve_path(context, params, 
        sizeof(context->file_name), context->file_name))
    {
        return sendstring(context, error550);
    }

    if ( mkdir(context->file_name, 0755) == 0 ) {
        sendstring(context, success257);
        writelogentry(context, " MKD: ", (char *)params);
    }
    else
        sendstring(context, error550_r);

    return 1;
}

ssize_t ftpRMD(pftp_context context, const char *params)
{
    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( context->access < FTP_ACCESS_FULL )
        return sendstring(context, error550_r);
    if ( params == NULL )
        return sendstring(context, error501);

    if (!ftp_resolve_path(context, params, 
        sizeof(context->file_name), context->file_name))
    {
        return sendstring(context, error550);
    }

    if ( rmdir(context->file_name) == 0 ) {
        sendstring(context, success250);
        writelogentry(context, " RMD: ", (char *)params);
    }
    else
        sendstring(context, error550_r);

    return 1;
}

void *stor_thread(pthcontext tctx)
{
    int                 file_fd;
    int                 file_open_errno;
    ssize_t             wsz, sz, sz_total;
    size_t              buffer_size;
    char                *buffer;
    struct timespec     t;
    signed long long    lt0, lt1, dtx;
    gnutls_session_t    TLS_datasession;
    pftp_context        context = tctx->context;
    xfer_result         xr;

    pthread_detach(pthread_self());
    pthread_cleanup_push(cleanup_handler, tctx);

    file_fd = -1;
    sz_total = 0;
    xr = XFER_OK;
    file_open_errno = 0; 
    buffer = NULL;
    TLS_datasession = NULL;
    clock_gettime(CLOCK_MONOTONIC, &t);
    lt0 = t.tv_sec*1000000000ll + t.tv_nsec;
    dtx = t.tv_sec+30;

    buffer = x_malloc(TRANSMIT_BUFFER_SIZE);
    while (buffer != NULL)
    {
        create_datasocket(context);
        if (context->data_socket == INVALID_SOCKET)
            break;

        if (context->data_protection_level != 0)
        {
            if (!ftp_init_tls_session(&TLS_datasession, context->data_socket, 0, context->tls_session))
                break;

            buffer_size = gnutls_record_get_max_size(TLS_datasession);
            if (buffer_size > TRANSMIT_BUFFER_SIZE)
                buffer_size = TRANSMIT_BUFFER_SIZE;
        }
        else
            buffer_size = TRANSMIT_BUFFER_SIZE;

        if (tctx->fn_type == STOR_TYPE_APPEND)
            file_fd = open(tctx->th_file_name, O_RDWR | g_cfg.file_open_flags);
        else
        {
            /* only admin may replace files: O_EXCL closes the gap between the stat() check and open() */
            if (context->access == FTP_ACCESS_FULL)
                file_fd = open(tctx->th_file_name, O_CREAT | O_RDWR | O_TRUNC | g_cfg.file_open_flags, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
            else
                file_fd = open(tctx->th_file_name, O_CREAT | O_EXCL | O_RDWR | g_cfg.file_open_flags, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        }

        if (file_fd == -1)
            file_open_errno = errno; /* capture errno before anything else can touch it */

        ftp_atomic_store(&context->file_fd, file_fd);
        if (file_fd == -1) {
            xr = XFER_NO_FILE;
            break;
        }

        if (lseek(file_fd, 0, SEEK_END) == (off_t)-1)
        {
            xr = XFER_SEEK_FAIL;
            break;
        }

        while (ftp_atomic_load(&context->worker_thread_abort) == 0)
        {
            sz = recv_auto(context->data_socket, TLS_datasession, buffer, buffer_size);
            if (sz > 0)
            {
                sz_total += sz;
                wsz = write(file_fd, buffer, (size_t)sz);
                if (wsz != sz)
                {
                    xr = XFER_WRITE_FAIL;
                    break;
                }
            }
            else if (sz < 0) /* socket or TLS-layer error */
            { 
                xr = XFER_RECV_FAIL;
                break;
            }
            else
                break; /* EOF, normal completion */
        }

        /* calculating performance */

        clock_gettime(CLOCK_MONOTONIC, &t);
        lt1 = t.tv_sec*1000000000ll + t.tv_nsec;
        dtx = lt1 - lt0;

        context->stats.data_rx += (size_t)sz_total;
        ++context->stats.files_rx;

        snprintf(buffer, buffer_size, " STOR/APPEND complete. %zd bytes (%f MBytes) total received in %f seconds (%f MBytes/s)",
                sz_total, sz_total/1048576.0f, dtx/1000000000.0f, (1000000000.0f*sz_total)/dtx/1048576.0f);
        writelogentry(context, buffer, "");

        break;
    }

    file_fd_close(context);

    if (buffer != NULL) {
        free(buffer);
    }

    ftp_shutdown_tls_session(TLS_datasession);

    if (context->data_socket == INVALID_SOCKET) {
        worker_reply(context, error451);
    }
    else {

        /* reply appropriate status */
        switch (xr)
        {
        case XFER_NO_FILE:
            worker_reply(context, ((file_open_errno == EACCES) || (file_open_errno == EEXIST)) ? error550_r : error550);
            break;
        case XFER_SEEK_FAIL:
            worker_reply(context, error451);
            break;
        case XFER_WRITE_FAIL:
            worker_reply(context, error452);
            break;
        case XFER_RECV_FAIL:
            worker_reply(context, error426);
            break;
        case XFER_OK:
        default:
            if (ftp_atomic_load(&context->worker_thread_abort) == 0)
                worker_reply(context, success226);
            else
                worker_reply(context, error426);
            break;
        }

    }

    /* cleanup handler closes descriptors and releases the worker slot */
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
    pthread_cleanup_pop(1);
    return NULL;
}

ssize_t ftpSTOR(pftp_context context, const char *params)
{
    struct  stat    filestats;

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( context->access < FTP_ACCESS_CREATENEW )
        return sendstring(context, error550_r);
    if ( params == NULL )
        return sendstring(context, error501);
    if ((ftp_atomic_load(&context->worker_thread_valid) == 0) || (ftp_atomic_load(&context->file_fd) != -1))
        return sendstring(context, error550_t);
    if (!data_connection_ready(context))
        return sendstring(context, error425);

    if (!ftp_resolve_path(context, params, 
        sizeof(context->file_name), context->file_name))
    {
        return sendstring(context, error550);
    }

    /* check: do not overwrite existing files if not full access */
    if ( stat(context->file_name, &filestats) == 0 )
    {
        if ( context->access != FTP_ACCESS_FULL )
            return sendstring(context, error550_r);
        /* is it a regular file? */
        if ( !S_ISREG(filestats.st_mode) )
            return sendstring(context, error550);
    }

    sendstring(context, interm150);
    writelogentry(context, " STOR: ", (char *)params);
    worker_thread_start(context, stor_thread);
    return 1;
}

ssize_t ftpSYST(pftp_context context, const char *params)
{
	__attribute__((unused)) const char *un = params;
    return sendstring(context, success215);
}

ssize_t ftpMODE(pftp_context context, const char *params)
{
    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);

    if ( params == NULL )
        return sendstring(context, error501);

    switch (*params)
    {
    case 'S':
    case 's':
        return sendstring(context, success200);

    case 'B':
    case 'b':
    case 'C':
    case 'c':
        return sendstring(context, error504);

    default:
        return sendstring(context, error501);
    }
}

ssize_t ftpSTRU(pftp_context context, const char *params)
{
    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);

    if ( params == NULL )
        return sendstring(context, error501);

    switch (*params)
    {
    case 'F':
    case 'f':
        return sendstring(context, success200);

    case 'R':
    case 'r':
    case 'P':
    case 'p':
        return sendstring(context, error504);

    default:
        return sendstring(context, error501);
    }
}

ssize_t ftpHELP(pftp_context context, const char *params)
{
	__attribute__((unused)) const char *un = params;
    return sendstring(context, success214);
}

int isoctaldigit(char c)
{
    return ((c >= '0') && (c < '8'));
}

ssize_t parseCHMOD(pftp_context context, const char* params)
{
    mode_t flags = 0;

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( context->access < FTP_ACCESS_FULL )
        return sendstring(context, error550_r);

    while (isoctaldigit(*params))
    {
        flags <<= 3;
        flags += ((unsigned int)*params) - (unsigned int)'0';

        /* setuid, setgid and sticky bits are not allowed, this also stops overflow */
        if (flags > 0777)
            return 0;

        ++params;
    }

    if (*params != ' ')
        return 0;

    while (*params == ' ')
        ++params;

    if (!ftp_resolve_path(context, params, 
        sizeof(context->file_name), context->file_name))
    {
        return 0;
    }

    return (chmod(context->file_name, flags) == 0);
}

ssize_t ftpSITE(pftp_context context, const char *params)
{
    if ( params != NULL )
    {
        if (strcasecmp(params, "help") == 0)
            return sendstring(context, "200 chmod\r\n");

        if (strncasecmp(params, "chmod ", 6) == 0)
        {
            if (parseCHMOD(context, &params[6]))
                return sendstring(context, "200 chmod OK\r\n");

            return sendstring(context, error501);
        }
    }

    return sendstring(context, error500);
}

ssize_t ftpFEAT(pftp_context context, const char *params)
{
	__attribute__((unused)) const char *un = params;

	if (g_tls_available == 0) {
        return sendstring(context, success211_no_tls);
    }

	return sendstring(context, success211);
}

void *append_thread(pthcontext tctx)
{
    tctx->fn_type = STOR_TYPE_APPEND;
    return stor_thread(tctx);
}

ssize_t ftpAPPE(pftp_context context, const char *params)
{
    struct	stat	filestats;

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( context->access < FTP_ACCESS_FULL )
        return sendstring(context, error550_r);
    if ( params == NULL )
        return sendstring(context, error501);
    if ((ftp_atomic_load(&context->worker_thread_valid) == 0) || (ftp_atomic_load(&context->file_fd) != -1))
        return sendstring(context, error550_t);
    if (!data_connection_ready(context))
        return sendstring(context, error425);

    if (!ftp_resolve_path(context, params, 
        sizeof(context->file_name), context->file_name))
    {
        return sendstring(context, error550);
    }

    /* stat must NOT fail */
    while (stat(context->file_name, &filestats) == 0)
    {
        /* do not try to "append" for directories */
        if ( !S_ISREG(filestats.st_mode) )
            break;

        sendstring(context, interm150);
        writelogentry(context, " APPE: ", (char *)params);
        worker_thread_start(context, append_thread);
        return 1;
    }

    return sendstring(context, error550);
}

ssize_t ftpRNFR(pftp_context context, const char *params)
{
    struct stat		filestats;

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( context->access < FTP_ACCESS_FULL )
        return sendstring(context, error550_r);
    if ( params == NULL )
        return sendstring(context, error501);

    if (!ftp_resolve_path(context, params, 
        sizeof(context->rn_from), context->rn_from))
    {
        return sendstring(context, error550);
    }

    if ( stat(context->rn_from, &filestats) == 0 )
    {
        writelogentry(context, " RNFR: ", context->rn_from);
        sendstring(context, interm350_ren);
    }
    else
        sendstring(context, error550);

    return 1;
}

ssize_t ftpRNTO(pftp_context context, const char *params)
{
    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( context->access < FTP_ACCESS_FULL )
        return sendstring(context, error550_r);
    if ( params == NULL )
        return sendstring(context, error501);

    if (!ftp_resolve_path(context, params, 
        sizeof(context->file_name), context->file_name))
    {
        memset(&context->rn_from, 0, sizeof(context->rn_from));
        return sendstring(context, error550);
    }

    if ( rename(context->rn_from, context->file_name) == 0 )
    {
        writelogentry(context, " RNTO: ", context->file_name);
        sendstring(context, success250);
    }
    else
        sendstring(context, error550);

    memset(&context->rn_from, 0, sizeof(context->rn_from));
    return 1;
}

ssize_t ftpOPTS(pftp_context context, const char *params)
{
    if ( params != NULL )
        if (strcasecmp(params, "utf8 on") == 0)
            return sendstring(context, "200 Always in UTF8 mode.\r\n");

    writelogentry(context, " unsupported OPTS: ", params);
    return sendstring(context, error500);
}

ssize_t ftpAUTH(pftp_context context, const char *params)
{
    if ( params == NULL )
        return sendstring(context, error501);

    if ( strcasecmp(params, "TLS") == 0 )
    {
        if (g_tls_available == 0) {
            return sendstring(context, error502);
        }

        /* TLS is already active */
        if ( context->tls_session != NULL )
            return sendstring(context, error503);

        /* a worker reads the session pointer, do not replace it under its feet */
        if ( ftp_atomic_load(&context->worker_thread_valid) == 0 )
            return sendstring(context, error550_t);

        /* ftp_init_tls_session will send a status reply */
        ftp_init_tls_session(&context->tls_session, context->control_socket, 1, NULL);

        /* 234 was already sent, continuing in plaintext would confuse the client: drop the connection */
        if ( context->tls_session == NULL )
            return 0;

        if ( ctrl_pipe_open(context) )
            ftp_atomic_store(&context->ctrl_handoff, 1);
        else
            writelogentry(context, " Control wake pipe failed, replies are not serialized", "");
        return 1;
    }
    else
        return sendstring(context, error504);
}

ssize_t ftpPBSZ(pftp_context context, const char *params)
{
    const char      *cp;

    if ( params == NULL ) {
        return sendstring(context, error501);
    }

    if (g_tls_available == 0)
    {
        return sendstring(context, error502);
    }

    if ( context->tls_session == NULL ) {
        return sendstring(context, error503);
    }

    for (cp = params; *cp != 0; ++cp) {
        if ((*cp < '0') || (*cp > '9'))
            return sendstring(context, error501);
    }

    context->block_size = strtoul(params, NULL, 10);
    return sendstring(context, success200);
}

ssize_t ftpPROT(pftp_context context, const char *params)
{
    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN ) {
        return sendstring(context, error530);
    }

    if ( params == NULL ) {
        return sendstring(context, error501);
    }

   	if (g_tls_available == 0) {
        return sendstring(context, error502);
    }

    if ( context->tls_session == NULL ) {
        return sendstring(context, error503);
    }

    switch (*params)
    {
    case 'C':
        context->data_protection_level = 0;
        return sendstring(context, success200);
        break;

    case 'P':
        context->data_protection_level = 100;
        return sendstring(context, success200);
        break;

    default:
        return sendstring(context, error504);
    }
}

ssize_t mlsd_sub(char *dirname, SOCKET s, gnutls_session_t session, struct dirent *entry)
{
    char			text[2*PATH_MAX], *entrytype, *sizetype;
    struct stat		filestats;
    struct tm		ftm_fields;

    if (strcmp(entry->d_name, ".") == 0)
        return 1;
    if (strcmp(entry->d_name, "..") == 0)
        return 1;
    if (!entry_name_is_safe(entry->d_name))
        return 1;

    snprintf(text, sizeof(text), "%s/%s", dirname, entry->d_name);

    if ( lstat(text, &filestats) != 0 )
        return 1;

    if ( S_ISDIR(filestats.st_mode) )
    {
        entrytype = "dir";
        sizetype = "sizd";
    }
    else
    {
        entrytype = "file";
        sizetype = "size";
    }

    if (S_ISLNK(filestats.st_mode))
    {
        entrytype = "OS.unix=slink";
    }

    localtime_r(&filestats.st_mtime, &ftm_fields);
    ++ftm_fields.tm_mon;

    snprintf(text, sizeof(text),
            "type=%s;%s=%llu;UNIX.mode=%lo;UNIX.owner=%lu;UNIX.group=%lu;modify=%u%02u%02u%02u%02u%02u; %s\r\n",
            entrytype, sizetype,
            (unsigned long long int)filestats.st_size,
            (unsigned long int)filestats.st_mode,
            (unsigned long int)filestats.st_uid,
            (unsigned long int)filestats.st_gid,
            ftm_fields.tm_year + 1900, ftm_fields.tm_mon, ftm_fields.tm_mday,
            ftm_fields.tm_hour, ftm_fields.tm_min, ftm_fields.tm_sec, entry->d_name
    );

    return sendstring_auto(s, session, text);
}

void *mlsd_thread(pthcontext tctx)
{
    tctx->fn_type = LIST_TYPE_MLSD;
    return list_thread(tctx);
}

ssize_t ftpMLSD(pftp_context context, const char *params)
{
    struct  stat    filestats;

    if (context->access == FTP_ACCESS_NOT_LOGGED_IN)
        return sendstring(context, error530);
    if ((ftp_atomic_load(&context->worker_thread_valid) == 0) || (ftp_atomic_load(&context->file_fd) != -1))
        return sendstring(context, error550_t);
    if (!data_connection_ready(context))
        return sendstring(context, error425);

    if (!ftp_resolve_path(context, params, 
        sizeof(context->file_name), context->file_name))
    {
        return sendstring(context, error550);
    }

    while (stat(context->file_name, &filestats) == 0)
    {
        if ( !S_ISDIR(filestats.st_mode) )
            break;

        sendstring(context, interm150);
        writelogentry(context, " MLSD-LIST ", (char *)params);
        worker_thread_start(context, mlsd_thread);
        return 1;
    }

    return sendstring(context, error550);
}

/*
 * Receives from the protected control connection. Waits in poll() so a worker
 * can wake us up to send its reply, instead of blocking inside gnutls.
*/
/* idle limit of the control connection in milliseconds, 0 means unlimited */
static int64_t ctrl_idle_limit_ms(pftp_context context)
{
    int64_t limit = (int64_t)g_cfg.idle_timeout * 1000;

    if ((context->access == FTP_ACCESS_NOT_LOGGED_IN) &&
        ((limit == 0) || (limit > FTP_LOGIN_TIMEOUT * 1000)))
    {
        limit = FTP_LOGIN_TIMEOUT * 1000;
    }
    return limit;
}

/*
 * poll() bounded by the deadline of the command being received.
 * A running transfer keeps the control connection alive: the deadline is
 * moved while a worker is busy.
*/
static int ctrl_poll(pftp_context context, struct pollfd *pfd, nfds_t n)
{
    int64_t now, left, limit;
    int     rv;

    for (;;)
    {
        left = -1;
        if (context->cmd_deadline_ms != 0)
        {
            now = now_ms();
            limit = ctrl_idle_limit_ms(context);
            if ((ftp_atomic_load(&context->busy) != 0) && (limit != 0))
                context->cmd_deadline_ms = now + limit;

            left = context->cmd_deadline_ms - now;
            if (left < 0)
                left = 0;
            if ((ftp_atomic_load(&context->busy) != 0) && (left > 1000))
                left = 1000;
        }

        rv = poll(pfd, n, (int)left);
        if ((rv == 0) && (left != -1) &&
            ((ftp_atomic_load(&context->busy) != 0) || (now_ms() < context->cmd_deadline_ms)))
            continue;

        return rv;
    }
}

static ssize_t ctrl_tls_recv(pftp_context context, void *buffer, size_t size)
{
    struct pollfd   pfd[2];
    nfds_t          n;
    ssize_t         l;
    int             rv;

    for (;;)
    {
        worker_reply_flush(context);

        if (gnutls_record_check_pending(context->tls_session) == 0)
        {
            n = 1;
            pfd[0].fd = context->control_socket;
            pfd[0].events = POLLIN;
            pfd[0].revents = 0;
            if (context->wake_pipe[0] != -1)
            {
                n = 2;
                pfd[1].fd = context->wake_pipe[0];
                pfd[1].events = POLLIN;
                pfd[1].revents = 0;
            }

            rv = ctrl_poll(context, pfd, n);
            if (rv == 0)
                return GNUTLS_E_TIMEDOUT;
            if (rv < 0)
            {
                if (errno == EINTR)
                    continue;
                return -1;
            }

            if ((n == 2) && ((pfd[1].revents & POLLIN) != 0))
            {
                /* flushed at the top of the loop, unless the client also sent data */
                if ((pfd[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0)
                    continue;
            }
        }

        l = gnutls_record_recv(context->tls_session, buffer, size);
        if ((l == GNUTLS_E_AGAIN) || (l == GNUTLS_E_INTERRUPTED))
            continue;

        return l;
    }
}

int recvcmd(pftp_context context, char *buffer, size_t buffer_size)
{
    ssize_t	l, p = 0;
    ssize_t k;
    int64_t limit;
    struct pollfd pfd;
    int     rv;

    if ( buffer_size < 5 )
        return 0;

    memset(buffer, 0, buffer_size);
    --buffer_size;

    /* the whole command line must arrive before the deadline, slow dripping does not extend it */
    limit = ctrl_idle_limit_ms(context);
    context->cmd_deadline_ms = (limit != 0) ? now_ms() + limit : 0;

    while (buffer_size > 0)
    {
        if (context->tls_session == NULL)
        {
            pfd.fd = context->control_socket;
            pfd.events = POLLIN;
            pfd.revents = 0;

            rv = ctrl_poll(context, &pfd, 1);
            if (rv == 0)
                l = GNUTLS_E_TIMEDOUT;
            else if (rv < 0)
            {
                if (errno == EINTR)
                    continue;
                l = -1;
            }
            else
                l = recv(context->control_socket, buffer+p, buffer_size, 0);
        }
        else
            l = ctrl_tls_recv(context, buffer+p, buffer_size);

        if ( l == GNUTLS_E_TIMEDOUT )
        {
            writelogentry(context, " idle timeout", "");
            sendstring(context, error421_idle);
            return 0;
        }

        if ( l <= 0 )
            return 0;

        buffer_size -= (size_t)l;
        p += l;
        if (p >= (ssize_t)buffer_size) {
            buffer[p-1] = 0;
            return 0;
        }

        if ( p >= 2 )
            if ( (buffer[p-2] == '\r') && (buffer[p-1] == '\n') )
            {
                buffer[p-2] = 0;
                /* Reject commands containing NUL or control characters */
                for (k = 0; k < p - 2; ++k)
                {
                    if ((unsigned char)buffer[k] < 0x20)
                    {
                        buffer[0] = 0;
                        return 0;
                    }
                }
                return 1;
            }
    }

    buffer[buffer_size-1] = 0;
    return 0;
}

typedef struct {
    SOCKET      s;
    in_addr_t   ip;
    int         counted;
} client_arg;

void *ftp_client_thread(void *arg)
{
    pftp_context            ctx;
    client_arg              *carg = (client_arg *)arg;
    SOCKET                  s = carg->s;
    in_addr_t               peer_ip = carg->ip;
    int                     ip_counted = carg->counted, leak;
    char                    *cmd, *params, rcvbuf[PATH_MAX];
    const ftproutine_entry  *found;
    ssize_t                 rv;
    uint64_t                tn;
    size_t                  i, cmdlen;
    socklen_t               asz;
    struct sockaddr_in      laddr;

    pthread_detach(pthread_self());
    free(carg);
    memset(&rcvbuf, 0, sizeof(rcvbuf));

    /* heap context: a worker that survives cancellation must never use a dead stack frame */
    ctx = x_malloc(sizeof(ftp_context));
    pthread_mutex_init(&ctx->data_lock, NULL);
    ctx->file_fd = -1;
    ctx->data_socket = INVALID_SOCKET;
    ctx->wake_pipe[0] = -1;
    ctx->wake_pipe[1] = -1;

    ctx->busy = 0;
    ctx->access = FTP_ACCESS_NOT_LOGGED_IN;
    ctx->control_socket = s;
    ctx->session_id = __sync_add_and_fetch(&g_newid, 1);
       
    tn = __sync_fetch_and_add(&g_threads, 0);
    snprintf(rcvbuf, sizeof(rcvbuf), "<- New thread. Thread counter g_threads=%" PRIu64, tn);

    writelogentry(ctx, rcvbuf, "");

    memset(&laddr, 0, sizeof(laddr));
    asz = sizeof(laddr);
    while ( getsockname(ctx->control_socket, (struct sockaddr *)&laddr, &asz) == 0 )
    {
        ctx->server_ipv4 = laddr.sin_addr.s_addr;

        memset(&laddr, 0, sizeof(laddr));
        asz = sizeof(laddr);
        if ( getpeername(ctx->control_socket, (struct sockaddr *)&laddr, &asz) != 0 )
            break;

        ctx->client_ipv4 = laddr.sin_addr.s_addr;
        ctx->mode = MODE_NORMAL;
        ctx->worker_thread_abort = 1;
        ctx->worker_thread_valid = -1;

        ctx->current_dir[0] = '/';
        sendstring(ctx, success220);

        memset(&rcvbuf, 0, sizeof(rcvbuf));

        snprintf(rcvbuf, sizeof(rcvbuf), "<- New user IP=%u.%u.%u.%u:%u",
                laddr.sin_addr.s_addr & 0xff,
                (laddr.sin_addr.s_addr >> 8 ) & 0xff,
                (laddr.sin_addr.s_addr >> 16 ) & 0xff,
                (laddr.sin_addr.s_addr >> 24 ) & 0xff,
                ntohs(laddr.sin_port)
        );

        writelogentry(ctx, rcvbuf, "");

        while ( ctx->control_socket != INVALID_SOCKET ) {
            if ( !recvcmd(ctx, rcvbuf, sizeof(rcvbuf)) )
                break;

            i = 0;
            while ((rcvbuf[i] != 0) && (isalpha((unsigned char)rcvbuf[i]) == 0))
                ++i;

            cmd = &rcvbuf[i];
            while ((rcvbuf[i] != 0) && (rcvbuf[i] != ' '))
                ++i;

            cmdlen = &rcvbuf[i] - cmd;
            while (rcvbuf[i] == ' ')
                ++i;

            if (rcvbuf[i] == 0)
                params = NULL;
            else
                params = &rcvbuf[i];

            rv = 1;
            found = ftpcmd_lookup(cmd, cmdlen);
            if (found != NULL)
                rv = found->proc(ctx, params);

            if (found == NULL || strcasecmp(found->name, "PASS") != 0)
                writelogentry(ctx, " @@ CMD: ", rcvbuf);
            else
                writelogentry(ctx, " @@ CMD: ", "PASS ***");
            
            if (found == NULL)
                sendstring(ctx, error500);

            if ( rv <= 0 )
                break;
        };

        worker_thread_cleanup(ctx);

        snprintf(rcvbuf, sizeof(rcvbuf),
            " User disconnected. \n==== Session %u statistics ====\n"
            "Rx: %zd bytes (%f MBytes) total received by server in %zd files,\n"
            "Tx: %zd bytes (%f MBytes) total sent to the client in %zd files.\n",
            ctx->session_id,
            ctx->stats.data_rx, ctx->stats.data_rx / 1048576.0f, ctx->stats.files_rx,
            ctx->stats.data_tx, ctx->stats.data_tx / 1048576.0f, ctx->stats.files_tx);

        writelogentry(ctx, rcvbuf, "");
        break;
    }

    ftp_shutdown_tls_session(ctx->tls_session);
    data_socket_close(ctx);

    /* a worker that did not stop could still use the context and write to the pipe */
    leak = (ftp_atomic_load(&ctx->busy) != 0);
    if ( !leak )
        ctrl_pipe_close(ctx);

    if ( !leak )
        pthread_mutex_destroy(&ctx->data_lock);
    close(ctx->control_socket);
    ftp_atomic_store(&ctx->control_socket, INVALID_SOCKET);
    __sync_add_and_fetch(&g_client_sockets_closed, 1);
    tn = __sync_sub_and_fetch(&g_threads, 1);
    if ( ip_counted )
        ip_release(peer_ip);
    snprintf(rcvbuf, sizeof(rcvbuf), "<- Thread exit. Thread counter g_threads=%" PRIu64, tn);
    writelogentry(ctx, rcvbuf, "");

    if ( !leak )
    {
        gnutls_memset(ctx, 0, sizeof(ftp_context));
        free(ctx);
    }

    return NULL;
}

void socket_set_keepalive(int s) {
    int opt = 1;

    if (setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &opt, sizeof(opt)) != 0)
    {
        printf("\r\n SO_KEEPALIVE set failed.\r\n");
        return;
    }

    opt = KEEPALIVE_IDLE_SEC; /* set idle status after KEEPALIVE_IDLE_SEC seconds since last data transfer */;
    setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &opt, sizeof(opt));

    opt = KEEPALIVE_IDLE_SEC; /* send keep alive packet every KEEPALIVE_IDLE_SEC seconds */
    setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &opt, sizeof(opt));

    opt = KEEPALIVE_PROBE_COUNT; /* drop after KEEPALIVE_PROBE_COUNT unanswered packets */
    setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &opt, sizeof(opt));
}

void *ftpmain(void *p)
{
    struct  sockaddr_in laddr;

    int     ftpsocket = INVALID_SOCKET,
            client_socket,
            spare_fd,
            socketret,
            rv;

    socklen_t       asz;
    pthread_t       th;
    client_arg      *carg;
    struct timeval  tv;
    char            text[512];

    /* a vanished peer must raise EPIPE, not kill the process */
    signal(SIGPIPE, SIG_IGN);

    ftpsocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if ( ftpsocket == INVALID_SOCKET )
    {
        printf("\r\n socket create error\r\n");
        return 0;
    }

    rv = 1;
    setsockopt(ftpsocket, SOL_SOCKET, SO_REUSEADDR, &rv, sizeof(rv));

    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    laddr.sin_port = htons(g_cfg.port);
    laddr.sin_addr.s_addr = g_cfg.bind_to_interface;
    socketret = bind(ftpsocket, (struct sockaddr *)&laddr, sizeof(laddr));
    if  ( socketret != 0 ) {
        printf("\r\n Failed to start server. Can not bind to address\r\n\r\n");
        close(ftpsocket);
        return 0;
    }

    writelogentry(NULL, success220, "");

    socketret = listen(ftpsocket, SOMAXCONN);
    if ( socketret != 0 )
        printf("\r\n listen failed\r\n");

    /* reserve descriptor, lets the server reject clients when descriptors are exhausted */
    spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);

    while ( socketret == 0 ) {

        memset(&laddr, 0, sizeof(laddr));
        asz = sizeof(laddr);
        client_socket = accept(ftpsocket, (struct sockaddr *)&laddr, &asz);
        if (client_socket == INVALID_SOCKET)
        {
            if ( ((errno == EMFILE) || (errno == ENFILE)) && (spare_fd != -1) )
            {
                close(spare_fd);
                client_socket = accept(ftpsocket, NULL, NULL);
                if (client_socket != INVALID_SOCKET)
                {
                    sendstring_plaintext(client_socket, error451_max);
                    close(client_socket);
                }
                spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            }
            else if ((errno != EINTR) && (errno != ECONNABORTED))
                usleep(100000);

            continue;
        }

        __sync_add_and_fetch(&g_client_sockets_created, 1);

        rv = -1;
        carg = NULL;
        if (reserve_client_slot())
        {
            carg = x_malloc(sizeof(client_arg));
            carg->s = client_socket;
            carg->ip = laddr.sin_addr.s_addr;
            carg->counted = (g_cfg.max_users_per_ip != 0);

            if ( carg->counted && !ip_acquire(carg->ip) )
            {
                __sync_sub_and_fetch(&g_threads, 1);
                sendstring_plaintext(client_socket, error451_ip);
            }
            else
            {
                if (g_cfg.enable_keepalive != 0)
                    socket_set_keepalive(client_socket);

                /* bounds a peer stalling in the middle of a TLS record */
                tv.tv_sec = FTP_CONTROL_RCV_TIMEOUT;
                tv.tv_usec = 0;
                setsockopt(client_socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

                rv = pthread_create(&th, NULL, ftp_client_thread, carg);
                if (rv != 0) {
                    __sync_sub_and_fetch(&g_threads, 1);
                    if ( carg->counted )
                        ip_release(carg->ip);
                    sendstring_plaintext(client_socket, error451);
                }
            }

            if (rv != 0)
                free(carg);
        }
        else
        {
            sendstring_plaintext(client_socket, error451_max);
        }

        if (rv != 0)
        {
            close(client_socket);
            __sync_add_and_fetch(&g_client_sockets_closed, 1);
        }

        snprintf(text, sizeof(text),
                 "MAIN LOOP stats: g_threads=%" PRIu64
                 ", g_cfg.max_users=%" PRIu64
                 ", g_client_sockets_created=%llu"
                 ", g_client_sockets_closed=%llu\r\n",
                 __sync_fetch_and_add(&g_threads, 0),
                 g_cfg.max_users,
                 __sync_fetch_and_add(&g_client_sockets_created, 0),
                 __sync_fetch_and_add(&g_client_sockets_closed, 0));

        writelogentry(NULL, text, "");
    }

    close(ftpsocket);

    return p;
}
