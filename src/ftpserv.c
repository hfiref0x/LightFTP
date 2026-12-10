/*
 * ftpserv.c
 *
 *  Created on: Aug 20, 2016
 *
 *  Modified on: Nov 13, 2026
 *
 *      Author: lightftp
 */

#include <signal.h>
#if defined __linux__
#include <sys/sendfile.h>
#endif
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

#define KEEPALIVE_IDLE_SEC          16
#define KEEPALIVE_INTERVAL_SEC      16
#define KEEPALIVE_PROBE_COUNT       8

#define PASV_FOREIGN_LIMIT          32
#define TLS_ALERT_LIMIT             8

/* data transfer stages */
#define XS_INIT         0
#define XS_ACCEPT       1
#define XS_CONNECT      2
#define XS_TLS          3
#define XS_RUN          4
#define XS_BYE          5

/*
 * The server is a single threaded epoll reactor: every control connection and
 * every data connection is a non blocking descriptor handled from ftpmain().
 * Only password verification (PBKDF2) runs on helper threads, see auth pool.
*/
uint64_t g_threads = 0;
unsigned int g_newid = 0;
unsigned long long int g_client_sockets_created = 0, g_client_sockets_closed = 0;

typedef struct xfer_ctx {
    int                 type;
    int                 stage;
    int                 file_fd;
    int                 started;
    int                 eof;
    int                 excl;
    int                 open_errno;
    int                 use_sendfile;
    int                 hs_want_write;
    unsigned int        foreign;
    DIR                 *dir;
    gnutls_session_t    tls;
    unsigned char       *dbuf;
    size_t              bufsz;
    size_t              dlen;
    size_t              doff;
    size_t              tls_send_len;
    unsigned long long  total;
    int64_t             t_last_ms;
    int64_t             t_start_ns;
    char                path[2*PATH_MAX];
} xfer_ctx;

static int          g_epfd = -1;
static int          g_spare_fd = -1;
static int          g_ready = 0;
static ev_handle    g_ev_listen;
static ev_handle    g_ev_wake;
static pftp_context g_sessions = NULL;
static pftp_context g_dead = NULL;

static void ctl_service(pftp_context context);
static void session_destroy(pftp_context context);
static void xfer_end(pftp_context context, const char *reply);
static void xfer_abort(pftp_context context);
static void xfer_start(pftp_context context, int type, int excl);

static int64_t now_ms(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int64_t now_ns(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000000ll + t.tv_nsec;
}

static int socket_set_nonblock(int s)
{
    int flags = fcntl(s, F_GETFL, 0);

    if ((flags == -1) ||
        (fcntl(s, F_SETFL, flags | O_NONBLOCK) == -1) ||
        (fcntl(s, F_SETFD, FD_CLOEXEC) == -1))
    {
        return 0;
    }
    return 1;
}

static void mark_ready_ctl(pftp_context context)
{
    context->ready_ctl = 1;
    g_ready = 1;
}

static void mark_ready_xfer(pftp_context context)
{
    context->ready_xfer = 1;
    g_ready = 1;
}

static void ev_remove(ev_handle *h)
{
    if (h->registered)
    {
        epoll_ctl(g_epfd, EPOLL_CTL_DEL, h->fd, NULL);
        h->registered = 0;
    }
}

/* makes h watch fd for events, registers, modifies or removes as needed */
static int ev_sync(ev_handle *h, int fd, uint32_t events)
{
    struct epoll_event  ee;
    int                 op;

    if ((fd == -1) || (events == 0))
    {
        ev_remove(h);
        return 1;
    }

    if (h->registered && (h->fd == fd))
    {
        if (h->events == events)
            return 1;
        op = EPOLL_CTL_MOD;
    }
    else
    {
        ev_remove(h);
        op = EPOLL_CTL_ADD;
    }

    memset(&ee, 0, sizeof(ee));
    ee.events = events;
    ee.data.ptr = h;
    if (epoll_ctl(g_epfd, op, fd, &ee) != 0)
    {
        h->registered = 0;
        return 0;
    }

    h->fd = fd;
    h->events = events;
    h->registered = 1;
    return 1;
}

static int reserve_client_slot(void)
{
    if (g_threads >= g_cfg.max_users)
        return 0;

    ++g_threads;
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

ssize_t sendstring_plaintext(SOCKET s, const char *Buffer)
{
    return (send(s, Buffer, strlen(Buffer), MSG_NOSIGNAL) >= 0);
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

/* creates server side TLS session for a non blocking socket, handshake is driven by the caller */
static gnutls_session_t ftp_tls_create(SOCKET s)
{
    gnutls_session_t nsession = NULL;

    if (gnutls_init(&nsession, GNUTLS_SERVER | GNUTLS_NO_SIGNAL | GNUTLS_NONBLOCK) < 0)
        return NULL;

    if (gnutls_priority_set(nsession, priority_cache) < 0 ||
        gnutls_credentials_set(nsession, GNUTLS_CRD_CERTIFICATE, x509_cred) < 0) {
        gnutls_deinit(nsession);
        return NULL;
    }

    gnutls_certificate_server_set_request(nsession, GNUTLS_CERT_IGNORE);
    gnutls_transport_set_int2(nsession, s, s);
    gnutls_session_ticket_enable_server(nsession, &session_keys_storage);
    return nsession;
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
    if ((context->mode == MODE_PASSIVE) && (context->pasv_socket == INVALID_SOCKET))
        return 0;
    return 1;
}

static void close_pasv(pftp_context context)
{
    ev_remove(&context->ev_pasv);
    if (context->pasv_socket != INVALID_SOCKET)
    {
        close(context->pasv_socket);
        context->pasv_socket = INVALID_SOCKET;
    }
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

/*
 * Queues a reply in the control connection output buffer, it is written by
 * ctl_flush() from ctl_service(). Output buffer overflow drops the session.
*/
ssize_t sendstring(pftp_context context, const char *Buffer)
{
    size_t	l;

    if ((Buffer == NULL) || context->dead || context->fatal)
        return 0;

    l = strlen(Buffer);
    if ((context->olen + l > sizeof(context->obuf)) &&
        (context->ooff != 0) && (context->tls_send_len == 0))
    {
        memmove(context->obuf, context->obuf + context->ooff, context->olen - context->ooff);
        context->olen -= context->ooff;
        context->ooff = 0;
    }

    if (context->olen + l > sizeof(context->obuf))
    {
        context->fatal = 1;
        return 0;
    }

    memcpy(context->obuf + context->olen, Buffer, l);
    context->olen += l;
    return 1;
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

/* names with control characters would let a file inject lines into a listing */
static int entry_name_is_safe(const char *name)
{
    const char *cp;

    for (cp = name; *cp != 0; ++cp)
    {
        if (((unsigned char)*cp < 0x20) || ((unsigned char)*cp == 0x7f))
            return 0;
    }
    return 1;
}

/* Formats one directory entry for LIST, returns the length written or 0 to skip it */
static size_t list_format(DIR *dir, struct dirent *entry, char *text, size_t text_size)
{
    char			sacl[12];
    struct stat		filestats;
    struct tm		ftm_fields;
    time_t			deltatime;
    int             len;

    if (strcmp(entry->d_name, ".") == 0)
        return 0;
    if (strcmp(entry->d_name, "..") == 0)
        return 0;
    if (!entry_name_is_safe(entry->d_name))
        return 0;
    if (fstatat(dirfd(dir), entry->d_name, &filestats, AT_SYMLINK_NOFOLLOW) != 0)
        return 0;

    strmode(filestats.st_mode, sacl);

    localtime_r(&filestats.st_mtime, &ftm_fields);
    deltatime = time(NULL) - filestats.st_mtime;

    if (deltatime <= 180*24*60*60) {
        len = snprintf(text, text_size, "%s %lu %lu %lu %llu %s %02u %02u:%02u %s\r\n",
                sacl, (unsigned long int)filestats.st_nlink,
                (unsigned long int)filestats.st_uid,
                (unsigned long int)filestats.st_gid,
                (unsigned long long int)filestats.st_size,
                shortmonths[(ftm_fields.tm_mon)], ftm_fields.tm_mday,
                ftm_fields.tm_hour, ftm_fields.tm_min, entry->d_name);
    }
    else
    {
        len = snprintf(text, text_size, "%s %lu %lu %lu %llu %s %02u %02u %s\r\n",
                sacl, (unsigned long int)filestats.st_nlink,
                (unsigned long int)filestats.st_uid,
                (unsigned long int)filestats.st_gid,
                (unsigned long long int)filestats.st_size,
                shortmonths[(ftm_fields.tm_mon)], ftm_fields.tm_mday,
                ftm_fields.tm_year + 1900, entry->d_name);
    }

    if ((len <= 0) || ((size_t)len >= text_size))
        return 0;

    return (size_t)len;
}

/* Formats one directory entry for MLSD, returns the length written or 0 to skip it */
static size_t mlsd_format(DIR *dir, struct dirent *entry, char *text, size_t text_size)
{
    char			*entrytype, *sizetype;
    struct stat		filestats;
    struct tm		ftm_fields;
    int             len;

    if (strcmp(entry->d_name, ".") == 0)
        return 0;
    if (strcmp(entry->d_name, "..") == 0)
        return 0;
    if (!entry_name_is_safe(entry->d_name))
        return 0;
    if (fstatat(dirfd(dir), entry->d_name, &filestats, AT_SYMLINK_NOFOLLOW) != 0)
        return 0;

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

    len = snprintf(text, text_size,
            "type=%s;%s=%llu;UNIX.mode=%lo;UNIX.owner=%lu;UNIX.group=%lu;modify=%u%02u%02u%02u%02u%02u; %s\r\n",
            entrytype, sizetype,
            (unsigned long long int)filestats.st_size,
            (unsigned long int)filestats.st_mode,
            (unsigned long int)filestats.st_uid,
            (unsigned long int)filestats.st_gid,
            ftm_fields.tm_year + 1900, ftm_fields.tm_mon, ftm_fields.tm_mday,
            ftm_fields.tm_hour, ftm_fields.tm_min, ftm_fields.tm_sec, entry->d_name
    );

    if ((len <= 0) || ((size_t)len >= text_size))
        return 0;

    return (size_t)len;
}

/*
 * Data transfers.
 * A transfer is a small state machine (xfer_ctx) driven by epoll events of the
 * data socket, it never blocks. Exactly one transfer may be active per session.
 * xfer_end() is the only exit path, it releases all resources and queues the
 * final reply to the control connection.
*/
static void xfer_end(pftp_context context, const char *reply)
{
    xfer_ctx    *x = context->xfer;
    int64_t     dtx;
    double      mb;
    char        text[256];

    if (x == NULL)
        return;

    if ((x->type == XT_LIST) || (x->type == XT_MLSD))
    {
        writelogentry(context, " LIST/MLSD complete", "");
    }
    else if (x->started)
    {
        /* calculating performance */
        dtx = now_ns() - x->t_start_ns;
        if (dtx <= 0)
            dtx = 1;
        mb = x->total / 1048576.0;

        if (x->type == XT_RETR)
        {
            context->stats.data_tx += x->total;
            ++context->stats.files_tx;
            snprintf(text, sizeof(text), " RETR complete. %llu bytes (%f MBytes) total sent in %f seconds (%f MBytes/s)",
                    x->total, mb, dtx/1000000000.0, mb*1000000000.0/dtx);
        }
        else
        {
            context->stats.data_rx += x->total;
            ++context->stats.files_rx;
            snprintf(text, sizeof(text), " STOR/APPEND complete. %llu bytes (%f MBytes) total received in %f seconds (%f MBytes/s)",
                    x->total, mb, dtx/1000000000.0, mb*1000000000.0/dtx);
        }
        writelogentry(context, text, "");
    }

    context->rest_point = 0;

    if (x->tls != NULL)
        gnutls_deinit(x->tls);

    if (x->dir != NULL)
        closedir(x->dir);
    else if (x->file_fd != -1)
        close(x->file_fd);

    ev_remove(&context->ev_data);
    if (context->data_socket != INVALID_SOCKET)
    {
        close(context->data_socket);
        context->data_socket = INVALID_SOCKET;
    }
    close_pasv(context);

    free(x->dbuf);
    free(x);
    context->xfer = NULL;
    context->ready_xfer = 0;
    context->last_io_ms = now_ms();

    if (reply != NULL)
        sendstring(context, reply);
}

static void xfer_abort(pftp_context context)
{
    xfer_ctx *x = context->xfer;

    if (x == NULL)
        return;

    context->data_ipv4 = 0;
    context->data_port = 0;

    /* no data connection yet: same reply as a failed connect/accept */
    xfer_end(context, (x->stage <= XS_CONNECT) ? error451 : error426);
}

static void xfer_start(pftp_context context, int type, int excl)
{
    xfer_ctx *x;

    x = x_malloc(sizeof(xfer_ctx));
    x->type = type;
    x->stage = XS_INIT;
    x->file_fd = -1;
    x->excl = excl;
    x->bufsz = TRANSMIT_BUFFER_SIZE;
    snprintf(x->path, sizeof(x->path), "%s", context->file_name);

#if defined __linux__
    if ((type == XT_RETR) && (context->data_protection_level == 0))
        x->use_sendfile = 1;
#endif

    if (!x->use_sendfile)
    {
        x->dbuf = malloc(TRANSMIT_BUFFER_SIZE);
        if (x->dbuf == NULL)
        {
            free(x);
            sendstring(context, error451);
            return;
        }
    }

    x->t_start_ns = now_ns();
    x->t_last_ms = now_ms();
    context->xfer = x;
    mark_ready_xfer(context);
}

/* arms the data/passive sockets for the given events and stops the step loop */
static int xs_wait(pftp_context context, uint32_t data_ev, uint32_t pasv_ev)
{
    if (!ev_sync(&context->ev_data, context->data_socket, data_ev) ||
        !ev_sync(&context->ev_pasv, context->pasv_socket, pasv_ev))
    {
        xfer_end(context, error451);
    }
    return 0;
}

/* data connection is established */
static int xs_connected(pftp_context context)
{
    xfer_ctx *x = context->xfer;

    x->t_last_ms = now_ms();

    if (context->data_protection_level != 0)
    {
        x->tls = ftp_tls_create(context->data_socket);
        if (x->tls == NULL)
        {
            xfer_end(context, error426);
            return 0;
        }
        x->stage = XS_TLS;
    }
    else
        x->stage = XS_RUN;

    return 1;
}

static int xs_init(pftp_context context)
{
    xfer_ctx            *x = context->xfer;
    SOCKET              s;
    struct sockaddr_in  laddr;

    if (context->mode == MODE_PASSIVE)
    {
        x->stage = XS_ACCEPT;
        return 1;
    }

    if (context->mode != MODE_NORMAL)
    {
        xfer_end(context, error451);
        return 0;
    }

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
    {
        xfer_end(context, error451);
        return 0;
    }

    if (!socket_set_nonblock(s))
    {
        close(s);
        xfer_end(context, error451);
        return 0;
    }
    context->data_socket = s;

    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    laddr.sin_port = context->data_port;
    laddr.sin_addr.s_addr = context->data_ipv4;
    if (connect(s, (const struct sockaddr *)&laddr, sizeof(laddr)) == 0)
        return xs_connected(context);

    if ((errno == EINPROGRESS) || (errno == EINTR))
    {
        x->stage = XS_CONNECT;
        return xs_wait(context, EPOLLOUT, 0);
    }

    xfer_end(context, error451);
    return 0;
}

static int xs_connect(pftp_context context)
{
    int         err = 0;
    socklen_t   len = sizeof(err);

    if ((getsockopt(context->data_socket, SOL_SOCKET, SO_ERROR, &err, &len) != 0) || (err != 0))
    {
        xfer_end(context, error451);
        return 0;
    }

    return xs_connected(context);
}

static int xs_accept(pftp_context context)
{
    xfer_ctx            *x = context->xfer;
    struct sockaddr_in  laddr;
    socklen_t           asz;
    SOCKET              s;

    for (;;)
    {
        memset(&laddr, 0, sizeof(laddr));
        asz = sizeof(laddr);
        s = accept(context->pasv_socket, (struct sockaddr *)&laddr, &asz);
        if (s == INVALID_SOCKET)
        {
            if ((errno == EINTR) || (errno == ECONNABORTED))
                continue;
            if ((errno == EAGAIN) || (errno == EWOULDBLOCK))
                return xs_wait(context, 0, EPOLLIN);

            xfer_end(context, error451);
            return 0;
        }

        /* Prevent cross-session data hijack, a foreign connection is dropped and ignored */
        if (laddr.sin_addr.s_addr != context->client_ipv4)
        {
            close(s);
            if (++x->foreign > PASV_FOREIGN_LIMIT)
            {
                xfer_end(context, error451);
                return 0;
            }
            continue;
        }
        break;
    }

    if (!socket_set_nonblock(s))
    {
        close(s);
        xfer_end(context, error451);
        return 0;
    }

    context->data_socket = s;
    close_pasv(context);
    context->data_ipv4 = 0;
    context->data_port = 0;
    context->mode = MODE_NORMAL;

    return xs_connected(context);
}

static int xs_tls(pftp_context context)
{
    xfer_ctx    *x = context->xfer;
    int         ret;

    ret = gnutls_handshake(x->tls);
    if (ret == 0)
    {
        if (!ftp_data_tls_session_matches_control(context->tls_session, x->tls))
        {
            xfer_end(context, error426);
            return 0;
        }

        x->bufsz = gnutls_record_get_max_size(x->tls);
        if (x->bufsz > TRANSMIT_BUFFER_SIZE)
            x->bufsz = TRANSMIT_BUFFER_SIZE;

        x->t_last_ms = now_ms();
        x->stage = XS_RUN;
        return 1;
    }

    if (gnutls_error_is_fatal(ret))
    {
        xfer_end(context, error426);
        return 0;
    }

    if ((ret != GNUTLS_E_AGAIN) && (ret != GNUTLS_E_INTERRUPTED))
    {
        mark_ready_xfer(context);
        return 0;
    }

    x->hs_want_write = (gnutls_record_get_direction(x->tls) != 0);
    return xs_wait(context, x->hs_want_write ? EPOLLOUT : EPOLLIN, 0);
}

/* opens the file or directory of the transfer, 0 if the transfer was ended */
static int xs_open(pftp_context context)
{
    xfer_ctx    *x = context->xfer;
    int         fd;
    struct stat st;

    switch (x->type)
    {
    case XT_LIST:
    case XT_MLSD:
        fd = open(x->path, O_DIRECTORY | O_RDONLY | g_cfg.file_open_flags);
        if (fd != -1)
        {
            x->dir = fdopendir(fd);
            if (x->dir == NULL)
                close(fd);
        }
        if (x->dir == NULL)
        {
            xfer_end(context, error426);
            return 0;
        }
        break;

    case XT_RETR:
        /* O_NONBLOCK: a fifo swapped in after the command check must not block the server */
        fd = open(x->path, O_RDONLY | O_NONBLOCK | g_cfg.file_open_flags);
        if (fd == -1)
        {
            xfer_end(context, error426);
            return 0;
        }
        x->file_fd = fd;

        if ((fstat(fd, &st) != 0) || !S_ISREG(st.st_mode) ||
            (lseek(fd, context->rest_point, SEEK_SET) != context->rest_point))
        {
            xfer_end(context, error426);
            return 0;
        }
        break;

    default:
        if (x->type == XT_APPE)
            fd = open(x->path, O_RDWR | g_cfg.file_open_flags);
        else if (x->excl)
            fd = open(x->path, O_CREAT | O_EXCL | O_RDWR | g_cfg.file_open_flags, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        else
            fd = open(x->path, O_CREAT | O_RDWR | O_TRUNC | g_cfg.file_open_flags, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);

        if (fd == -1)
        {
            x->open_errno = errno;
            xfer_end(context, ((x->open_errno == EACCES) || (x->open_errno == EEXIST)) ? error550_r : error550);
            return 0;
        }
        x->file_fd = fd;

        if (lseek(fd, 0, SEEK_END) == (off_t)-1)
        {
            xfer_end(context, error451);
            return 0;
        }
        break;
    }

    x->started = 1;
    return 1;
}

/* returns bytes sent, 0 if it would block, -1 on error */
static ssize_t xs_send(pftp_context context, const void *buf, size_t len)
{
    xfer_ctx    *x = context->xfer;
    ssize_t     ret;

    if (x->tls != NULL)
    {
        /* after GNUTLS_E_AGAIN the call must be repeated with the same arguments */
        if (x->tls_send_len != 0)
            len = x->tls_send_len;

        ret = gnutls_record_send(x->tls, buf, len);
        if (ret >= 0)
        {
            x->tls_send_len = 0;
            return ret;
        }
        if ((ret == GNUTLS_E_AGAIN) || (ret == GNUTLS_E_INTERRUPTED))
        {
            x->tls_send_len = len;
            return 0;
        }
        return -1;
    }

    ret = send(context->data_socket, buf, len, MSG_NOSIGNAL);
    if (ret >= 0)
        return ret;
    if ((errno == EAGAIN) || (errno == EWOULDBLOCK) || (errno == EINTR))
        return 0;
    return -1;
}

/* refills the transfer buffer with file data or directory listing, 0 if the transfer was ended */
static int xs_fill(pftp_context context)
{
    xfer_ctx        *x = context->xfer;
    struct dirent   *entry;
    ssize_t         sz;
    size_t          n;

    x->dlen = 0;
    x->doff = 0;

    if (x->type == XT_RETR)
    {
        do {
            sz = read(x->file_fd, x->dbuf, x->bufsz);
        } while ((sz < 0) && (errno == EINTR));

        if (sz < 0)
        {
            xfer_end(context, error426);
            return 0;
        }
        if (sz == 0)
            x->eof = 1;
        else
            x->dlen = (size_t)sz;
        return 1;
    }

    while ((x->dlen < x->bufsz) && (x->dlen + 2*PATH_MAX <= TRANSMIT_BUFFER_SIZE))
    {
        entry = readdir(x->dir);
        if (entry == NULL)
        {
            x->eof = 1;
            break;
        }

        if (x->type == XT_MLSD)
            n = mlsd_format(x->dir, entry, (char *)x->dbuf + x->dlen, 2*PATH_MAX);
        else
            n = list_format(x->dir, entry, (char *)x->dbuf + x->dlen, 2*PATH_MAX);
        x->dlen += n;
    }
    return 1;
}

static int xs_send_done(pftp_context context)
{
    xfer_ctx *x = context->xfer;

    if (x->tls != NULL)
    {
        x->stage = XS_BYE;
        return 1;
    }

    xfer_end(context, success226);
    return 0;
}

/* RETR, LIST and MLSD */
static int xs_run_send(pftp_context context)
{
    xfer_ctx    *x = context->xfer;
    size_t      budget = FTP_XFER_BUDGET;
    ssize_t     sz;

    while (budget > 0)
    {
#if defined __linux__
        if (x->use_sendfile)
        {
            sz = sendfile(context->data_socket, x->file_fd, NULL, budget);
            if (sz > 0)
            {
                x->total += (unsigned long long)sz;
                x->t_last_ms = now_ms();
                budget -= ((size_t)sz < budget) ? (size_t)sz : budget;
                continue;
            }
            if (sz == 0)
                return xs_send_done(context);
            if (errno == EINTR)
                continue;
            if ((errno == EAGAIN) || (errno == EWOULDBLOCK))
                return xs_wait(context, EPOLLOUT, 0);

            xfer_end(context, error426);
            return 0;
        }
#endif
        if (x->doff >= x->dlen)
        {
            if (x->eof)
                return xs_send_done(context);

            if (!xs_fill(context))
                return 0;

            if (x->dlen == 0)
                continue;
        }

        sz = xs_send(context, x->dbuf + x->doff, x->dlen - x->doff);
        if (sz < 0)
        {
            xfer_end(context, error426);
            return 0;
        }
        if (sz == 0)
            return xs_wait(context, EPOLLOUT, 0);

        x->doff += (size_t)sz;
        x->total += (unsigned long long)sz;
        x->t_last_ms = now_ms();
        budget -= ((size_t)sz < budget) ? (size_t)sz : budget;
    }

    return xs_wait(context, EPOLLOUT, 0);
}

/* STOR and APPE */
static int xs_run_recv(pftp_context context)
{
    xfer_ctx    *x = context->xfer;
    size_t      budget = FTP_XFER_BUDGET;
    ssize_t     sz, wsz;
    int         alerts = 0;

    while (budget > 0)
    {
        if (x->tls != NULL)
            sz = gnutls_record_recv(x->tls, x->dbuf, x->bufsz);
        else
            sz = recv(context->data_socket, x->dbuf, x->bufsz, 0);

        if (sz > 0)
        {
            x->total += (unsigned long long)sz;
            do {
                wsz = write(x->file_fd, x->dbuf, (size_t)sz);
            } while ((wsz < 0) && (errno == EINTR));

            if (wsz != sz)
            {
                xfer_end(context, error452);
                return 0;
            }

            x->t_last_ms = now_ms();
            budget -= ((size_t)sz < budget) ? (size_t)sz : budget;
            continue;
        }

        if (sz == 0)
        {
            /* EOF, normal completion */
            if (x->tls != NULL)
                gnutls_bye(x->tls, GNUTLS_SHUT_WR);
            xfer_end(context, success226);
            return 0;
        }

        if (x->tls != NULL)
        {
            if ((sz == GNUTLS_E_AGAIN) || (sz == GNUTLS_E_INTERRUPTED))
                return xs_wait(context, EPOLLIN, 0);

            if (!gnutls_error_is_fatal((int)sz) && (++alerts < TLS_ALERT_LIMIT))
                continue;
        }
        else
        {
            if (errno == EINTR)
                continue;
            if ((errno == EAGAIN) || (errno == EWOULDBLOCK))
                return xs_wait(context, EPOLLIN, 0);
        }

        /* socket or TLS-layer error */
        xfer_end(context, error426);
        return 0;
    }

    /* more TLS data may already be decoded, epoll does not know about it */
    if ((x->tls != NULL) && (gnutls_record_check_pending(x->tls) != 0))
        mark_ready_xfer(context);

    return xs_wait(context, EPOLLIN, 0);
}

static int xs_run(pftp_context context)
{
    xfer_ctx *x = context->xfer;

    if (!x->started && !xs_open(context))
        return 0;

    if ((x->type == XT_STOR) || (x->type == XT_APPE))
        return xs_run_recv(context);

    return xs_run_send(context);
}

static int xs_bye(pftp_context context)
{
    xfer_ctx    *x = context->xfer;
    int         ret;

    ret = gnutls_bye(x->tls, GNUTLS_SHUT_WR);
    if ((ret == GNUTLS_E_AGAIN) || (ret == GNUTLS_E_INTERRUPTED))
        return xs_wait(context, EPOLLOUT, 0);

    xfer_end(context, success226);
    return 0;
}

static void xfer_step(pftp_context context)
{
    int rv = 1;

    while (rv && !context->dead && (context->xfer != NULL))
    {
        switch (context->xfer->stage)
        {
        case XS_INIT:
            rv = xs_init(context);
            break;
        case XS_ACCEPT:
            rv = xs_accept(context);
            break;
        case XS_CONNECT:
            rv = xs_connect(context);
            break;
        case XS_TLS:
            rv = xs_tls(context);
            break;
        case XS_RUN:
            rv = xs_run(context);
            break;
        case XS_BYE:
            rv = xs_bye(context);
            break;
        default:
            rv = 0;
            break;
        }
    }
}

static int auth_submit(pftp_context context, const char *userpass);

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
    char text[2*PATH_MAX];

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);

    snprintf(text, sizeof(text), "257 \"%s\" is a current directory.\r\n", context->current_dir);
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

    /* data connection parameters belong to a running transfer, do not touch them */
    if ( context->xfer != NULL )
        return sendstring(context, error550_t);

    context->data_ipv4 = 0;
    context->data_port = 0;

    /* drop passive mode listening socket left from PASV/EPSV */
    close_pasv(context);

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

ssize_t ftpLIST(pftp_context context, const char *params)
{
    struct  stat    filestats;

    if (context->access == FTP_ACCESS_NOT_LOGGED_IN)
        return sendstring(context, error530);
    if (context->xfer != NULL)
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
        xfer_start(context, XT_LIST, 0);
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

ssize_t ftpRETR(pftp_context context, const char *params)
{
    struct	stat    filestats;

    if (context->access == FTP_ACCESS_NOT_LOGGED_IN)
        return sendstring(context, error530);
    if (context->xfer != NULL)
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
        xfer_start(context, XT_RETR, 0);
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

    /* 426 of the aborted transfer goes out before the reply to ABOR */
    xfer_abort(context);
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

        if ( context->xfer != NULL )
        {
            sendstring(context, error550_t);
            break;
        }

        close_pasv(context);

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

        if (!socket_set_nonblock(data_socket))
        {
            close(data_socket);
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

        socketret = listen(data_socket, 8);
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
        context->pasv_socket = data_socket;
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

/*
 * Password verification takes a while (PBKDF2), it is done by the auth pool
 * threads. The session waits in CS_AUTH, see auth_collect() for the reply.
*/
ssize_t ftpPASS(pftp_context context, const char *userpass)
{
    if ( userpass == NULL )
        return sendstring(context, error501);

    if ( context->user_name[0] == 0 )
        return sendstring(context, error503_user);

    context->access = FTP_ACCESS_NOT_LOGGED_IN;

    if ( !auth_submit(context, userpass) )
        return sendstring(context, error451);

    context->cstate = CS_AUTH;
    return 1;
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

ssize_t ftpSTOR(pftp_context context, const char *params)
{
    struct  stat    filestats;

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( context->access < FTP_ACCESS_CREATENEW )
        return sendstring(context, error550_r);
    if ( params == NULL )
        return sendstring(context, error501);
    if (context->xfer != NULL)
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

    /* O_EXCL closes the window between the check above and the open */
    xfer_start(context, XT_STOR, context->access != FTP_ACCESS_FULL);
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

        /* permission bits only: no setuid, setgid or sticky bits, no overflow */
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

ssize_t ftpAPPE(pftp_context context, const char *params)
{
    struct	stat	filestats;

    if ( context->access == FTP_ACCESS_NOT_LOGGED_IN )
        return sendstring(context, error530);
    if ( context->access < FTP_ACCESS_FULL )
        return sendstring(context, error550_r);
    if ( params == NULL )
        return sendstring(context, error501);
    if (context->xfer != NULL)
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
        xfer_start(context, XT_APPE, 0);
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
        if ( (context->tls_session != NULL) || (context->tls_hs != NULL) )
            return sendstring(context, error503);

        /* the transfer reads the session pointer, do not replace it under its feet */
        if ( context->xfer != NULL )
            return sendstring(context, error550_t);

        context->tls_hs = ftp_tls_create(context->control_socket);
        if ( context->tls_hs == NULL )
            return sendstring(context, error500_auth);

        /* handshake starts when 234 is on the wire, see ctl_service */
        sendstring(context, success234);
        context->cstate = CS_TLS_START;
        context->last_io_ms = now_ms();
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

ssize_t ftpMLSD(pftp_context context, const char *params)
{
    struct  stat    filestats;

    if (context->access == FTP_ACCESS_NOT_LOGGED_IN)
        return sendstring(context, error530);
    if (context->xfer != NULL)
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
        xfer_start(context, XT_MLSD, 0);
        return 1;
    }

    return sendstring(context, error550);
}

/*
 * Control connection.
 * Input is collected in rbuf and executed line by line, so pipelined commands
 * work. Replies are queued in obuf by sendstring() and written by ctl_flush().
*/

/* returns bytes read, 0 on EOF, -1 if it would block, -2 on error */
static ssize_t ctl_recv(pftp_context context, void *buffer, size_t size)
{
    ssize_t l;
    int     alerts = 0;

    for (;;)
    {
        if (context->tls_session == NULL)
        {
            l = recv(context->control_socket, buffer, size, 0);
            if (l >= 0)
                return l;
            if (errno == EINTR)
                continue;
            if ((errno == EAGAIN) || (errno == EWOULDBLOCK))
                return -1;
            return -2;
        }

        l = gnutls_record_recv(context->tls_session, buffer, size);
        if (l >= 0)
            return l;
        if ((l == GNUTLS_E_AGAIN) || (l == GNUTLS_E_INTERRUPTED))
            return -1;
        if (!gnutls_error_is_fatal((int)l) && (++alerts < TLS_ALERT_LIMIT))
            continue;
        return -2;
    }
}

static void ctl_flush(pftp_context context)
{
    ssize_t ret;
    size_t  chunk;

    while (context->ooff < context->olen)
    {
        chunk = context->olen - context->ooff;

        if (context->tls_session != NULL)
        {
            /* after GNUTLS_E_AGAIN the call must be repeated with the same arguments */
            if (context->tls_send_len != 0)
                chunk = context->tls_send_len;

            ret = gnutls_record_send(context->tls_session, context->obuf + context->ooff, chunk);
            if (ret >= 0)
            {
                context->tls_send_len = 0;
                context->ooff += (size_t)ret;
                continue;
            }
            if ((ret == GNUTLS_E_AGAIN) || (ret == GNUTLS_E_INTERRUPTED))
            {
                context->tls_send_len = chunk;
                return;
            }

            context->fatal = 1;
            return;
        }

        ret = send(context->control_socket, context->obuf + context->ooff, chunk, MSG_NOSIGNAL);
        if (ret > 0)
        {
            context->ooff += (size_t)ret;
            continue;
        }
        if ((ret < 0) && (errno == EINTR))
            continue;
        if ((ret < 0) && ((errno == EAGAIN) || (errno == EWOULDBLOCK)))
            return;

        context->fatal = 1;
        return;
    }

    context->ooff = 0;
    context->olen = 0;
}

static void ctl_begin_close(pftp_context context)
{
    if (context->fatal || context->dead)
        return;

    context->cstate = CS_CLOSING;
    context->last_io_ms = now_ms();

    /* 426 of the aborted transfer goes out after the reply to QUIT */
    xfer_abort(context);
}

static void ctl_dispatch(pftp_context context, char *line)
{
    const ftproutine_entry  *found;
    char                    *cmd, *params;
    size_t                  i, cmdlen;
    ssize_t                 rv;

    i = 0;
    while ((line[i] != 0) && (isalpha((unsigned char)line[i]) == 0))
        ++i;

    cmd = &line[i];
    while ((line[i] != 0) && (line[i] != ' '))
        ++i;

    cmdlen = &line[i] - cmd;
    while (line[i] == ' ')
        ++i;

    if (line[i] == 0)
        params = NULL;
    else
        params = &line[i];

    rv = 1;
    found = ftpcmd_lookup(cmd, cmdlen);
    if (found != NULL)
        rv = found->proc(context, params);

    if (found == NULL || strcasecmp(found->name, "PASS") != 0)
        writelogentry(context, " @@ CMD: ", line);
    else
        writelogentry(context, " @@ CMD: ", "PASS ***");

    if (found == NULL)
        sendstring(context, error500);

    if ( rv <= 0 )
        ctl_begin_close(context);
}

/* executes complete lines from rbuf until the reply backlog is high or the state changes */
static void ctl_process(pftp_context context)
{
    char            line[FTP_CMD_BUFFER_SIZE];
    size_t          i;
    int             found;
    unsigned char   c;

    while (!context->dead && !context->fatal && (context->cstate == CS_NORMAL) && (context->rlen > 0))
    {
        if (context->olen - context->ooff >= FTP_OUT_HIGH_WATER)
            break;

        found = 0;
        for (i = 0; i < context->rlen; ++i)
        {
            c = (unsigned char)context->rbuf[i];
            if (c >= 0x20)
                continue;

            if (c == '\r')
            {
                /* need more data */
                if (i + 1 >= context->rlen)
                    break;
                if (context->rbuf[i + 1] == '\n')
                {
                    found = 1;
                    break;
                }
            }

            /* Reject commands containing NUL or control characters */
            context->fatal = 1;
            return;
        }

        if (!found)
        {
            if (context->rlen >= sizeof(context->rbuf))
                context->fatal = 1;
            break;
        }

        memcpy(line, context->rbuf, i);
        line[i] = 0;
        context->rlen -= i + 2;
        memmove(context->rbuf, context->rbuf + i + 2, context->rlen);
        gnutls_memset(context->rbuf + context->rlen, 0, i + 2);

        ctl_dispatch(context, line);
        gnutls_memset(line, 0, sizeof(line));

        /* plaintext after AUTH TLS is a STARTTLS injection attempt */
        if ((context->cstate == CS_TLS_START) && (context->rlen != 0))
            context->fatal = 1;
    }
}

static void ctl_read(pftp_context context)
{
    ssize_t l;
    int     iter;

    for (iter = 0; iter < 8; ++iter)
    {
        if (context->dead || context->fatal || (context->cstate != CS_NORMAL))
            return;
        if ((context->olen - context->ooff >= FTP_OUT_HIGH_WATER) ||
            (context->rlen >= sizeof(context->rbuf)))
            return;

        l = ctl_recv(context, context->rbuf + context->rlen, sizeof(context->rbuf) - context->rlen);
        if (l == -1)
            return;
        if (l <= 0)
        {
            context->fatal = 1;
            return;
        }

        context->rlen += (size_t)l;
        context->last_io_ms = now_ms();
        ctl_process(context);
        ctl_flush(context);
    }
}

static void ctl_handshake(pftp_context context)
{
    int ret;

    ret = gnutls_handshake(context->tls_hs);
    if (ret == 0)
    {
        context->tls_session = context->tls_hs;
        context->tls_hs = NULL;
        context->cstate = CS_NORMAL;
        context->hs_want_write = 0;
        context->last_io_ms = now_ms();
        return;
    }

    if (gnutls_error_is_fatal(ret))
    {
        writelogentry(context, " TLS handshake failed", "");
        context->fatal = 1;
        return;
    }

    if ((ret != GNUTLS_E_AGAIN) && (ret != GNUTLS_E_INTERRUPTED))
        mark_ready_ctl(context);

    context->hs_want_write = (gnutls_record_get_direction(context->tls_hs) != 0);
}

/* discards what the client sends after QUIT until it closes the connection */
static void ctl_linger(pftp_context context)
{
    char    junk[512];
    ssize_t l;
    int     iter;

    for (iter = 0; iter < 16; ++iter)
    {
        l = recv(context->control_socket, junk, sizeof(junk), 0);
        if (l > 0)
            continue;
        if ((l < 0) && (errno == EINTR))
            continue;
        if ((l < 0) && ((errno == EAGAIN) || (errno == EWOULDBLOCK)))
            return;

        context->fatal = 1;
        return;
    }
}

static uint32_t ctl_events(pftp_context context)
{
    uint32_t ev = 0;

    switch (context->cstate)
    {
    case CS_NORMAL:
        if ((context->olen - context->ooff < FTP_OUT_HIGH_WATER) &&
            (context->rlen < sizeof(context->rbuf)))
            ev |= EPOLLIN;
        break;

    case CS_TLS_HANDSHAKE:
        return context->hs_want_write ? EPOLLOUT : EPOLLIN;

    case CS_LINGER:
        ev |= EPOLLIN;
        break;

    default:
        break;
    }

    if (context->olen > context->ooff)
        ev |= EPOLLOUT;

    return ev;
}

/*
 * Runs everything the control connection can do without waiting: writes the
 * queued replies, executes buffered commands, advances the state and re-arms
 * epoll. Called after every event of the session. May destroy the session.
*/
static void ctl_service(pftp_context context)
{
    int         again;
    size_t      before;

    do {
        again = 0;
        if (context->dead)
            return;

        if (!context->fatal)
            ctl_flush(context);

        if (!context->fatal)
        {
            switch (context->cstate)
            {
            case CS_TLS_START:
                if (context->olen == context->ooff)
                {
                    context->cstate = CS_TLS_HANDSHAKE;
                    context->last_io_ms = now_ms();
                    ctl_handshake(context);
                }
                break;

            case CS_CLOSING:
                if ((context->olen == context->ooff) && (context->tls_send_len == 0))
                {
                    if (context->tls_session != NULL)
                        gnutls_bye(context->tls_session, GNUTLS_SHUT_WR);
                    shutdown(context->control_socket, SHUT_WR);
                    context->cstate = CS_LINGER;
                    context->last_io_ms = now_ms();
                }
                break;

            case CS_NORMAL:
                if (context->rlen > 0)
                {
                    before = context->rlen;
                    ctl_process(context);
                    if (context->rlen != before)
                        again = 1;
                }
                break;

            default:
                break;
            }
        }

        if (context->fatal)
        {
            session_destroy(context);
            return;
        }
    } while (again);

    /* data decoded by TLS but not read yet is invisible to epoll */
    if ((context->cstate == CS_NORMAL) && (context->tls_session != NULL) &&
        (context->olen - context->ooff < FTP_OUT_HIGH_WATER) &&
        (context->rlen < sizeof(context->rbuf)) &&
        (gnutls_record_check_pending(context->tls_session) != 0))
    {
        mark_ready_ctl(context);
    }

    if (!ev_sync(&context->ev_ctl, context->control_socket, ctl_events(context)))
        session_destroy(context);
}

static void ctl_event(pftp_context context)
{
    if (context->dead)
        return;

    switch (context->cstate)
    {
    case CS_TLS_HANDSHAKE:
        ctl_handshake(context);
        break;
    case CS_LINGER:
        ctl_linger(context);
        break;
    case CS_NORMAL:
        ctl_read(context);
        break;
    default:
        break;
    }

    ctl_service(context);
}

/*
 * Authentication pool.
 * PBKDF2 verification costs tens of milliseconds, so it runs on helper threads
 * and the session waits in CS_AUTH. Results come back through a pipe watched
 * by epoll. The pointer and session id are validated against the live session
 * list, the client may have gone away meanwhile.
*/
#define AUTH_FAILED     0
#define AUTH_OK         1
#define AUTH_DISABLED   2
#define AUTH_BADROOT    3

typedef struct auth_job {
    struct auth_job *next;
    pftp_context    ctx;
    unsigned int    session_id;
    int             status;
    int             access;
    char            user[PATH_MAX];
    char            pass[PATH_MAX];
    char            root[PATH_MAX];
} auth_job;

static pthread_mutex_t  g_auth_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t   g_auth_cond = PTHREAD_COND_INITIALIZER;
static auth_job         *g_auth_head = NULL;
static auth_job         *g_auth_tail = NULL;
static auth_job         *g_auth_done = NULL;
static int              g_auth_pipe[2] = {-1, -1};

static void auth_run(auth_job *job)
{
    char    temptext[PATH_MAX], cfgbuf[PATH_MAX], passbuf[PATH_MAX];
    int     verified = 0;

    job->status = AUTH_FAILED;
    memset(temptext, 0, sizeof(temptext));
    memset(cfgbuf, 0, sizeof(cfgbuf));
    memset(passbuf, 0, sizeof(passbuf));

    if (config_parse(g_cfg.config_file, job->user, "hashpswd", temptext, sizeof(temptext)))
    {
        if (password_verify_hash_record(temptext, job->pass))
            verified = 1;
    }
    else
    {
        if (!config_parse(g_cfg.config_file, job->user, "pswd", temptext, sizeof(temptext)))
            return;

        /* fixed size zero padded buffers: constant time compare, no length leak */
        snprintf(cfgbuf, sizeof(cfgbuf), "%s", temptext);
        snprintf(passbuf, sizeof(passbuf), "%s", job->pass);
        if ((strcmp(cfgbuf, "*") == 0) || (gnutls_memcmp(cfgbuf, passbuf, sizeof(cfgbuf)) == 0))
            verified = 1;
    }

    gnutls_memset(temptext, 0, sizeof(temptext));
    gnutls_memset(cfgbuf, 0, sizeof(cfgbuf));
    gnutls_memset(passbuf, 0, sizeof(passbuf));

    if (!verified)
        return;

    if (!config_parse(g_cfg.config_file, job->user, "root", job->root, sizeof(job->root)) ||
        (job->root[0] == 0))
    {
        job->status = AUTH_BADROOT;
        return;
    }

    config_parse(g_cfg.config_file, job->user, "accs", temptext, sizeof(temptext));

    job->status = AUTH_OK;
    if ( strcasecmp(temptext, "admin") == 0 )
        job->access = FTP_ACCESS_FULL;
    else if ( strcasecmp(temptext, "upload") == 0 )
        job->access = FTP_ACCESS_CREATENEW;
    else if ( strcasecmp(temptext, "readonly") == 0 )
        job->access = FTP_ACCESS_READONLY;
    else
        job->status = AUTH_DISABLED;
}

static void *auth_thread(void *arg)
{
    auth_job                *job;
    __attribute__((__unused__)) ssize_t un;

    (void)arg;
    for (;;)
    {
        pthread_mutex_lock(&g_auth_lock);
        while (g_auth_head == NULL)
            pthread_cond_wait(&g_auth_cond, &g_auth_lock);
        job = g_auth_head;
        g_auth_head = job->next;
        if (g_auth_head == NULL)
            g_auth_tail = NULL;
        pthread_mutex_unlock(&g_auth_lock);

        job->next = NULL;
        auth_run(job);

        pthread_mutex_lock(&g_auth_lock);
        job->next = g_auth_done;
        g_auth_done = job;
        pthread_mutex_unlock(&g_auth_lock);

        /* non blocking: a full pipe means the reactor is already going to wake up */
        un = write(g_auth_pipe[1], "x", 1);
    }

    return NULL;
}

static int auth_submit(pftp_context context, const char *userpass)
{
    auth_job *job;

    if (g_auth_pipe[1] == -1)
        return 0;

    job = x_malloc(sizeof(auth_job));
    job->ctx = context;
    job->session_id = context->session_id;
    snprintf(job->user, sizeof(job->user), "%s", context->user_name);
    snprintf(job->pass, sizeof(job->pass), "%s", userpass);

    pthread_mutex_lock(&g_auth_lock);
    if (g_auth_tail != NULL)
        g_auth_tail->next = job;
    else
        g_auth_head = job;
    g_auth_tail = job;
    pthread_cond_signal(&g_auth_cond);
    pthread_mutex_unlock(&g_auth_lock);
    return 1;
}

static int auth_pool_start(void)
{
    pthread_t   th;
    int         c;

    if (pipe(g_auth_pipe) != 0)
    {
        g_auth_pipe[0] = g_auth_pipe[1] = -1;
        return 0;
    }

    for (c = 0; c < 2; ++c)
    {
        if (!socket_set_nonblock(g_auth_pipe[c]))
            return 0;
    }

    for (c = 0; c < FTP_AUTH_THREADS; ++c)
    {
        if (pthread_create(&th, NULL, auth_thread, NULL) != 0)
            return 0;
        pthread_detach(th);
    }

    memset(&g_ev_wake, 0, sizeof(g_ev_wake));
    g_ev_wake.type = EV_WAKE;
    g_ev_wake.fd = -1;
    return ev_sync(&g_ev_wake, g_auth_pipe[0], EPOLLIN);
}

static void auth_apply(pftp_context context, auth_job *job)
{
    context->cstate = CS_NORMAL;
    context->last_io_ms = now_ms();

    switch (job->status)
    {
    case AUTH_OK:
        context->access = job->access;
        memset(context->root_dir, 0, sizeof(context->root_dir));
        snprintf(context->root_dir, sizeof(context->root_dir), "%s", job->root);

        /* nothing of a previous login may survive */
        memset(context->current_dir, 0, sizeof(context->current_dir));
        context->current_dir[0] = '/';
        memset(context->rn_from, 0, sizeof(context->rn_from));
        context->rest_point = 0;
        context->login_failures = 0;

        writelogentry(context, " PASS: successful logon", "");
        sendstring(context, success230);
        break;

    case AUTH_BADROOT:
        writelogentry(context, " PASS: account root directory is invalid", "");
        sendstring(context, error530_b);
        break;

    case AUTH_DISABLED:
        sendstring(context, error530_b);
        break;

    default:
        /* the reply is delayed to slow down password guessing */
        if (++context->login_failures >= FTP_LOGIN_MAX_FAILURES)
        {
            writelogentry(context, " PASS: too many failed logons", "");
            sendstring(context, error421_auth);
            ctl_begin_close(context);
        }
        else
        {
            context->cstate = CS_AUTH_DELAY;
            context->delay_until_ms = now_ms() + FTP_LOGIN_FAIL_DELAY_MS;
        }
        break;
    }
}

static void auth_collect(void)
{
    char            junk[64];
    auth_job        *list, *job;
    pftp_context    ctx;

    while (read(g_auth_pipe[0], junk, sizeof(junk)) > 0)
        ;

    pthread_mutex_lock(&g_auth_lock);
    list = g_auth_done;
    g_auth_done = NULL;
    pthread_mutex_unlock(&g_auth_lock);

    while (list != NULL)
    {
        job = list;
        list = job->next;

        for (ctx = g_sessions; ctx != NULL; ctx = ctx->next)
        {
            if ((ctx == job->ctx) && (ctx->session_id == job->session_id))
                break;
        }

        if ((ctx != NULL) && !ctx->dead && (ctx->cstate == CS_AUTH))
        {
            auth_apply(ctx, job);
            ctl_service(ctx);
        }

        gnutls_memset(job, 0, sizeof(auth_job));
        free(job);
    }
}

/*
 * Sessions.
 * ftp_context lives on the heap. A destroyed session is only unlinked and
 * parked in g_dead, memory is released after the current epoll batch so stale
 * events of the same batch never touch freed memory.
*/
static void session_destroy(pftp_context context)
{
    char    text[512];

    if (context->dead)
        return;

    if (context->xfer != NULL)
        xfer_end(context, NULL);

    context->dead = 1;
    ev_remove(&context->ev_ctl);
    ev_remove(&context->ev_data);
    close_pasv(context);

    snprintf(text, sizeof(text),
        " User disconnected. \n==== Session %u statistics ====\n"
        "Rx: %zd bytes (%f MBytes) total received by server in %zd files,\n"
        "Tx: %zd bytes (%f MBytes) total sent to the client in %zd files.\n",
        context->session_id,
        context->stats.data_rx, context->stats.data_rx / 1048576.0f, context->stats.files_rx,
        context->stats.data_tx, context->stats.data_tx / 1048576.0f, context->stats.files_tx);
    writelogentry(context, text, "");

    if (context->tls_session != NULL)
    {
        gnutls_bye(context->tls_session, GNUTLS_SHUT_WR);
        gnutls_deinit(context->tls_session);
        context->tls_session = NULL;
    }
    if (context->tls_hs != NULL)
    {
        gnutls_deinit(context->tls_hs);
        context->tls_hs = NULL;
    }

    close(context->control_socket);
    __sync_add_and_fetch(&g_client_sockets_closed, 1);
    --g_threads;
    snprintf(text, sizeof(text), "<- Session exit. Session counter g_threads=%" PRIu64, g_threads);
    writelogentry(context, text, "");

    if (context->prev != NULL)
        context->prev->next = context->next;
    else
        g_sessions = context->next;
    if (context->next != NULL)
        context->next->prev = context->prev;

    context->prev = NULL;
    context->next = g_dead;
    g_dead = context;
}

static void free_dead(void)
{
    pftp_context ctx;

    while (g_dead != NULL)
    {
        ctx = g_dead;
        g_dead = ctx->next;
        gnutls_memset(ctx, 0, sizeof(ftp_context));
        free(ctx);
    }
}

static void session_create(SOCKET s)
{
    pftp_context        ctx;
    struct sockaddr_in  laddr;
    socklen_t           asz;
    char                text[256];
    int                 opt = 1;

    ctx = x_malloc(sizeof(ftp_context));
    ctx->control_socket = s;
    ctx->data_socket = INVALID_SOCKET;
    ctx->pasv_socket = INVALID_SOCKET;
    ctx->ev_ctl.type = EV_CONTROL;
    ctx->ev_ctl.ctx = ctx;
    ctx->ev_ctl.fd = -1;
    ctx->ev_data.type = EV_DATA;
    ctx->ev_data.ctx = ctx;
    ctx->ev_data.fd = -1;
    ctx->ev_pasv.type = EV_PASV;
    ctx->ev_pasv.ctx = ctx;
    ctx->ev_pasv.fd = -1;
    ctx->access = FTP_ACCESS_NOT_LOGGED_IN;
    ctx->session_id = ++g_newid;
    ctx->mode = MODE_NORMAL;
    ctx->current_dir[0] = '/';
    ctx->last_io_ms = now_ms();

    memset(&laddr, 0, sizeof(laddr));
    asz = sizeof(laddr);
    if (getsockname(s, (struct sockaddr *)&laddr, &asz) != 0)
    {
        free(ctx);
        close(s);
        --g_threads;
        __sync_add_and_fetch(&g_client_sockets_closed, 1);
        return;
    }
    ctx->server_ipv4 = laddr.sin_addr.s_addr;

    memset(&laddr, 0, sizeof(laddr));
    asz = sizeof(laddr);
    if (getpeername(s, (struct sockaddr *)&laddr, &asz) != 0)
    {
        free(ctx);
        close(s);
        --g_threads;
        __sync_add_and_fetch(&g_client_sockets_closed, 1);
        return;
    }
    ctx->client_ipv4 = laddr.sin_addr.s_addr;

    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

    ctx->next = g_sessions;
    if (g_sessions != NULL)
        g_sessions->prev = ctx;
    g_sessions = ctx;

    snprintf(text, sizeof(text), "<- New session. Session counter g_threads=%" PRIu64, g_threads);
    writelogentry(ctx, text, "");

    sendstring(ctx, success220);

    snprintf(text, sizeof(text), "<- New user IP=%u.%u.%u.%u:%u",
            laddr.sin_addr.s_addr & 0xff,
            (laddr.sin_addr.s_addr >> 8 ) & 0xff,
            (laddr.sin_addr.s_addr >> 16 ) & 0xff,
            (laddr.sin_addr.s_addr >> 24 ) & 0xff,
            ntohs(laddr.sin_port)
    );
    writelogentry(ctx, text, "");

    ctl_service(ctx);
}

static void check_timeouts(void)
{
    pftp_context    ctx, next;
    int64_t         now = now_ms(), limit;

    for (ctx = g_sessions; ctx != NULL; ctx = next)
    {
        next = ctx->next;

        if (ctx->xfer != NULL)
        {
            limit = (ctx->xfer->stage <= XS_CONNECT) ? FTP_DATA_CONNECT_TIMEOUT : FTP_DATA_STALL_TIMEOUT;
            if (now - ctx->xfer->t_last_ms > limit * 1000)
            {
                writelogentry(ctx, " data connection timeout", "");
                xfer_end(ctx, (ctx->xfer->stage <= XS_CONNECT) ? error451 : error426);
                ctl_service(ctx);
                continue;
            }
        }

        switch (ctx->cstate)
        {
        case CS_NORMAL:
            if (ctx->xfer != NULL)
                break;

            limit = (ctx->access == FTP_ACCESS_NOT_LOGGED_IN) ? FTP_LOGIN_TIMEOUT : (int64_t)g_cfg.idle_timeout;
            if ((limit != 0) && (now - ctx->last_io_ms > limit * 1000))
            {
                writelogentry(ctx, " idle timeout", "");
                sendstring(ctx, error421_idle);
                ctl_begin_close(ctx);
                ctl_service(ctx);
            }
            break;

        case CS_AUTH_DELAY:
            if (now >= ctx->delay_until_ms)
            {
                ctx->cstate = CS_NORMAL;
                ctx->last_io_ms = now;
                sendstring(ctx, error530_r);
                ctl_service(ctx);
            }
            break;

        case CS_TLS_START:
        case CS_TLS_HANDSHAKE:
            if (now - ctx->last_io_ms > FTP_TLS_TIMEOUT * 1000)
            {
                writelogentry(ctx, " TLS handshake timeout", "");
                session_destroy(ctx);
            }
            break;

        case CS_CLOSING:
        case CS_LINGER:
            if (now - ctx->last_io_ms > FTP_CLOSE_TIMEOUT * 1000)
                session_destroy(ctx);
            break;

        default:
            break;
        }
    }
}

static void run_ready(void)
{
    pftp_context ctx, next;

    g_ready = 0;
    for (ctx = g_sessions; ctx != NULL; ctx = next)
    {
        next = ctx->next;

        if (ctx->ready_xfer)
        {
            ctx->ready_xfer = 0;
            xfer_step(ctx);
            ctl_service(ctx);
        }

        if (!ctx->dead && ctx->ready_ctl)
        {
            ctx->ready_ctl = 0;
            ctl_event(ctx);
        }
    }
}

static void socket_set_keepalive(int s) {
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

static uint64_t sessions_from_ip(in_addr_t ip)
{
    pftp_context    ctx;
    uint64_t        count = 0;

    for (ctx = g_sessions; ctx != NULL; ctx = ctx->next)
    {
        if (ctx->client_ipv4 == ip)
            ++count;
    }
    return count;
}

static void listener_accept(SOCKET ftpsocket)
{
    struct sockaddr_in  laddr;
    socklen_t           asz;
    SOCKET              client_socket;
    int                 burst;
    char                text[512];

    for (burst = 0; burst < FTP_ACCEPT_BURST; ++burst)
    {
        memset(&laddr, 0, sizeof(laddr));
        asz = sizeof(laddr);
        client_socket = accept(ftpsocket, (struct sockaddr *)&laddr, &asz);
        if (client_socket == INVALID_SOCKET)
        {
            if ((errno == EINTR) || (errno == ECONNABORTED))
                continue;

            /* out of descriptors: reject using the reserved one, otherwise the listener would spin */
            if (((errno == EMFILE) || (errno == ENFILE)) && (g_spare_fd != -1))
            {
                close(g_spare_fd);
                client_socket = accept(ftpsocket, NULL, NULL);
                if (client_socket != INVALID_SOCKET)
                {
                    sendstring_plaintext(client_socket, error451);
                    close(client_socket);
                }
                g_spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            }
            break;
        }

        __sync_add_and_fetch(&g_client_sockets_created, 1);

        if (!socket_set_nonblock(client_socket))
        {
            close(client_socket);
            __sync_add_and_fetch(&g_client_sockets_closed, 1);
            continue;
        }

        if ((g_cfg.max_users_per_ip != 0) &&
            (sessions_from_ip(laddr.sin_addr.s_addr) >= g_cfg.max_users_per_ip))
        {
            sendstring_plaintext(client_socket, error451_ip);
            close(client_socket);
            __sync_add_and_fetch(&g_client_sockets_closed, 1);
        }
        else if (reserve_client_slot())
        {
            if (g_cfg.enable_keepalive != 0)
                socket_set_keepalive(client_socket);

            session_create(client_socket);
        }
        else
        {
            sendstring_plaintext(client_socket, error451_max);
            close(client_socket);
            __sync_add_and_fetch(&g_client_sockets_closed, 1);
        }

        snprintf(text, sizeof(text),
                 "MAIN LOOP stats: g_threads=%" PRIu64
                 ", g_cfg.max_users=%" PRIu64
                 ", g_client_sockets_created=%llu"
                 ", g_client_sockets_closed=%llu\r\n",
                 g_threads,
                 g_cfg.max_users,
                 __sync_fetch_and_add(&g_client_sockets_created, 0),
                 __sync_fetch_and_add(&g_client_sockets_closed, 0));

        writelogentry(NULL, text, "");
    }
}

void *ftpmain(void *p)
{
    struct  sockaddr_in laddr;
    struct  epoll_event evs[FTP_EPOLL_EVENTS];
    ev_handle           *h;

    int     ftpsocket = INVALID_SOCKET,
            socketret,
            rv,
            n,
            i;

    int64_t         next_tick, now;

    /* sendfile() has no MSG_NOSIGNAL */
    signal(SIGPIPE, SIG_IGN);

    g_epfd = epoll_create1(EPOLL_CLOEXEC);
    if ( g_epfd == -1 )
    {
        printf("\r\n epoll create error\r\n");
        return 0;
    }

    g_spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);

    if ( !auth_pool_start() )
    {
        printf("\r\n Failed to start authentication threads\r\n");
        close(g_epfd);
        return 0;
    }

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
    if ((socketret != 0) || !socket_set_nonblock(ftpsocket))
    {
        printf("\r\n Failed to start server. Can not listen\r\n\r\n");
        close(ftpsocket);
        return 0;
    }

    memset(&g_ev_listen, 0, sizeof(g_ev_listen));
    g_ev_listen.type = EV_LISTEN;
    g_ev_listen.fd = -1;
    if ( !ev_sync(&g_ev_listen, ftpsocket, EPOLLIN) )
    {
        printf("\r\n epoll registration error\r\n");
        close(ftpsocket);
        return 0;
    }

    next_tick = now_ms() + FTP_TICK_MS;
    for (;;)
    {
        n = epoll_wait(g_epfd, evs, FTP_EPOLL_EVENTS, g_ready ? 0 : FTP_TICK_MS);
        if ( n < 0 )
        {
            if ( errno != EINTR )
            {
                printf("\r\n epoll wait error\r\n");
                break;
            }
            n = 0;
        }

        for (i = 0; i < n; ++i)
        {
            h = (ev_handle *)evs[i].data.ptr;

            switch (h->type)
            {
            case EV_LISTEN:
                listener_accept(ftpsocket);
                break;

            case EV_WAKE:
                auth_collect();
                break;

            case EV_CONTROL:
                ctl_event(h->ctx);
                break;

            case EV_DATA:
            case EV_PASV:
                if ( !h->ctx->dead && (h->ctx->xfer != NULL) )
                {
                    xfer_step(h->ctx);
                    ctl_service(h->ctx);
                }
                break;

            default:
                break;
            }
        }

        if ( g_ready )
            run_ready();

        free_dead();

        now = now_ms();
        if ( now >= next_tick )
        {
            check_timeouts();
            free_dead();
            next_tick = now + FTP_TICK_MS;
        }
    }

    close(ftpsocket);

    return p;
}
