/*
 * ftpserv.h
 *
 *  Created on: Aug 20, 2016
 *
 *  Modified on: Nov 13, 2026
 *
 *      Author: lightftp
 */

#ifndef FTPSERV_H_
#define FTPSERV_H_ 1

#if !defined _GNU_SOURCE
#define _GNU_SOURCE
#endif

#if !defined _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif

#if !defined _LARGEFILE64_SOURCE
#define _LARGEFILE64_SOURCE
#endif

#include <errno.h>
#include <time.h>
#include <poll.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <termios.h>
#include <ctype.h>
#include <fcntl.h>
#include <dirent.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <gnutls/gnutls.h>

#if defined __CYGWIN__
#ifndef TCP_KEEPALIVE
#define TCP_KEEPALIVE       	 3
#endif
#ifndef TCP_KEEPCNT
#define TCP_KEEPCNT              16
#endif
#ifndef TCP_KEEPIDLE
#define TCP_KEEPIDLE             TCP_KEEPALIVE
#endif
#ifndef TCP_KEEPINTVL
#define TCP_KEEPINTVL            17
#endif
#endif

typedef struct {
    char*           config_file;
    uint64_t        max_users;
    uint64_t        max_users_per_ip;
    uint64_t        idle_timeout;
    uint64_t        enable_keepalive;
    int             file_open_flags;
    in_port_t       port;
    in_port_t       pasv_port_base;
    in_port_t       pasv_port_max;
    in_addr_t       bind_to_interface;
    in_addr_t       external_interface;
    in_addr_t       local_ip_mask;
} ftp_config, *pftp_config;

#define FTP_VERSION          "2.4.1"
#define CONFIG_FILE_NAME     "fftp.conf"
#define CONFIG_SECTION_NAME  "ftpconfig"
#define DEFAULT_FTP_PORT     21
#define INVALID_SOCKET       -1
#define SOCKET               int
#define MODE_NORMAL          0
#define MODE_PASSIVE         1
#define MSG_MAXLEN           128

/*
 * NOT_LOGGED_IN = "banned" in config. Not logged in or banned.
 * READONLY = "readonly" in config. Browse and download.
 * CREATENEW = "upload" in config. Creating new directories, store new files. Append, rename and delete disabled.
 * FULL = "admin" in config. All access features enabled.
 */

#define FTP_ACCESS_NOT_LOGGED_IN    0
#define FTP_ACCESS_READONLY         1
#define FTP_ACCESS_CREATENEW        2
#define FTP_ACCESS_FULL             3

#define TRANSMIT_BUFFER_SIZE    65536

/* epoll event loop tunables */
#define FTP_EPOLL_EVENTS            256
#define FTP_TICK_MS                 500
#define FTP_CMD_BUFFER_SIZE         PATH_MAX
#define FTP_OUT_BUFFER_SIZE         16384
#define FTP_OUT_HIGH_WATER          8192
#define FTP_XFER_BUDGET             (1024 * 1024)
#define FTP_ACCEPT_BURST            64
#define FTP_AUTH_THREADS            2

#define FTP_DEFAULT_IDLE_TIMEOUT    300
#define FTP_LOGIN_TIMEOUT           120
#define FTP_TLS_TIMEOUT             40
#define FTP_CLOSE_TIMEOUT           5
#define FTP_DATA_CONNECT_TIMEOUT    60
#define FTP_DATA_STALL_TIMEOUT      120
#define FTP_LOGIN_FAIL_DELAY_MS     1000
#define FTP_LOGIN_MAX_FAILURES      5

typedef struct {
    uint64_t    data_rx;
    uint64_t    data_tx;
    uint64_t    files_rx;
    uint64_t    files_tx;
} session_stats, *psession_stats;

struct ftp_context;
struct xfer_ctx;

#define EV_LISTEN   1
#define EV_WAKE     2
#define EV_CONTROL  3
#define EV_DATA     4
#define EV_PASV     5

/* epoll registration of one file descriptor; epoll_event.data.ptr points here */
typedef struct {
    int                 type;
    struct ftp_context  *ctx;
    int                 fd;
    uint32_t            events;
    int                 registered;
} ev_handle;

/* control connection state, see ctl_pump() */
#define CS_NORMAL           0
#define CS_TLS_START        1
#define CS_TLS_HANDSHAKE    2
#define CS_AUTH             3
#define CS_AUTH_DELAY       4
#define CS_CLOSING          5
#define CS_LINGER           6

typedef struct ftp_context {
    struct ftp_context  *next;
    struct ftp_context  *prev;
    ev_handle           ev_ctl;
    ev_handle           ev_data;
    ev_handle           ev_pasv;
    int                 dead;
    int                 fatal;
    int                 cstate;
    int                 ready_ctl;
    int                 ready_xfer;
    int                 hs_want_write;
    int64_t             last_io_ms;
    int64_t             delay_until_ms;
    unsigned int        login_failures;
    SOCKET              control_socket;
    SOCKET              data_socket;
    SOCKET              pasv_socket;
    size_t              rlen;
    size_t              olen;
    size_t              ooff;
    size_t              tls_send_len;
    struct xfer_ctx     *xfer;
    in_addr_t           server_ipv4;
    in_addr_t           client_ipv4;
    in_addr_t           data_ipv4;
    in_port_t           data_port;
    int                 mode;
    int                 access;
    unsigned int        session_id;
    int                 data_protection_level;
    off_t               rest_point;
    uint64_t            block_size; // reserved for future use
    gnutls_session_t    tls_session;
    gnutls_session_t    tls_hs;
    session_stats       stats;
    char                rbuf[FTP_CMD_BUFFER_SIZE];
    char                obuf[FTP_OUT_BUFFER_SIZE];
    char                current_dir[PATH_MAX];
    char                user_name[PATH_MAX];
    char                root_dir[PATH_MAX];
    char                rn_from[PATH_MAX];
    char                file_name[2*PATH_MAX];
} ftp_context, *pftp_context;

#define XT_NONE     0
#define XT_LIST     1
#define XT_MLSD     2
#define XT_RETR     3
#define XT_STOR     4
#define XT_APPE     5

typedef ssize_t (*ftproutine) (pftp_context context, const char* params);

typedef struct {
    const char* name;
    ftproutine  proc;
} ftproutine_entry, *pftproutine_entry;

extern ftp_config   g_cfg;
extern int          g_log;
extern void*        ftpmain(void* p);
extern char         GOODBYE_MSG[MSG_MAXLEN];

extern gnutls_certificate_credentials_t     x509_cred;
extern gnutls_priority_t                    priority_cache;
extern gnutls_datum_t                       session_keys_storage;
extern int                                  g_tls_available;

#define FTP_COMMAND(cmdname)    ssize_t cmdname(pftp_context context, const char* params)
extern const char               shortmonths[12][4];

FTP_COMMAND(ftpUSER);
FTP_COMMAND(ftpQUIT);
FTP_COMMAND(ftpNOOP);
FTP_COMMAND(ftpPWD);
FTP_COMMAND(ftpTYPE);
FTP_COMMAND(ftpPORT);
FTP_COMMAND(ftpLIST);
FTP_COMMAND(ftpAPPE);
FTP_COMMAND(ftpCDUP);
FTP_COMMAND(ftpCWD);
FTP_COMMAND(ftpRETR);
FTP_COMMAND(ftpABOR);
FTP_COMMAND(ftpDELE);
FTP_COMMAND(ftpPASV);
FTP_COMMAND(ftpPASS);
FTP_COMMAND(ftpREST);
FTP_COMMAND(ftpSIZE);
FTP_COMMAND(ftpMKD);
FTP_COMMAND(ftpRMD);
FTP_COMMAND(ftpSTOR);
FTP_COMMAND(ftpSYST);
FTP_COMMAND(ftpFEAT);
FTP_COMMAND(ftpRNFR);
FTP_COMMAND(ftpRNTO);
FTP_COMMAND(ftpOPTS);
FTP_COMMAND(ftpMLSD);
FTP_COMMAND(ftpAUTH);
FTP_COMMAND(ftpPBSZ);
FTP_COMMAND(ftpPROT);
FTP_COMMAND(ftpEPSV);
FTP_COMMAND(ftpHELP);
FTP_COMMAND(ftpSITE);
FTP_COMMAND(ftpMODE);
FTP_COMMAND(ftpSTRU);

#define success200     "200 Command okay.\r\n"
#define success200_1   "200 Type set to A.\r\n"
#define success200_2   "200 Type set to I.\r\n"

extern const char success211[];
extern const char success211_no_tls[];
extern const char success214[];

#define success215     "215 UNIX Type: L8\r\n"
#define success220     "220 LightFTP server ready\r\n"
#define success221     "221 Goodbye!\r\n"
#define success226     "226 Transfer complete. Closing data connection.\r\n"
#define success230     "230 User logged in, proceed.\r\n"
#define success234     "234 AUTH command OK. Initialize TLS connection.\r\n"
#define success250     "250 Requested file action okay, completed.\r\n"
#define success257     "257 Directory created.\r\n"
#define error425       "425 Can not open data connection.\r\n"
#define error426       "426 Connection closed; transfer aborted.\r\n"
#define error450       "450 Requested file action not taken.\r\n"
#define error451       "451 Requested action aborted. Local error in processing.\r\n"
#define error452       "452 Requested action not taken. Insufficient storage space in system.\r\n"
#define error500       "500 Syntax error, command unrecognized.\r\n"
#define error500_auth  "500 AUTH unsuccessful.\r\n"
#define error501       "501 Syntax error in parameters or arguments.\r\n"
#define error502       "502 Command not implemented.\r\n"
#define error503       "503 Invalid sequence of commands (AUTH TLS required prior to authentication).\r\n"
#define error503_user  "503 Login with USER first.\r\n"
#define error421_idle  "421 Timeout. Closing control connection.\r\n"
#define error421_auth  "421 Too many failed login attempts.\r\n"
#define error504       "504 Command not implemented for that parameter.\r\n"
#define error530       "530 Please login with USER and PASS.\r\n"
#define error530_b     "530 This account is disabled.\r\n"
#define error530_r     "530 Invalid user name or password.\r\n"
#define error550       "550 File or directory unavailable.\r\n"
#define error550_r     "550 Permission denied.\r\n"
#define error550_a     "550 Data channel was closed by ABOR command from client.\r\n"
#define error550_t     "550 Another action is in progress, use ABOR command first.\r\n"
#define error550_m     "550 Insufficient resources.\r\n"
#define interm125      "125 Data connection already open; Transfer starting.\r\n"
#define interm150      "150 File status okay; about to open data connection.\r\n"
#define interm350_ren  "350 File exists. Ready to rename.\r\n"

#define error451_max   "451 MAXIMUM ALLOWED USERS CONNECTED.\r\n"
#define error451_ip    "451 TOO MANY CONNECTIONS FROM YOUR ADDRESS.\r\n"

#endif /* FTPSERV_H_ */
