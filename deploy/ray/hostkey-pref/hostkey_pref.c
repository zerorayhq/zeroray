/*
 * Host key algorithm preference for guacd's SSH connections
 * (ADR-0050 decision 11, FR-ACC-03, issue #71).
 *
 * guacd 1.6.0 sets no LIBSSH2_METHOD_HOSTKEY preference, so libssh2
 * negotiates its own order (ECDSA before Ed25519 before RSA). guacd then
 * compares the negotiated key with its `host-key` parameter, which the ray
 * sets to the pinned key or to the key it learned on first use. A correct
 * pin of another type than the one libssh2 prefers (for example an
 * ssh-ed25519 pin on an OpenSSH host that also has an ECDSA key) would
 * therefore fail every session.
 *
 * This library is preloaded into guacd only (deploy/ray/entrypoint.sh). It
 * leaves guacd and libssh2 unmodified and wraps two calls that cross a
 * shared library boundary:
 *
 *   - guac_user_parse_args_string (libguac): when the SSH plugin reads its
 *     `host-key` argument, the key type of that known_hosts line is kept.
 *     guacd runs every connection in a process of its own, so the value
 *     belongs to the one connection of this process.
 *   - libssh2_session_handshake (libssh2): before the key exchange, the host
 *     key algorithms are limited to those that prove possession of a key of
 *     the kept type.
 *
 * It can only narrow the negotiation, never widen what guacd accepts: guacd
 * still compares the presented key with `host-key` and refuses any other
 * key. Without a `host-key` argument, with a type it does not know, or when
 * libssh2 refuses the preference, nothing changes.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stddef.h>
#include <string.h>

#include <guacamole/user.h>
#include <libssh2.h>

/* The libssh2 that guacd's SSH plugin links (/opt/guacamole/lib). */
#define LIBSSH2_SONAME "libssh2.so.1"

/* The `host-key` argument of the SSH plugin (src/protocols/ssh/settings.c). */
static const char host_key_arg[] = "host-key";

/*
 * Host key algorithms per key type of ADR-0050 decision 8, as libssh2 1.11
 * names them. An RSA key proves possession with any of its three signature
 * algorithms; the ray's own key exchange uses the same lists
 * (internal/ray/agent/hostkey.go, hostKeyAlgorithms).
 */
static const struct {
    const char* key_type;
    const char* algorithms;
} preferences[] = {
    { "ssh-ed25519", "ssh-ed25519" },
    { "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256" },
    { "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384" },
    { "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521" },
    { "ssh-rsa", "rsa-sha2-512,rsa-sha2-256,ssh-rsa" },
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static const char* kept_algorithms = NULL;

/*
 * The algorithms for a known_hosts line `<host> <key type> <base64>`, or
 * NULL for a line of another form or of an unknown key type.
 */
static const char* algorithms_for_line(const char* line) {
    const char* p = line;
    while (*p == ' ' || *p == '\t')
        p++;
    /* A marker such as @cert-authority is never set by the ray. */
    if (*p == '@' || *p == '\0')
        return NULL;
    while (*p != '\0' && *p != ' ' && *p != '\t')
        p++;
    while (*p == ' ' || *p == '\t')
        p++;
    size_t n = strcspn(p, " \t\r\n");
    for (size_t i = 0; i < sizeof(preferences) / sizeof(preferences[0]); i++) {
        if (strlen(preferences[i].key_type) == n
                && strncmp(p, preferences[i].key_type, n) == 0)
            return preferences[i].algorithms;
    }
    return NULL;
}

char* guac_user_parse_args_string(guac_user* user, const char** arg_names,
        const char** argv, int index, const char* default_value) {
    static char* (*next)(guac_user*, const char**, const char**, int,
            const char*) = NULL;
    if (next == NULL)
        *(void**) (&next) = dlsym(RTLD_NEXT, "guac_user_parse_args_string");
    if (next == NULL)
        return NULL;
    char* value = next(user, arg_names, argv, index, default_value);
    if (index >= 0 && arg_names != NULL && arg_names[index] != NULL
            && strcmp(arg_names[index], host_key_arg) == 0) {
        pthread_mutex_lock(&lock);
        kept_algorithms = value != NULL ? algorithms_for_line(value) : NULL;
        pthread_mutex_unlock(&lock);
    }
    return value;
}

/*
 * A symbol of the real libssh2. guacd loads the SSH plugin, and with it
 * libssh2, with dlopen and without RTLD_GLOBAL, so musl's RTLD_NEXT does not
 * see libssh2; it is looked up in the already loaded library instead.
 */
static void* libssh2_symbol(const char* name) {
    void* handle = dlopen(LIBSSH2_SONAME, RTLD_LAZY | RTLD_NOLOAD);
    void* sym = handle != NULL ? dlsym(handle, name) : NULL;
    if (handle != NULL)
        dlclose(handle);
    return sym != NULL ? sym : dlsym(RTLD_NEXT, name);
}

int libssh2_session_handshake(LIBSSH2_SESSION* session, libssh2_socket_t sock) {
    static int (*next)(LIBSSH2_SESSION*, libssh2_socket_t) = NULL;
    static int (*method_pref)(LIBSSH2_SESSION*, int, const char*) = NULL;
    if (next == NULL)
        *(void**) (&next) = libssh2_symbol("libssh2_session_handshake");
    if (method_pref == NULL)
        *(void**) (&method_pref) = libssh2_symbol("libssh2_session_method_pref");
    if (next == NULL)
        return LIBSSH2_ERROR_INVAL;
    pthread_mutex_lock(&lock);
    const char* algorithms = kept_algorithms;
    pthread_mutex_unlock(&lock);
    /* A refused preference keeps libssh2's order; guacd's check still holds. */
    if (algorithms != NULL && method_pref != NULL)
        (void) method_pref(session, LIBSSH2_METHOD_HOSTKEY, algorithms);
    return next(session, sock);
}
