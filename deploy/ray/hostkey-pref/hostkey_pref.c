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
 * libssh2 refuses the preference, nothing changes. If the real
 * guac_user_parse_args_string cannot be found, the process aborts instead
 * of returning no arguments, because guacd skips host key verification
 * when `host-key` is empty.
 *
 * It depends on these guacd 1.6.0 details, which must be re-checked on
 * every guacd upgrade (deploy/ray/Dockerfile, GUACAMOLE_SERVER_VERSION):
 *   - the signature of guac_user_parse_args_string in libguac (LIBGUAC_SONAME);
 *   - the SSH plugin's argument name `host-key` (src/protocols/ssh/settings.c);
 *   - guac_common_ssh_create_session calling libssh2_session_handshake;
 *   - the libssh2 soname (LIBSSH2_SONAME) and LIBSSH2_METHOD_HOSTKEY.
 *
 * The file includes only the compiler's freestanding headers and declares
 * the few libc, libdl, libguac and libssh2 symbols it uses, so it builds
 * with nothing but a compiler and the C library to link against: the guacd
 * image ships no cairo headers, which <guacamole/user.h> needs.
 */

#include <stdatomic.h>
#include <stddef.h>

/* libc and libdl (identical values in musl and glibc). */
void abort(void);
void* dlopen(const char* file, int mode);
void* dlsym(void* handle, const char* name);
int dlclose(void* handle);
#define ZR_RTLD_LAZY 1
#define ZR_RTLD_NOLOAD 4
#define ZR_RTLD_NEXT ((void*) -1)

/* libguac (guacamole/user.h); only pointers are passed through. */
typedef struct guac_user guac_user;
#define LIBGUAC_SONAME "libguac.so.25"

/* libssh2 (libssh2.h). */
typedef struct _LIBSSH2_SESSION LIBSSH2_SESSION;
typedef int libssh2_socket_t;
#define LIBSSH2_SONAME "libssh2.so.1"
#define ZR_LIBSSH2_METHOD_HOSTKEY 1
#define ZR_LIBSSH2_ERROR_INVAL (-34)

char* guac_user_parse_args_string(guac_user* user, const char** arg_names,
        const char** argv, int index, const char* default_value);
int libssh2_session_handshake(LIBSSH2_SESSION* session, libssh2_socket_t sock);

typedef char* parse_args_string_fn(guac_user*, const char**, const char**,
        int, const char*);
typedef int handshake_fn(LIBSSH2_SESSION*, libssh2_socket_t);
typedef int method_pref_fn(LIBSSH2_SESSION*, int, const char*);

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

/* The algorithms for this connection's `host-key`, NULL for none. */
static _Atomic(const char*) kept_algorithms = NULL;

/* Resolved symbols, cached; a race only resolves the same symbol twice. */
static _Atomic(void*) real_parse_args_string = NULL;
static _Atomic(void*) real_handshake = NULL;
static _Atomic(void*) real_method_pref = NULL;

static int is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int equals(const char* a, const char* b) {
    while (*a != '\0' && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

/*
 * The algorithms for a known_hosts line `<host> <key type> <base64>`, or
 * NULL for a line of another form or of an unknown key type.
 */
static const char* algorithms_for_line(const char* line) {
    const char* p = line;
    while (is_space(*p))
        p++;
    /* A marker such as @cert-authority is never set by the ray. */
    if (*p == '@' || *p == '\0')
        return NULL;
    while (*p != '\0' && !is_space(*p))
        p++;
    while (is_space(*p))
        p++;
    size_t n = 0;
    while (p[n] != '\0' && !is_space(p[n]))
        n++;
    for (size_t i = 0; i < sizeof(preferences) / sizeof(preferences[0]); i++) {
        const char* t = preferences[i].key_type;
        size_t j = 0;
        while (j < n && t[j] != '\0' && t[j] == p[j])
            j++;
        if (j == n && t[j] == '\0')
            return preferences[i].algorithms;
    }
    return NULL;
}

/*
 * A symbol of an already loaded library. guacd loads its protocol plugins,
 * and with them libssh2, with dlopen and without RTLD_GLOBAL, so musl's
 * RTLD_NEXT does not see such a library; it is looked up by its soname
 * first, then with RTLD_NEXT.
 */
static void* loaded_symbol(const char* soname, const char* name) {
    void* handle = dlopen(soname, ZR_RTLD_LAZY | ZR_RTLD_NOLOAD);
    void* sym = handle != NULL ? dlsym(handle, name) : NULL;
    if (handle != NULL)
        dlclose(handle);
    return sym != NULL ? sym : dlsym(ZR_RTLD_NEXT, name);
}

static void* cached_symbol(_Atomic(void*)* cache, const char* soname,
        const char* name) {
    void* sym = atomic_load(cache);
    if (sym == NULL) {
        sym = loaded_symbol(soname, name);
        if (sym != NULL)
            atomic_store(cache, sym);
    }
    return sym;
}

char* guac_user_parse_args_string(guac_user* user, const char** arg_names,
        const char** argv, int index, const char* default_value) {
    parse_args_string_fn* next = (parse_args_string_fn*) cached_symbol(
            &real_parse_args_string, LIBGUAC_SONAME, "guac_user_parse_args_string");
    /* Returning no value would leave `host-key` empty: fail closed. */
    if (next == NULL)
        abort();
    char* value = next(user, arg_names, argv, index, default_value);
    if (index >= 0 && arg_names != NULL && arg_names[index] != NULL
            && equals(arg_names[index], host_key_arg))
        atomic_store(&kept_algorithms, value != NULL ? algorithms_for_line(value) : NULL);
    return value;
}

int libssh2_session_handshake(LIBSSH2_SESSION* session, libssh2_socket_t sock) {
    handshake_fn* next = (handshake_fn*) cached_symbol(
            &real_handshake, LIBSSH2_SONAME, "libssh2_session_handshake");
    method_pref_fn* method_pref = (method_pref_fn*) cached_symbol(
            &real_method_pref, LIBSSH2_SONAME, "libssh2_session_method_pref");
    /* No handshake means no connection: fails closed. */
    if (next == NULL)
        return ZR_LIBSSH2_ERROR_INVAL;
    const char* algorithms = atomic_load(&kept_algorithms);
    /* A refused preference keeps libssh2's order; guacd's check still holds. */
    if (algorithms != NULL && method_pref != NULL)
        (void) method_pref(session, ZR_LIBSSH2_METHOD_HOSTKEY, algorithms);
    return next(session, sock);
}
