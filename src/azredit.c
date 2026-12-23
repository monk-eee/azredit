/* Azredit: the behaviour Azure Cache for Redis adds to Redis.
 *
 * Settings, all in redis.conf and all off by default:
 *   azure-mode yes                    Azure's defaults and blocked commands.
 *   azure-access <object id> <policy> Give an Entra identity access.
 *   azure-token-checker <path> <arg>  Program that validates Entra tokens.
 *
 * Without them this is stock Redis. */
#include "server.h"
#include <sys/socket.h>
#include <sys/wait.h>
#include <ctype.h>
#include <fcntl.h>

#define AZREDIT_TIMEOUT_SECONDS 5
#define AZREDIT_MAX_TOKEN (64*1024)

/* Azure documents these names. The rules have not been compared with a real
 * cache yet: see azredit/conformance.json. */
static const struct { const char *name, *rules; } policies[] = {
    {"Data Owner","+@all ~*"},
    {"Data Contributor","+@all -@dangerous +cluster|info +cluster|nodes +cluster|slots ~*"},
    {"Data Reader","+@read +@connection +cluster|info +cluster|nodes +cluster|slots ~*"},
};

/* Azure answers these with "unknown command". */
static const char *blocked[] = {
    "acl","bgrewriteaof","bgsave","config","debug","migrate","psync",
    "replicaof","replconf","save","shutdown","slaveof","sync"
};

static int azure_mode = 0;
static char **checker_argv = NULL;
static pid_t checker_pid = -1;
static int checker_fd = -1;

/* Turns an access policy into the ACL user Redis enforces. The user has no
 * password, so only a token can sign it in. */
static char *grantAccess(sds object_id, sds policy) {
    static const char shape[] = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx";
    if (sdslen(object_id) != sizeof(shape)-1) return "azure-access needs an Entra object ID";
    for (size_t j = 0; j < sizeof(shape)-1; j++)
        if (shape[j] == '-' ? object_id[j] != '-' : !isxdigit((unsigned char)object_id[j]))
            return "azure-access needs an Entra object ID";
    sdstolower(object_id);

    const char *rules = policy;
    for (size_t j = 0; j < sizeof(policies)/sizeof(policies[0]); j++)
        if (!strcasecmp(policy,policies[j].name)) rules = policies[j].rules;

    int count, bad = 0;
    sds *words = sdssplitlen(rules,strlen(rules)," ",1,&count);
    sds *user = zcalloc(sizeof(sds)*(count+3));
    int n = 0;
    user[n++] = sdsnew("user");
    user[n++] = sdsdup(object_id);
    user[n++] = sdsnew("on");
    for (int j = 0; j < count; j++) {
        if (!sdslen(words[j])) continue;
        /* Commands and keys only: a policy must not set a password. */
        if (!strchr("+-~",words[j][0]) && strcasecmp(words[j],"allkeys")) bad = 1;
        user[n++] = sdsdup(words[j]);
    }
    if (n == 3 || bad || ACLAppendUserForLoading(user,n,NULL) == C_ERR) bad = 1;
    sdsfreesplitres(words,count);
    for (int j = 0; j < n; j++) sdsfree(user[j]);
    zfree(user);
    return bad ? "azure-access needs Data Owner, Data Contributor, Data Reader "
                 "or a permissions string" : NULL;
}

/* Handles one "azure-" line. Returns an error message, or NULL. */
char *azreditConfig(sds *argv, int argc) {
    if (!strcasecmp(argv[0],"azure-mode") && argc == 2) {
        if (strcasecmp(argv[1],"yes") && strcasecmp(argv[1],"no"))
            return "argument must be 'yes' or 'no'";
        azure_mode = !strcasecmp(argv[1],"yes");
        if (azure_mode) {
            /* Later lines in the file can still override these. */
            server.maxmemory_policy = MAXMEMORY_VOLATILE_LRU;
            server.maxmemory_samples = 3;
        }
        return NULL;
    }
    if (!strcasecmp(argv[0],"azure-access") && argc == 3)
        return grantAccess(argv[1],argv[2]);
    if (!strcasecmp(argv[0],"azure-token-checker") && argc >= 2) {
        if (checker_argv) return "azure-token-checker is already set";
        checker_argv = zcalloc(sizeof(char*)*argc);
        for (int j = 1; j < argc; j++) checker_argv[j-1] = zstrdup(argv[j]);
        return NULL;
    }
    return "Bad directive or wrong number of arguments";
}

static void stopChecker(void) {
    if (checker_fd != -1) close(checker_fd);
    if (checker_pid > 0) {
        kill(checker_pid,SIGKILL);
        waitpid(checker_pid,NULL,0);
    }
    checker_fd = checker_pid = -1;
}

/* The checker talks over its standard input, so no other process can reach it.
 * It exits when Redis does, because its input closes. */
static int startChecker(void) {
    int fds[2];
    if (socketpair(AF_UNIX,SOCK_STREAM,0,fds) == -1) return C_ERR;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(fds[1],STDIN_FILENO);
        for (int fd = 3; fd < (int)server.maxclients+CONFIG_FDSET_INCR; fd++) close(fd);
        execv(checker_argv[0],checker_argv);
        _exit(127);
    }
    close(fds[1]);
    if (pid == -1) {
        close(fds[0]);
        return C_ERR;
    }
    struct timeval tv = {.tv_sec = AZREDIT_TIMEOUT_SECONDS};
    fcntl(fds[0],F_SETFD,FD_CLOEXEC);
    setsockopt(fds[0],SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
    setsockopt(fds[0],SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
    checker_fd = fds[0];
    checker_pid = pid;
    return C_OK;
}

/* Runs once, after the ACL users are loaded. */
void azreditStart(void) {
    if (azure_mode) {
        for (size_t j = 0; j < sizeof(blocked)/sizeof(blocked[0]); j++) {
            sds name = sdsnew(blocked[j]);
            dictDelete(server.commands,name);
            sdsfree(name);
        }
        /* No access key configured means access keys are turned off. */
        user *def = ACLGetUserByName("default",7);
        if (def->flags & USER_FLAG_NOPASS) {
            ACLSetUser(def,"resetpass",-1);
            ACLSetUser(def,"off",-1);
        }
    }
    if (checker_argv && startChecker() == C_ERR)
        serverLog(LL_WARNING,"Can't start the token checker: %s",strerror(errno));
}

static int transfer(void *buf, size_t len, int sending) {
    char *p = buf;
    while (len) {
        ssize_t n = sending ? send(checker_fd,p,len,0) : recv(checker_fd,p,len,0);
        if (n == -1 && errno == EINTR) continue;
        if (n <= 0) return C_ERR;
        p += n;
        len -= n;
    }
    return C_OK;
}

/* Request: u32 username length, u32 token length, username, token.
 * Reply:   i64 milliseconds the token stays valid, 0 when refused.
 * Integers are native-endian: both ends run on the same machine. */
static int askChecker(uint32_t *lens, sds username, sds token, int64_t *valid_ms) {
    if (checker_fd == -1 && startChecker() == C_ERR) return C_ERR;
    if (transfer(lens,sizeof(uint32_t)*2,1) == C_OK &&
        transfer(username,lens[0],1) == C_OK &&
        transfer(token,lens[1],1) == C_OK &&
        transfer(valid_ms,sizeof(*valid_ms),0) == C_OK) return C_OK;
    /* A late reply would answer the next question, so start again. */
    stopChecker();
    return C_ERR;
}

long long azreditAuthenticate(robj *username, robj *password) {
    int64_t valid_ms = 0;
    uint32_t lens[2] = {sdslen(username->ptr), sdslen(password->ptr)};

    if (!checker_argv || lens[1] > AZREDIT_MAX_TOKEN) return 0;
    /* Tokens look like a.b.c. Access keys are never sent to the checker. */
    char *dot = memchr(password->ptr,'.',lens[1]);
    if (!dot || !strchr(dot+1,'.')) return 0;
    user *u = ACLGetUserByName(username->ptr,lens[0]);
    if (!u || !(u->flags & USER_FLAG_ENABLED)) return 0;

    if (askChecker(lens,username->ptr,password->ptr,&valid_ms) == C_ERR) {
        serverLog(LL_WARNING,"The token checker did not answer; sign-in refused");
        return 0;
    }
    return valid_ms > 0 ? mstime()+valid_ms : 0;
}
