#import "GateListener.h"
#import <Security/Security.h>
#import <libproc.h>
#import <bsm/libbsm.h>
#import <netinet/in.h>
#import <sys/sysctl.h>

BOOL CEHasExclusiveListener(pid_t pid, uint16_t port) {
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (bytes <= 0 || bytes > 4 * 1024 * 1024) return NO;
    NSMutableData *data = [NSMutableData dataWithLength:bytes + 16 * sizeof(struct proc_fdinfo)];
    int used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, data.mutableBytes, (int)data.length);
    const struct proc_fdinfo *fds = data.bytes;
    for (int i = 0; used > 0 && i < used / (int)sizeof(*fds); i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo info = {0};
        if (proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info)) != sizeof(info)) continue;
        const struct socket_info *s = &info.psi;
        const struct tcp_sockinfo *tcp = &s->soi_proto.pri_tcp;
        if (s->soi_family == AF_INET && s->soi_type == SOCK_STREAM && s->soi_kind == SOCKINFO_TCP &&
            !(s->soi_options & SO_REUSEPORT) && tcp->tcpsi_state == TSI_S_LISTEN &&
            ntohs((uint16_t)tcp->tcpsi_ini.insi_lport) == port &&
            ntohl(tcp->tcpsi_ini.insi_laddr.ina_46.i46a_addr4.s_addr) == INADDR_LOOPBACK) return YES;
    }
    return NO;
}

static BOOL hasScriptArgument(pid_t pid, NSString *script) {
    int mib[] = {CTL_KERN, KERN_PROCARGS2, pid};
    size_t length = 0;
    if (sysctl(mib, 3, NULL, &length, NULL, 0) || length <= sizeof(int) || length > 2 * 1024 * 1024) return NO;
    NSMutableData *data = [NSMutableData dataWithLength:length];
    if (sysctl(mib, 3, data.mutableBytes, &length, NULL, 0) || length <= sizeof(int)) return NO;
    const char *base = data.bytes, *end = base + length;
    int argc;
    memcpy(&argc, base, sizeof(argc));
    if (argc != 2) return NO;
    const char *cursor = memchr(base + sizeof(argc), 0, length - sizeof(argc)); // kernel executable
    if (!cursor) return NO;
    while (cursor < end && !*cursor) cursor++;
    const char *arg0end = memchr(cursor, 0, end - cursor);
    if (!arg0end || arg0end + 1 >= end) return NO;
    const char *arg1 = arg0end + 1, *arg1end = memchr(arg1, 0, end - arg1);
    NSData *expected = [script dataUsingEncoding:NSUTF8StringEncoding];
    return arg1end && (size_t)(arg1end - arg1) == expected.length && !memcmp(arg1, expected.bytes, expected.length);
}

BOOL CEIsExpectedGate(pid_t pid, uid_t owner, NSString *hostID, NSString *team, NSString *legacyScript) {
    struct proc_bsdshortinfo info = {0};
    if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info)) != sizeof(info) || info.pbsi_uid != owner) return NO;
    NSString *identifier = hostID, *signer = team;
    if (legacyScript) {
        if (!hasScriptArgument(pid, legacyScript)) return NO;
        identifier = @"org.python.python";
        signer = @"BMM5U3QVKW";
    }
    if (!identifier.length || !signer.length) return NO;
    NSDictionary *attrs = @{(__bridge NSString *)kSecGuestAttributePid: @(pid)};
    SecCodeRef code = NULL;
    if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attrs, kSecCSDefaultFlags, &code) != errSecSuccess) return NO;
    NSString *condition = [NSString stringWithFormat:@"anchor apple generic and identifier \"%@\" and certificate leaf[subject.OU] = \"%@\"", identifier, signer];
    SecRequirementRef req = NULL;
    OSStatus status = SecRequirementCreateWithString((__bridge CFStringRef)condition, kSecCSDefaultFlags, &req);
    if (status == errSecSuccess) {
        status = SecCodeCheckValidity(code, kSecCSDefaultFlags, req);
        CFRelease(req);
    }
    CFRelease(code);
    return status == errSecSuccess;
}

BOOL CETrustedGateListening(uid_t owner, NSString *hostID, NSString *team, NSString *legacyScript) {
    static pid_t hint = 0;
    @synchronized ([NSProcessInfo processInfo]) {
        if (hint && CEHasExclusiveListener(hint, 19199) && CEIsExpectedGate(hint, owner, hostID, team, legacyScript)) return YES;
        hint = 0;
        int bytes = proc_listpids(PROC_UID_ONLY, owner, NULL, 0);
        if (bytes <= 0 || bytes > 4 * 1024 * 1024) return NO;
        NSMutableData *buffer = [NSMutableData dataWithLength:bytes + 128 * sizeof(pid_t)];
        const pid_t *pids = buffer.bytes;
        int used = proc_listpids(PROC_UID_ONLY, owner, buffer.mutableBytes, (int)buffer.length);
        for (int i = 0; used > 0 && i < used / (int)sizeof(pid_t); i++) {
            char name[PROC_PIDPATHINFO_MAXSIZE];
            if (pids[i] < 2 || proc_name(pids[i], name, sizeof(name)) <= 0) continue;
            if (legacyScript ? strncasecmp(name, "python", 6) != 0 : strcmp(name, "ClaudeEntry") != 0) continue;
            if (CEHasExclusiveListener(pids[i], 19199) && CEIsExpectedGate(pids[i], owner, hostID, team, legacyScript)) {
                hint = pids[i];
                return YES;
            }
        }
        return NO;
    }
}

BOOL CEIsDiagnosticClient(NSData *data, uid_t owner, NSString *hostID, NSString *team) {
    if (data.length != sizeof(audit_token_t) || !hostID.length || !team.length) return NO;
    audit_token_t token;
    [data getBytes:&token length:sizeof(token)];
    if (audit_token_to_euid(token) != owner) return NO;
    char path[PROC_PIDPATHINFO_MAXSIZE];
    if (proc_pidpath_audittoken(&token, path, sizeof(path)) <= 0 ||
        (strcmp(path, "/usr/bin/nc") && strcmp(path, "/usr/bin/curl"))) return NO;
    struct proc_bsdshortinfo info = {0};
    if (proc_pidinfo(audit_token_to_pid(token), PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info)) != sizeof(info)) return NO;
    return info.pbsi_uid == owner && CEIsExpectedGate((pid_t)info.pbsi_ppid, owner, hostID, team, nil);
}
