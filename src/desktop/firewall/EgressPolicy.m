#import "EgressPolicy.h"
#import <netinet/in.h>
#import <libproc.h>
#import <bsm/libbsm.h>
#import <Security/Security.h>

BOOL CEClaudeIdentifier(NSString *identifier) {
    if ([identifier hasPrefix:@"Q6L2SF6YDW."]) {
        identifier = [identifier substringFromIndex:@"Q6L2SF6YDW.".length];
    }
    return [identifier isEqualToString:@"com.anthropic.claudefordesktop"] ||
           [identifier hasPrefix:@"com.anthropic.claudefordesktop."] ||
           [identifier isEqualToString:@"com.anthropic.claude-code"];
}

BOOL CEClaudePath(NSString *path, NSArray<NSString *> *roots) {
    for (NSString *root in roots) {
        if (root.length && [path hasPrefix:root]) return YES;
    }
    return NO;
}

BOOL CEPermitDestination(NSString *address, NSString *port, int family, int type, int proto) {
    return family == AF_INET && type == SOCK_STREAM && (proto == 0 || proto == IPPROTO_TCP) &&
           [address isEqualToString:@"127.0.0.1"] && [port isEqualToString:@"19199"];
}

BOOL CEPermitGateClient(BOOL managed, BOOL trustedListener) {
    // At the dedicated endpoint each side must belong to the same group.
    // When another app owns that port, its ordinary clients keep working.
    return managed ? trustedListener : !trustedListener;
}

static BOOL isSignedClaude(NSData *token) {
    SecCodeRef code = NULL;
    NSDictionary *attributes = @{(__bridge NSString *)kSecGuestAttributeAudit: token};
    if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes, kSecCSDefaultFlags, &code) != errSecSuccess)
        return NO;
    CFDictionaryRef info = NULL;
    OSStatus status = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
    CFRelease(code);
    NSDictionary *identity = CFBridgingRelease(info);
    return status == errSecSuccess &&
           [identity[(__bridge NSString *)kSecCodeInfoTeamIdentifier] isEqual:@"Q6L2SF6YDW"] &&
           CEClaudeIdentifier(identity[(__bridge NSString *)kSecCodeInfoIdentifier]);
}

// Identify the initial socket creator by its versioned kernel token.
// Ancestor paths additionally cover ordinary tools launched by Claude.
static BOOL tokenIsManaged(NSData *data, uid_t owner, NSArray<NSString *> *roots) {
    if (data.length != sizeof(audit_token_t)) return NO;
    audit_token_t token;
    [data getBytes:&token length:sizeof(token)];
    if (audit_token_to_euid(token) != owner) return NO;
    pid_t pid = audit_token_to_pid(token);
    char path[PROC_PIDPATHINFO_MAXSIZE];
    if (proc_pidpath_audittoken(&token, path, sizeof(path)) <= 0) return isSignedClaude(data);
    for (unsigned depth = 0; pid > 1 && depth < 64; depth++) {
        NSString *currentPath = [NSString stringWithUTF8String:path];
        struct proc_bsdshortinfo info = {0};
        BOOL readable = proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info)) == sizeof(info);
        if (depth > 0 && (!readable || info.pbsi_uid != owner)) break;
        if (CEClaudePath(currentPath, roots)) return YES;
        if (depth == 0 && [currentPath.lastPathComponent.lowercaseString hasPrefix:@"claude"] && isSignedClaude(data))
            return YES;
        if (!readable ||
            info.pbsi_uid != owner || info.pbsi_ppid <= 1 || info.pbsi_ppid == pid) break;
        pid = (pid_t)info.pbsi_ppid;
        if (proc_pidpath(pid, path, sizeof(path)) <= 0) break;
    }
    return NO;
}

BOOL CEManagedFlow(NSData *sourceApp, NSData *sourceProcess, uid_t owner, NSArray<NSString *> *roots) {
    if (tokenIsManaged(sourceApp, owner, roots)) return YES;
    return ![sourceApp isEqual:sourceProcess] && tokenIsManaged(sourceProcess, owner, roots);
}
