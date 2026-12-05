#import "EgressPolicy.h"
#import <arpa/inet.h>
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

BOOL CEIsAppleDeviceControl(NSData *sourceProcess, uid_t owner) {
    if (sourceProcess.length != sizeof(audit_token_t)) return NO;
    audit_token_t token;
    [sourceProcess getBytes:&token length:sizeof(token)];
    if (audit_token_to_euid(token) != owner) return NO;

    // Validate the live socket creator. xcrun's devicectl wrapper is a shell script.
    static SecRequirementRef requirement = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        SecRequirementCreateWithString(CFSTR("anchor apple and identifier \"com.apple.CoreDevice.devicectl\""),
                                       kSecCSDefaultFlags, &requirement);
    });
    if (!requirement) return NO;
    NSDictionary *attributes = @{(__bridge NSString *)kSecGuestAttributeAudit: sourceProcess};
    SecCodeRef process = NULL;
    if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes,
                                       kSecCSDefaultFlags, &process) != errSecSuccess) return NO;
    OSStatus result = SecCodeCheckValidity(process, kSecCSDefaultFlags, requirement);
    CFRelease(process);
    return result == errSecSuccess;
}

static BOOL deviceAddress(NSString *text, struct in6_addr *address) {
    if (![text isKindOfClass:NSString.class] || !text.length || text.length >= INET6_ADDRSTRLEN) return NO;
    const char *literal = text.UTF8String;
    return literal && strlen(literal) == text.length && inet_pton(AF_INET6, literal, address) == 1 &&
           address->s6_addr[0] == 0xfd; // CoreDevice locally assigned ULA, never mapped IPv4 or public IPv6.
}

static int devicePort(NSString *text) {
    if (![text isKindOfClass:NSString.class] || !text.length || text.length > 5) return 0;
    int result = 0;
    for (NSUInteger index = 0; index < text.length; index++) {
        unichar digit = [text characterAtIndex:index];
        if (digit < '0' || digit > '9') return 0;
        result = result * 10 + digit - '0';
    }
    return result <= UINT16_MAX ? result : 0;
}

BOOL CEDeviceSocketCandidate(NSString *address, NSString *port, int family, int type, int proto) {
    struct in6_addr ip;
    return family == AF_INET6 && type == SOCK_STREAM && (proto == 0 || proto == IPPROTO_TCP) &&
           deviceAddress(address, &ip) && devicePort(port) != 0;
}

static NSArray<NSNumber *> *verifiedDevicePorts(NSString *address, NSData *snapshot) {
    struct in6_addr targetIP;
    if (!deviceAddress(address, &targetIP) || ![snapshot isKindOfClass:NSData.class] ||
        !snapshot.length || snapshot.length > 64 * 1024) return @[];
    id entries = [NSJSONSerialization JSONObjectWithData:snapshot options:0 error:nil];
    if (![entries isKindOfClass:NSArray.class] || [entries count] > 128) return @[];
    NSMutableSet<NSNumber *> *result = [NSMutableSet set];
    for (id entry in entries) {
        if (![entry isKindOfClass:NSDictionary.class]) continue;
        struct in6_addr deviceIP;
        if (!deviceAddress(entry[@"address"], &deviceIP) || memcmp(&targetIP, &deviceIP, sizeof(deviceIP))) continue;
        NSArray *ports = entry[@"ports"];
        if (![ports isKindOfClass:NSArray.class] || ports.count > 256) continue;
        for (id value in ports) {
            if ([value isKindOfClass:NSNumber.class] &&
                CFGetTypeID((__bridge CFTypeRef)value) == CFNumberGetTypeID() &&
                !CFNumberIsFloatType((__bridge CFNumberRef)value) &&
                [value compare:@1] != NSOrderedAscending && [value compare:@(UINT16_MAX)] != NSOrderedDescending)
                [result addObject:@([value unsignedShortValue])];
        }
    }
    return [result.allObjects sortedArrayUsingSelector:@selector(compare:)];
}

BOOL CEDeviceEndpointListed(NSString *address, NSString *port, NSData *snapshot, NSArray<NSNumber *> **verified, NSString **reason) {
    NSArray<NSNumber *> *ports = verifiedDevicePorts(address, snapshot);
    BOOL found = [ports containsObject:@(devicePort(port))];
    if (verified) *verified = ports;
    if (reason) {
        if (found) *reason = @"matched_service";
        else if (!snapshot) *reason = @"no_reply_or_timeout";
        else if (!ports.count) *reason = @"device_or_service_unverified";
        else *reason = @"port_not_listed";
    }
    return found;
}

BOOL CEShouldRecordDeviceDecision(NSCache<NSNumber *, NSDictionary *> *recent, uint16_t port,
                                  BOOL allowed, NSString *reason, NSArray<NSNumber *> *verifiedPorts, uint64_t now) {
    NSNumber *key = @(port);
    @synchronized (recent) {
        NSDictionary *last = [recent objectForKey:key];
        if ([last[@"reason"] isEqual:reason] && [last[@"allowed"] boolValue] == allowed &&
            [last[@"ports"] isEqual:verifiedPorts] && now - [last[@"time"] unsignedLongLongValue] < 30 * NSEC_PER_SEC) return NO;
        [recent setObject:@{@"time":@(now), @"allowed":@(allowed), @"reason":reason, @"ports":[verifiedPorts copy]}
                   forKey:key];
    }
    return YES;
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
