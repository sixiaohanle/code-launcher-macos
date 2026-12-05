#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <netinet/in.h>
#import <spawn.h>
#import <sys/wait.h>
#import <unistd.h>
#import "EgressPolicy.h"

static void require(BOOL value, NSString *label) {
    if (!value) { NSLog(@"FAILED: %@", label); exit(1); }
}

static void checkSignedDeviceTool(void) {
    const char *path = "/Library/Developer/PrivateFrameworks/CoreDevice.framework/Versions/A/Resources/bin/devicectl";
    if (access(path, X_OK) != 0) return;
    // Inspect the real Apple signature without executing a command or touching a device.
    char *args[] = {(char *)path, "--version", NULL};
    posix_spawnattr_t attrs;
    require(posix_spawnattr_init(&attrs) == 0, @"spawn attributes");
    require(posix_spawnattr_setflags(&attrs, POSIX_SPAWN_START_SUSPENDED) == 0, @"suspend device tool at creation");
    extern char **environ;
    pid_t child = 0;
    int rc = posix_spawn(&child, path, NULL, &attrs, args, environ);
    posix_spawnattr_destroy(&attrs);
    require(rc == 0, @"spawn signed device tool");
    mach_port_t task = MACH_PORT_NULL;
    NSData *identity = nil;
    if (task_name_for_pid(mach_task_self(), child, &task) == KERN_SUCCESS) {
        audit_token_t token;
        mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
        if (task_info(task, TASK_AUDIT_TOKEN, (task_info_t)&token, &count) == KERN_SUCCESS)
            identity = [NSData dataWithBytes:&token length:sizeof(token)];
        mach_port_deallocate(mach_task_self(), task);
    }
    BOOL matches = CEIsAppleDeviceControl(identity, getuid());
    BOOL wrongOwner = CEIsAppleDeviceControl(identity, getuid() + 1);
    kill(child, SIGKILL);
    while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
    require(matches && !wrongOwner, @"real devicectl signed by Apple, bound to the login owner");
}

static void checkDeviceException(NSData *testProcess) {
    NSString *device = @"fd12:3456::7";
    NSString *port = @"55321";
    NSData *snapshot = [@"[{\"address\":\"fd12:3456:0:0:0:0:0:7\",\"ports\":[55321]}]"
                        dataUsingEncoding:NSUTF8StringEncoding];
    require(CEDeviceSocketCandidate(device, port, AF_INET6, SOCK_STREAM, IPPROTO_TCP), @"IPv6 TCP device flow");
    require(CEDeviceSocketCandidate(device, port, AF_INET6, SOCK_STREAM, 0), @"default stream protocol");
    NSString *reason;
    NSArray<NSNumber *> *verified;
    require(CEDeviceEndpointListed(device, port, snapshot, &verified, &reason) &&
            [reason isEqual:@"matched_service"] && [verified isEqual:@[@55321]], @"exact address and named service port");
    require(!CEDeviceEndpointListed(@"fd12:3456::8", port, snapshot, &verified, &reason) &&
            [reason isEqual:@"device_or_service_unverified"] && !verified.count, @"other devices are absent from diagnostics");
    require(!CEDeviceEndpointListed(device, @"55322", snapshot, &verified, &reason) &&
            [reason isEqual:@"port_not_listed"] && [verified isEqual:@[@55321]], @"another service on the same phone");
    require(!CEDeviceEndpointListed(device, port, nil, &verified, &reason) &&
            [reason isEqual:@"no_reply_or_timeout"] && !verified.count, @"resolver unavailable");
    require(!CEDeviceSocketCandidate(device, port, AF_INET6, SOCK_DGRAM, IPPROTO_UDP), @"UDP");
    require(!CEDeviceSocketCandidate(device, port, AF_INET, SOCK_STREAM, IPPROTO_TCP), @"IPv4 socket");
    for (NSString *address in @[@"::1", @"fe80::1", @"::ffff:192.168.0.2", @"2001:db8::7", @"192.168.0.2", @"phone.local"])
        require(!CEDeviceSocketCandidate(address, port, AF_INET6, SOCK_STREAM, IPPROTO_TCP), address);
    for (NSString *invalid in @[@"0", @"65536", @"-1", @"53x", @"*", @""])
        require(!CEDeviceSocketCandidate(device, invalid, AF_INET6, SOCK_STREAM, IPPROTO_TCP), @"invalid port");
    for (id invalid in @[@YES, @"1", @1.25, @0, @65536]) {
        NSData *bad = [NSJSONSerialization dataWithJSONObject:@[@{@"address":device, @"ports":@[invalid]}]
                                                      options:0 error:nil];
        require(!CEDeviceEndpointListed(device, @"1", bad, &verified, NULL) && !verified.count,
                @"invalid ports cannot reach the decision or the log");
    }
    NSCache *recent = [NSCache new];
    NSArray *serviceA = @[@55321];
    NSArray *serviceB = @[@55322];
    require(CEShouldRecordDeviceDecision(recent, 51407, NO, @"port_not_listed", serviceA, 0), @"log first port");
    require(!CEShouldRecordDeviceDecision(recent, 51407, NO, @"port_not_listed", serviceA, NSEC_PER_SEC), @"throttle repeats");
    require(CEShouldRecordDeviceDecision(recent, 51408, NO, @"port_not_listed", serviceA, NSEC_PER_SEC), @"log different new port");
    require(CEShouldRecordDeviceDecision(recent, 51407, NO, @"port_not_listed", serviceB, NSEC_PER_SEC), @"log a changed verified service");
    require(CEShouldRecordDeviceDecision(recent, 51407, NO, @"port_not_listed", serviceA, NSEC_PER_SEC), @"log a service returning from B to A");
    require(CEShouldRecordDeviceDecision(recent, 51407, YES, @"matched_service", @[@51407], NSEC_PER_SEC), @"log changed verdict immediately");
    require(CEShouldRecordDeviceDecision(recent, 51407, NO, @"port_not_listed", serviceA, NSEC_PER_SEC), @"log return to earlier verdict");
    require(!CEShouldRecordDeviceDecision(recent, 51407, NO, @"port_not_listed", serviceA, 30 * NSEC_PER_SEC), @"29 seconds since last change");
    require(CEShouldRecordDeviceDecision(recent, 51407, NO, @"port_not_listed", serviceA, 31 * NSEC_PER_SEC), @"log after full 30-second window");
    require(!CEIsAppleDeviceControl(testProcess, getuid()), @"ordinary child cannot claim the device exception");
    require(!CEIsAppleDeviceControl(nil, getuid()), @"no socket creator");
}

int main(int argc, char **argv) {
    @autoreleasepool {
        audit_token_t token;
        mach_msg_type_number_t length = TASK_AUDIT_TOKEN_COUNT;
        require(task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &length) == KERN_SUCCESS, @"audit token");
        NSData *me = [NSData dataWithBytes:&token length:sizeof(token)];
        checkDeviceException(me);
        if (argc == 3) {
            NSString *root = @(argv[2]);
            require(CEManagedFlow(me, me, getuid(), @[root]), @"current or ancestor path");
            require(CEManagedFlow(nil, me, getuid(), @[root]), @"creator token fallback");
            require(!CEManagedFlow(me, me, getuid() + 1, @[root]), @"unrelated login");
            if (!strcmp(argv[1], "parent")) {
                NSTask *child = [NSTask new];
                child.executableURL = [NSURL fileURLWithPath:[root.stringByStandardizingPath.stringByDeletingLastPathComponent
                                                            stringByAppendingPathComponent:@"tool"]];
                child.arguments = @[@"child", root];
                require([child launchAndReturnError:nil], @"launch fixture child");
                [child waitUntilExit]; require(child.terminationStatus == 0, @"descendant verification");
            }
            return 0;
        }
        checkSignedDeviceTool();
        require(!CEManagedFlow(me, me, getuid(), @[@"/no-managed-tools/"]), @"unrelated process");
        require(!CEManagedFlow(nil, [NSData data], getuid(), @[@"/no-managed-tools/"]), @"unattributed flow");
        require(CEClaudeIdentifier(@"com.anthropic.claude-code"), @"embedded Code");
        require(!CEClaudeIdentifier(@"com.anthropic.claudefordesktopx"), @"prefix collision");
        NSArray *roots = @[@"/Applications/Claude.app/Contents/", @"/Users/alex/Applications/Renamed.app/Contents/"];
        require(CEClaudePath(@"/Users/alex/Applications/Renamed.app/Contents/Frameworks/tool", roots), @"renamed Desktop helper");
        require(!CEClaudePath(@"/Users/bob/Applications/Renamed.app/Contents/Frameworks/tool", roots), @"different installation");
        require(CEClaudePath(@"/Applications/Claude.app/Contents/MacOS/Claude", roots), @"Desktop");
        require(!CEClaudePath(@"/Applications/Claude.app.other/Contents/app", roots), @"similar bundle");
        require(CEPermitDestination(@"127.0.0.1", @"19199", AF_INET, SOCK_STREAM, IPPROTO_TCP), @"dedicated proxy");
        require(CEPermitDestination(@"127.0.0.1", @"19199", AF_INET, SOCK_STREAM, 0), @"Darwin default TCP protocol");
        require(!CEPermitDestination(@"127.0.0.1", @"19199", AF_INET, SOCK_DGRAM, 0), @"default UDP");
        require(CEPermitGateClient(YES, YES), @"Claude to its own gate");
        require(!CEPermitGateClient(YES, NO), @"Claude to an unverified listener");
        require(!CEPermitGateClient(NO, YES), @"unrelated client to the dedicated gate");
        require(CEPermitGateClient(NO, NO), @"ordinary client to its own listener");
        for (NSString *port in @[@"7890", @"19198", @"19200", @"19201", @"19202", @"443", @"53", @"63721"])
            require(!CEPermitDestination(@"127.0.0.1", port, AF_INET, SOCK_STREAM, IPPROTO_TCP), port);
        for (NSString *address in @[@"localhost", @"127.0.0.2", @"192.168.1.1", @"203.0.113.10", @"1.1.1.1"])
            require(!CEPermitDestination(address, @"19199", AF_INET, SOCK_STREAM, IPPROTO_TCP), address);
        require(!CEPermitDestination(@"::1", @"19199", AF_INET6, SOCK_STREAM, IPPROTO_TCP), @"IPv6 loopback");
        require(!CEPermitDestination(@"127.0.0.1", @"19199", AF_INET, SOCK_DGRAM, IPPROTO_UDP), @"UDP");
        require(!CEPermitDestination(nil, nil, AF_INET, SOCK_STREAM, IPPROTO_TCP), @"unknown destination");
        return 0;
    }
}
