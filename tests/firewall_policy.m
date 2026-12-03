#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <netinet/in.h>
#import <unistd.h>
#import "EgressPolicy.h"

static void require(BOOL value, NSString *label) {
    if (!value) { NSLog(@"FAILED: %@", label); exit(1); }
}

int main(int argc, char **argv) {
    @autoreleasepool {
        audit_token_t token;
        mach_msg_type_number_t length = TASK_AUDIT_TOKEN_COUNT;
        require(task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&token, &length) == KERN_SUCCESS, @"audit token");
        NSData *me = [NSData dataWithBytes:&token length:sizeof(token)];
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
