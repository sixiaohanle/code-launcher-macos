#import <NetworkExtension/NetworkExtension.h>
#import "EgressPolicy.h"
#import "GateListener.h"
#import "DeviceFlowResolver.h"
#import <Security/Security.h>
#import <os/log.h>
#import <time.h>

@interface CEFilterDataProvider : NEFilterDataProvider
@property (nonatomic) uid_t owner;
@property (nonatomic, copy) NSString *hostID;
@property (nonatomic, copy) NSString *team;
@property (nonatomic, copy) NSString *legacyScript;
@property (nonatomic, copy) NSArray<NSString *> *roots;
@property (atomic, strong) CEDeviceFlowResolver *deviceResolver;
@end

@implementation CEFilterDataProvider

- (void)logDevicePort:(uint16_t)port allowed:(BOOL)allowed reason:(NSString *)reason verifiedPorts:(NSArray<NSNumber *> *)ports {
    static os_log_t log;
    static NSCache<NSNumber *, NSDictionary *> *recent;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        log = os_log_create(NSBundle.mainBundle.bundleIdentifier.UTF8String ?: "ClaudeEntry.firewall", "AppleDeviceDebug");
        recent = [[NSCache alloc] init];
        recent.countLimit = 512;
    });
    if (!CEShouldRecordDeviceDecision(recent, port, allowed, reason, ports, clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW))) return;
    // All public fields are fixed labels or validated numeric ports. No endpoints or device IDs.
    NSString *verified = ports.count ? [[ports valueForKey:@"stringValue"] componentsJoinedByString:@","] : @"none";
    os_log_with_type(log, OS_LOG_TYPE_DEFAULT,
        "tool=devicectl transport=ipv6-tcp port=%{public}u decision=%{public}s reason=%{public}@ verified_ports=%{public}@",
        (unsigned)port, allowed ? "allow" : "block", reason, verified);
    [self.deviceResolver mirrorDecisionOnPort:port allowed:allowed reason:reason verifiedPorts:ports];
}

- (void)startFilterWithCompletionHandler:(void (^)(NSError *))completion {
    NSDictionary *config = self.filterConfiguration.vendorConfiguration;
    NSNumber *uid = config[@"owner"];
    NSString *home = config[@"home"];
    if (![uid isKindOfClass:NSNumber.class] || uid.longLongValue <= 0 ||
        ![home isKindOfClass:NSString.class] || !home.isAbsolutePath ||
        [home isEqualToString:@"/"]) {
        completion([NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil]);
        return;
    }
    self.owner = uid.unsignedIntValue;
    NSString *bundleID = NSBundle.mainBundle.bundleIdentifier;
    if (![bundleID hasSuffix:@".firewall"]) {
        completion([NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil]);
        return;
    }
    self.hostID = [bundleID substringToIndex:bundleID.length - @".firewall".length];
    SecCodeRef me = NULL;
    if (SecCodeCopySelf(kSecCSDefaultFlags, &me) == errSecSuccess) {
        CFDictionaryRef attributes = NULL;
        SecCodeCopySigningInformation(me, kSecCSSigningInformation, &attributes);
        NSDictionary *identity = CFBridgingRelease(attributes);
        self.team = identity[(__bridge NSString *)kSecCodeInfoTeamIdentifier];
        CFRelease(me);
    }
    self.legacyScript = [config[@"legacyGate"] isEqual:@YES]
        ? [home stringByAppendingPathComponent:@".claude-guard/runtime/ccg_gate.py"] : nil;
    NSArray *apps = config[@"apps"] ?: @[@"/Applications/Claude.app"];
    if (![apps isKindOfClass:NSArray.class] || !apps.count) {
        completion([NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil]);
        return;
    }
    NSMutableArray *roots = [NSMutableArray array];
    for (NSString *app in apps) {
        if (![app isKindOfClass:NSString.class] || !app.isAbsolutePath ||
            ![app.pathExtension.lowercaseString isEqual:@"app"] || ![app.stringByStandardizingPath isEqual:app]) {
            completion([NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil]);
            return;
        }
        [roots addObject:[[app stringByAppendingPathComponent:@"Contents"] stringByAppendingString:@"/"]];
    }
    [roots addObject:[[home stringByAppendingPathComponent:@"Library/Application Support/Claude/claude-code"]
                      stringByAppendingString:@"/"]];
    self.roots = roots;
    NSMutableArray *rules = [NSMutableArray array];
    // Explicit loopback ranges are necessary to cover other local proxies.
    for (NSArray *entry in @[@[@"127.0.0.0", @8], @[@"::1", @128], @[[NSNull null], @0]]) {
        NWHostEndpoint *remote = entry[0] == NSNull.null ? nil : [NWHostEndpoint endpointWithHostname:entry[0] port:@"0"];
        NENetworkRule *match = [[NENetworkRule alloc] initWithRemoteNetwork:remote remotePrefix:[entry[1] unsignedIntegerValue]
                    localNetwork:nil localPrefix:0 protocol:NENetworkRuleProtocolAny direction:NETrafficDirectionOutbound];
        [rules addObject:[[NEFilterRule alloc] initWithNetworkRule:match action:NEFilterActionFilterData]];
    }
    [self applySettings:[[NEFilterSettings alloc] initWithRules:rules defaultAction:NEFilterActionAllow]
      completionHandler:^(NSError *error) {
        if (!error) {
            self.deviceResolver = [[CEDeviceFlowResolver alloc] initWithOwner:self.owner hostID:self.hostID team:self.team];
            [self.deviceResolver start];
        }
        completion(error);
    }];
}

- (void)stopFilterWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))completion {
    [self.deviceResolver stop];
    self.deviceResolver = nil;
    completion();
}

- (NEFilterNewFlowVerdict *)handleNewFlow:(NEFilterFlow *)flow {
    if (flow.direction != NETrafficDirectionOutbound) return NEFilterNewFlowVerdict.allowVerdict;
    BOOL managed = CEManagedFlow(flow.sourceAppAuditToken, flow.sourceProcessAuditToken, self.owner, self.roots);
    NEFilterSocketFlow *socket = [flow isKindOfClass:NEFilterSocketFlow.class] ? (NEFilterSocketFlow *)flow : nil;
    NWHostEndpoint *peer = [socket.remoteEndpoint isKindOfClass:NWHostEndpoint.class] ? (NWHostEndpoint *)socket.remoteEndpoint : nil;
    BOOL dedicated = CEPermitDestination(peer.hostname, peer.port, socket.socketFamily, socket.socketType, socket.socketProtocol);
    if (!managed && [peer.hostname isEqual:@"127.0.0.1"]) {
        managed = CEIsDiagnosticClient(flow.sourceProcessAuditToken, self.owner, self.hostID, self.team);
    }
    if (managed && !dedicated) {
        if (CEDeviceSocketCandidate(peer.hostname, peer.port, socket.socketFamily, socket.socketType, socket.socketProtocol) &&
            CEIsAppleDeviceControl(flow.sourceProcessAuditToken, self.owner)) {
            uint16_t port = (uint16_t)peer.port.integerValue;
            CEDeviceRequestStatus status = [self.deviceResolver requestSnapshotForAddress:peer.hostname completion:^(NSData *snapshot) {
                NSArray<NSNumber *> *verified;
                NSString *reason;
                BOOL found = CEDeviceEndpointListed(peer.hostname, peer.port, snapshot, &verified, &reason);
                [self resumeFlow:flow withVerdict:found ? NEFilterNewFlowVerdict.allowVerdict : NEFilterNewFlowVerdict.dropVerdict];
                [self logDevicePort:port allowed:found reason:reason verifiedPorts:verified];
            }];
            if (status == CEDeviceRequestPending) return NEFilterNewFlowVerdict.pauseVerdict;
            [self logDevicePort:port allowed:NO reason:status == CEDeviceRequestBusy ? @"lookup_busy" : @"no_trusted_host" verifiedPorts:@[]];
        }
        return NEFilterNewFlowVerdict.dropVerdict;
    }
    if (!dedicated) return NEFilterNewFlowVerdict.allowVerdict;
    if (!managed && self.legacyScript) return NEFilterNewFlowVerdict.allowVerdict;
    // Only a listener belonging to this product reserves the port for Claude
    // and the signed launcher's diagnostics. Other applications keep their own listeners.
    BOOL owned = CETrustedGateListening(self.owner, self.hostID, self.team, self.legacyScript);
    return CEPermitGateClient(managed, owned) ? NEFilterNewFlowVerdict.allowVerdict : NEFilterNewFlowVerdict.dropVerdict;
}
@end
