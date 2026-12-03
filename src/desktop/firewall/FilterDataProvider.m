#import <NetworkExtension/NetworkExtension.h>
#import "EgressPolicy.h"
#import "GateListener.h"
#import <Security/Security.h>

@interface CEFilterDataProvider : NEFilterDataProvider
@property (nonatomic) uid_t owner;
@property (nonatomic, copy) NSString *hostID;
@property (nonatomic, copy) NSString *team;
@property (nonatomic, copy) NSArray<NSString *> *roots;
@end

@implementation CEFilterDataProvider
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
    NSArray *apps = config[@"apps"];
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
      completionHandler:completion];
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
    if (managed && !dedicated) return NEFilterNewFlowVerdict.dropVerdict;
    if (!dedicated) return NEFilterNewFlowVerdict.allowVerdict;
    // Only a listener belonging to this product reserves the port for Claude
    // and the signed launcher's diagnostics. Other applications keep their own listeners.
    BOOL owned = CETrustedGateListening(self.owner, self.hostID, self.team);
    return CEPermitGateClient(managed, owned) ? NEFilterNewFlowVerdict.allowVerdict : NEFilterNewFlowVerdict.dropVerdict;
}
@end
