#import "DeviceFlowResolver.h"
#import <time.h>

typedef void (^CEDeviceReply)(NSData *);
static const uint64_t CEDeviceLookupTimeout = 5 * NSEC_PER_SEC;

@interface CEDeviceLookup : NSObject
@property (nonatomic) uint64_t startedAt;
@property (nonatomic, strong) NSMutableArray<CEDeviceReply> *callbacks;
@end
@implementation CEDeviceLookup
@end

@interface CEDeviceFlowResolver () <NSXPCListenerDelegate, CEDeviceRegistration> {
    uid_t _owner;
    NSString *_hostRequirement;
    NSXPCListener *_listener;
    // All connection and batch state is confined to this queue.
    dispatch_queue_t _queue;
    NSXPCConnection *_host;
    NSMutableDictionary<NSString *, CEDeviceLookup *> *_lookups;
    BOOL _stopped;
}
@end

@implementation CEDeviceFlowResolver
- (instancetype)initWithOwner:(uid_t)owner hostID:(NSString *)hostID team:(NSString *)team {
    if ((self = [super init])) {
        NSString *service = [NSBundle.mainBundle objectForInfoDictionaryKey:@"NetworkExtension"][@"NEMachServiceName"];
        if (!owner || !hostID.length || !team.length || ![service isKindOfClass:NSString.class] || !service.length) return nil;
        _owner = owner;
        _hostRequirement = [NSString stringWithFormat:
            @"anchor apple generic and identifier \"%@\" and certificate leaf[subject.OU] = \"%@\"", hostID, team];
        _queue = dispatch_queue_create("claudeentry.firewall.device-lookup", DISPATCH_QUEUE_SERIAL);
        _listener = [[NSXPCListener alloc] initWithMachServiceName:service];
        _listener.delegate = self;
        _lookups = [NSMutableDictionary dictionary];
    }
    return self;
}

- (void)start {
    [_listener resume];
}

- (void)stop {
    [_listener invalidate];
    dispatch_sync(_queue, ^{
        self->_stopped = YES;
        [self->_host invalidate];
        self->_host = nil;
        [self cancelLookups];
    });
}

- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)connection {
    if (connection.effectiveUserIdentifier != _owner) return NO;
    [connection setCodeSigningRequirement:_hostRequirement];
    connection.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(CEDeviceRegistration)];
    connection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(CEDeviceResolving)];
    connection.exportedObject = self;
    __weak CEDeviceFlowResolver *weakSelf = self;
    __weak NSXPCConnection *weakConnection = connection;
    connection.interruptionHandler = ^{ [weakConnection invalidate]; };
    connection.invalidationHandler = ^{
        CEDeviceFlowResolver *resolver = weakSelf;
        NSXPCConnection *closed = weakConnection;
        if (!resolver || !closed) return;
        dispatch_async(resolver->_queue, ^{
            if (resolver->_host != closed) return;
            resolver->_host = nil;
            [resolver cancelLookups];
        });
    };
    [connection resume];
    return YES;
}

- (void)registerDeviceResolverWithReply:(void (^)(BOOL))reply {
    // NSXPC enforces the peer's code requirement on this message before registration.
    NSXPCConnection *host = NSXPCConnection.currentConnection;
    dispatch_async(_queue, ^{
        if (self->_stopped || !host || host.effectiveUserIdentifier != self->_owner ||
            (self->_host && self->_host != host)) {
            reply(NO);
            return;
        }
        self->_host = host;
        reply(YES);
    });
}

- (void)finishLookup:(CEDeviceLookup *)lookup address:(NSString *)address snapshot:(NSData *)snapshot {
    if (_lookups[address] != lookup) return;
    [_lookups removeObjectForKey:address];
    // A reply that sat across sleep or a stalled queue is stale, even if the timer hasn't fired.
    if (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - lookup.startedAt >= CEDeviceLookupTimeout) snapshot = nil;
    for (CEDeviceReply callback in lookup.callbacks) callback(snapshot);
    [lookup.callbacks removeAllObjects];
}

- (void)cancelLookups {
    for (NSString *address in _lookups.allKeys) [self finishLookup:_lookups[address] address:address snapshot:nil];
}

- (void)mirrorDecisionOnPort:(NSInteger)port allowed:(BOOL)allowed reason:(NSString *)reason verifiedPorts:(NSArray<NSNumber *> *)ports {
    // A missing diagnostics sink can never hold up or change a verdict.
    dispatch_async(_queue, ^{
        if (self->_stopped || !self->_host) return;
        NSData *json = [NSJSONSerialization dataWithJSONObject:ports options:0 error:nil];
        if (!json) return;
        id<CEDeviceResolving> peer = [self->_host remoteObjectProxyWithErrorHandler:^(NSError *error) {}];
        [peer recordDeviceDecisionOnPort:port allowed:allowed reason:reason verifiedPorts:json];
    });
}

- (CEDeviceRequestStatus)requestSnapshotForAddress:(NSString *)address completion:(CEDeviceReply)completion {
    __block CEDeviceRequestStatus status = CEDeviceRequestNoHost;
    dispatch_sync(_queue, ^{
        if (!self->_host || self->_stopped) return;
        status = CEDeviceRequestBusy;
        CEDeviceLookup *lookup = self->_lookups[address];
        if (lookup) {
            if (lookup.callbacks.count < 32) {
                [lookup.callbacks addObject:[completion copy]];
                status = CEDeviceRequestPending;
            }
            return;
        }
        if (self->_lookups.count >= 8) return;
        lookup = [[CEDeviceLookup alloc] init];
        lookup.callbacks = [NSMutableArray arrayWithObject:[completion copy]];
        lookup.startedAt = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        self->_lookups[address] = lookup;
        status = CEDeviceRequestPending;
        CEDeviceReply receive = ^(NSData *snapshot) {
            dispatch_async(self->_queue, ^{ [self finishLookup:lookup address:address snapshot:snapshot]; });
        };
        id<CEDeviceResolving> host = [self->_host remoteObjectProxyWithErrorHandler:^(NSError *error) { receive(nil); }];
        [host resolveDeviceAddress:address withReply:receive];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, CEDeviceLookupTimeout), self->_queue, ^{
            if (self->_lookups[address] != lookup) return;
            // Release outstanding XPC reply handlers if the registered host stopped responding.
            [self->_host invalidate];
            self->_host = nil;
            [self cancelLookups];
        });
    });
    return status;
}
@end
